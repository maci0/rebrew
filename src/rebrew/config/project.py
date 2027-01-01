"""ProjectConfig dataclass, binary layout detection, and project loader."""

from __future__ import annotations

import threading
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
lazy import os
lazy import stat as _stat_mod
lazy import time
lazy import tomllib
lazy import unicodedata
lazy from collections.abc import Generator, Mapping
lazy from typing import Any

lazy import capstone

from rebrew.config.address_comments import (
    AddressCommentFormat,
    parse_address_comment_format,
)
from rebrew.config.constants import (
    ARCH_PRESETS,
    BUILTIN_MSVC_PROFILES,
    DEFAULT_COMPILE_TIMEOUT,
    DEFAULT_CONTENT_WINDOW,
    DEFAULT_LINT_MAX_LINE_LENGTH,
    DEFAULT_LLM_MAX_REQUESTS,
    DEFAULT_LLM_MAX_TOKENS,
    DEFAULT_LLM_TIMEOUT,
    DEFAULT_PROJECT_JOBS,
    DEFAULT_RECOMPILE_CONCURRENCY,
    DEFAULT_RECOMPILE_RETRIES,
    KNOWN_CACHE_KEYS,
    KNOWN_COMPILER_KEYS,
    KNOWN_FORMATS,
    KNOWN_LINK_KEYS,
    KNOWN_LINT_BRACE,
    KNOWN_LINT_INDENT,
    KNOWN_LINT_KEYS,
    KNOWN_LINT_NAMING,
    KNOWN_LLM_KEYS,
    KNOWN_PROJECT_KEYS,
    KNOWN_TARGET_KEYS,
    KNOWN_TOP_KEYS,
    MAX_CACHE_SIZE_LIMIT_MIB,
    MAX_COMPILE_TIMEOUT,
    MAX_CONTENT_WINDOW,
    MAX_OPS_CONCURRENCY,
    MAX_PROJECT_JOBS,
    MAX_RECOMPILE_CONCURRENCY,
    MAX_RECOMPILE_RETRIES,
    METADATA_FILENAME,
    LinkConfig,
    arch_padding_bytes,
    arch_pointer_size,
    config_warn,
    profile_flags_style,
)
from rebrew.config.schema import (
    as_bool,
    as_str,
    as_table,
    check_project_document,
    install_tool_alt,
    merge_cflags_presets,
    non_negative_int,
    normalized_targets,
    parse_accepted_operands,
    parse_defines,
    parse_hex_dict,
    parse_int_list,
    parse_optional_int,
    parse_source_ext,
    parse_str_dict,
    parse_str_list,
    parse_va_ranges,
    positive_int,
    project_default_target,
    read_project_toml,
    required_path,
    resolve_path,
    split_compiler_runner,
    target_module_value,
    validate_target_name,
)
lazy from rebrew.compiler.cache import DEFAULT_CACHE_SIZE_LIMIT_MIB, available_cache_backends
lazy from rebrew.config.env import (
    insecure_endpoint_message,
    is_key_safe_endpoint,
    llm_budget_value,
    llm_max_requests,
    llm_max_tokens,
    llm_timeout,
    validate_http_url,
    validate_llm_model,
)
lazy from rebrew.errors import (
    ConfigError,
    ConfigKeyError,
    ConfigNotFoundError,
)
lazy from rebrew.metadata.storage import (
    backend_routes,
    database_token,
    metadata_fingerprint,
    metadata_store,
)
lazy from rebrew.utils import (
    BYTES_PER_MIB,
    COMPILER_EXECUTION_BACKENDS,
    CONTAINERD_SHIMS,
    EXECUTION_BACKEND_ERROR,
    container_backend,
    is_elf_library_name,
    load_tomllib,
    resolved_path,
    stat_identity,
    try_parse_int,
)
lazy from rebrew.workspace import walk_up_to_root

_as_bool = as_bool
_FAST_EXECUTION_BACKENDS = frozenset({"docker", "podman", "unshare", "host", "edera", "sbx"})
_FAST_RESERVED_WINDOWS_STEMS = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_FAST_FORBIDDEN_TARGET_CHARS = frozenset('/\\<>"|?*:')
_FAST_LOCAL_METADATA_BACKENDS = frozenset({"toml", "sqlite"})
_FAST_METADATA_KEYS = frozenset({"backend", "read_backends", "write_backends"})
_RACY_STAT_WINDOW_NS = 2_000_000_000
_PROJECT_TOML_CACHE_MAX = 16
_PROJECT_TOML_CACHE: dict[Path, tuple[tuple[int, int, int, int], dict[str, Any]]] = {}
_PROJECT_TOML_CACHE_LOCK = threading.Lock()


def _is_fast_valid_target_name(name: str) -> bool:
    """Fast path for ``validate_target_name`` on clean printable ASCII names.

    Avoids importing ``rebrew.utils`` (for ``strip_bidi_format``) on the common
    ASCII path. Any non-ASCII, suspicious, or invalid name returns ``False`` so
    ``validate_target_name`` runs and raises the exact canonical error.
    """
    if (
        not name
        or len(name) > 220
        or not name.isascii()
        or name != name.strip()
        or name in (".", "..")
        or name.endswith(".")
    ):
        return False
    for ch in name:
        code = ord(ch)
        if code < 0x20 or code >= 0x7F or ch in _FAST_FORBIDDEN_TARGET_CHARS:
            return False
    return name.partition(".")[0].upper() not in _FAST_RESERVED_WINDOWS_STEMS


def _fast_backend_routes(raw: Any) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Resolve simple ``toml``/``sqlite`` ``[metadata]`` routes without importing ``metadata.storage``.

    Returns ``None`` for ``pgsql``, custom backends, or any invalid shape so
    ``backend_routes`` runs and produces the exact canonical validation error.
    """
    if not isinstance(raw, dict):
        return None
    if not raw:
        return ("toml",), ("toml",)
    if not set(raw).issubset(_FAST_METADATA_KEYS):
        return None
    if "backend" in raw and "read_backends" in raw:
        return None
    reads = raw.get("read_backends", [raw.get("backend", "toml")])
    writes = raw.get("write_backends", reads)
    for names in (reads, writes):
        if (
            not isinstance(names, list)
            or not names
            or any(type(n) is not str or n not in _FAST_LOCAL_METADATA_BACKENDS for n in names)
            or len(set(names)) != len(names)
        ):
            return None
    return tuple(reads), tuple(writes)


def _fast_positive_int(value: Any, default: int, field_name: str, *, maximum: int) -> int:
    """Fast path for ``positive_int`` when *value* is already an in-range ``int``."""
    if type(value) is int and 1 <= value <= maximum:
        return value
    return positive_int(value, default, field_name, maximum=maximum)


def _fast_non_negative_int(
    value: Any, default: int, field_name: str, *, maximum: int | None = None
) -> int:
    """Fast path for ``non_negative_int`` when *value* is already an in-range ``int``."""
    if type(value) is int and value >= 0 and (maximum is None or value <= maximum):
        return value
    return non_negative_int(value, default, field_name, maximum=maximum)


def _fast_parse_va_ranges(raw: Any, field_name: str) -> list[tuple[int, int]]:
    """Fast path for ``parse_va_ranges`` on clean ``0xLO-0xHI`` strings."""
    if not isinstance(raw, list):
        return parse_va_ranges(raw, field_name)
    out: list[tuple[int, int]] = []
    for item in raw:
        if type(item) is not str:
            return parse_va_ranges(raw, field_name)
        lo_s, sep, hi_s = item.partition("-")
        if not sep or "-" in hi_s:
            return parse_va_ranges(raw, field_name)
        lo_s = lo_s.strip()
        hi_s = hi_s.strip()
        if not lo_s or not hi_s or not (lo_s.isascii() and hi_s.isascii()):
            return parse_va_ranges(raw, field_name)
        try:
            lo = int(lo_s, 0)
            hi = int(hi_s, 0)
        except ValueError:
            return parse_va_ranges(raw, field_name)
        if lo < 0 or hi < lo:
            return parse_va_ranges(raw, field_name)
        out.append((lo, hi))
    return out


def _available_cpus() -> int:
    """CPUs this process may run on (stdlib-only twin of ``utils.available_cpus``)."""
    process_cpu_count = getattr(os, "process_cpu_count", None)
    count: int | None = process_cpu_count() if process_cpu_count is not None else None
    if count:
        return int(count)
    if hasattr(os, "sched_getaffinity"):
        try:
            affinity = len(os.sched_getaffinity(0))
        except OSError:
            affinity = 0
        if affinity:
            return affinity
    return os.cpu_count() or 1


def _fast_resolved_path(path: Path) -> Path:
    """Resolve *path* via ``os.path.realpath`` without importing ``rebrew.utils``."""
    return Path(os.path.realpath(path))


def _clone_toml_value(value: Any) -> Any:
    """Deep-copy plain TOML container types (dict/list) without ``rebrew.utils``."""
    t = type(value)
    if t is dict:
        return {k: _clone_toml_value(v) for k, v in value.items()}
    if t is list:
        return [_clone_toml_value(v) for v in value]
    return value


def _read_project_toml_cached(path: Path) -> dict[str, Any]:
    """Read and validate ``rebrew-project.toml`` via stdlib ``tomllib`` with stat caching."""
    try:
        st = path.stat()
    except OSError:
        return read_project_toml(path)
    stamp = (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    racy = abs(time.time_ns() - st.st_mtime_ns) < _RACY_STAT_WINDOW_NS
    if not racy:
        with _PROJECT_TOML_CACHE_LOCK:
            hit = _PROJECT_TOML_CACHE.get(path)
            if hit is not None and hit[0] == stamp:
                cloned: dict[str, Any] = _clone_toml_value(hit[1])
                return cloned
    try:
        data = path.read_bytes()
        raw: dict[str, Any] = tomllib.loads(data.decode("utf-8-sig"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    check_project_document(raw)
    if not racy:
        retained: dict[str, Any] = _clone_toml_value(raw)
        try:
            st_now = path.stat()
        except OSError:
            return raw
        if (st_now.st_mtime_ns, st_now.st_size, st_now.st_ino, st_now.st_ctime_ns) == stamp:
            with _PROJECT_TOML_CACHE_LOCK:
                if len(_PROJECT_TOML_CACHE) >= _PROJECT_TOML_CACHE_MAX:
                    _PROJECT_TOML_CACHE.pop(next(iter(_PROJECT_TOML_CACHE)), None)
                _PROJECT_TOML_CACHE[path] = (stamp, retained)
    return raw


def _content_window(value: Any, target: str) -> int:
    """Parse ``content_window`` fail-fast, unlike the warn-and-default ints.

    A written ``0`` (or negative, non-integer, over-max) names a window the
    operator meant; silently substituting 32 mismatches bytes against the
    wrong window. Absent keeps the default. ``validate()`` still guards
    direct construction.
    """
    if value is None:
        return DEFAULT_CONTENT_WINDOW

    parsed = try_parse_int(value)
    if parsed is None:
        raise ConfigError(
            f"rebrew-project.toml [targets.{target}].content_window = {value!r} must be "
            f"an integer in 1..{MAX_CONTENT_WINDOW}, the largest NE segment"
        )
    if not 1 <= parsed <= MAX_CONTENT_WINDOW:
        raise ConfigError(
            f"rebrew-project.toml [targets.{target}].content_window = {value!r} must be "
            f"1..{MAX_CONTENT_WINDOW}, the largest NE segment"
        )
    return parsed


#: Memoized ``ProjectConfig.metadata_dir`` walks, keyed by ``(root, reversed_dir,
#: target, candidate stamp)``.
#: The walk stats every ancestor until ``root`` (measured ~0.6ms per access)
#: and callers probe it per file throughout a command. Bounded: one pair per
#: target in practice; a long-lived ops worker clears rather than growing
#: past imported-snapshot pairs. The stamp is re-probed per access, so a store
#: created or removed mid-process re-resolves instead of pinning the
#: pre-creation directory for the process life — a long-lived worker would
#: otherwise keep reading and writing metadata in the wrong project directory
#: after the first store appears. For a missing store the stamp is the
#: candidate directory's own identity: creating the store is a directory
#: entry change, so the identity moves, while a project-config rewrite (which
#: can reroute the backend) does not touch it. For a present store the stamp
#: is its backend fingerprint, which moves on creation, removal, and
#: content/revision changes alike. One stat per ancestor per access, never a
#: store resolution (project-root walks, config reads) per ancestor. Locked:
#: parallel probes clear-then-store as one check-then-act, so an unlocked
#: clear can drop a peer's just-stored entry (and races the dict itself on
#: free-threaded builds).
_METADATA_DIR_CACHE: dict[tuple[Path, Path, str, tuple[Any, ...]], Path] = {}
_METADATA_DIR_CACHE_LOCK = threading.Lock()

#: Memoized ``ProjectConfig.capstone_*`` resolves, keyed by the inputs that
#: determine them. Per-item passes read these properties per function, so
#: re-deriving them (and re-sniffing the image header) per access is pure
#: invariant work. Keyed on arch/binary path plus the image's stat identity
#: (``stat_identity``), not object identity, so retargeting a config and
#: replacing the image at the same path both resolve afresh; bounded for
#: long-lived workers.
_CAPSTONE_RESOLVE_CACHE: dict[tuple[Any, ...], int] = {}
_CAPSTONE_RESOLVE_CACHE_LOCK = threading.Lock()
_CAPSTONE_RESOLVE_CACHE_MAX = 64


def _capstone_const(name: str) -> int:
    """``int(capstone.<name>)``, memoized by constant name."""
    key = ("", "", name, (0, 0, 0, 0))
    with _CAPSTONE_RESOLVE_CACHE_LOCK:
        cached = _CAPSTONE_RESOLVE_CACHE.get(key)
        if cached is not None:
            return cached
    value = int(getattr(capstone, name))
    with _CAPSTONE_RESOLVE_CACHE_LOCK:
        if len(_CAPSTONE_RESOLVE_CACHE) >= _CAPSTONE_RESOLVE_CACHE_MAX:
            _CAPSTONE_RESOLVE_CACHE.clear()
        _CAPSTONE_RESOLVE_CACHE[key] = value
    return value


@dataclass
class ProjectConfig:
    """Parsed project configuration with computed paths."""

    # Root directory (where rebrew-project.toml lives)
    root: Path

    # Target name (key under [targets])
    target_name: str = ""

    # --- target fields ---
    target_binary: Path = field(default_factory=lambda: Path())
    binary_format: str = "pe"  # "pe", "elf", "macho", "ne", "mz" (see KNOWN_FORMATS)
    arch: str = "x86_32"  # any ARCH_PRESETS key, e.g. "x86_32", "x86_64"

    # --- per-target sources ---
    reversed_dir: Path = field(default_factory=lambda: Path())
    shared_dir: Path | None = None
    """Project-level shared-sources root (``src/shared`` by default).

    Sources here are scanned for EVERY target and may carry one
    ``/* ADDRESS: <module> <va> */`` anchor per target (the same function at
    a different VA in each version) plus ``#ifdef`` deltas driven by the
    per-target ``defines``.  ``None`` (or an empty ``[project] shared_dir``)
    disables shared sources.
    """
    bin_dir: Path = field(default_factory=lambda: Path())
    module: str = ""  # Address module, derived from the target name (server.dll → SERVERDLL).
    address_comments: AddressCommentFormat = field(default_factory=AddressCommentFormat)
    r2_bogus_vas: list[int] = field(default_factory=list)  # VAs with known-bad r2 size data
    check_known_bindings: bool = False  # reject contradictory mapped native operands
    content_window: int = DEFAULT_CONTENT_WINDOW  # see DEFAULT_CONTENT_WINDOW

    # --- project-level defaults ---
    metadata_backend: str = "toml"
    metadata_read_backends: tuple[str, ...] = ("toml",)
    metadata_write_backends: tuple[str, ...] = ("toml",)
    project_name: str = ""
    default_jobs: int = DEFAULT_PROJECT_JOBS  # see DEFAULT_PROJECT_JOBS
    output_dir: Path = field(default_factory=lambda: Path())
    # Linker output before postlink copies reference bytes.
    # None: score only build/<target>.
    raw_link: Path | None = None

    # --- compiler ---
    compiler_profile: str = "msvc-6.0"
    compiler_command: str = "wine CL.EXE"
    compiler_runner: str = ""
    execution_backend: str = ""  # Empty on programmatic configs inherits the runtime environment.
    compiler_includes: Path = field(default_factory=lambda: Path())
    compiler_libs: Path = field(default_factory=lambda: Path())
    cflags: str = ""  # Default compiler flags (from [compiler] or per-target override)
    # True when `cflags` was EXPLICITLY present in the TOML — an empty
    # string then means "no default flags", not "fall back to /O2 /Gd".
    cflags_explicit: bool = False
    cflags_presets: dict[str, str] = field(default_factory=dict)
    """Per-module compiler flag overrides (``rebrew cfg module set-cflags``).

    ``[compiler.cflags_presets]`` (global) merged with
    ``[targets.X.compiler.cflags_presets]`` (per-key, target wins). Used by
    every compile path (``compile``, ``verify``, ``test``, ``match``, ``diff``,
    ``prove``, ``probe`` and ``diagnose``) as the CFLAGS fallback when neither
    per-function metadata nor the nearest library override supplies non-empty
    CFLAGS.
    """
    base_cflags: str = "/nologo /c /MT"  # Always-on flags prepended to every compile
    compile_timeout: int = DEFAULT_COMPILE_TIMEOUT  # see DEFAULT_COMPILE_TIMEOUT

    # --- recompile remote backend ([compiler] recompile_url or
    # REBREW_RECOMPILE_URL env) ---
    recompile_url: str = ""
    """Base URL of the recompile compile service (e.g. ``http://localhost:8000``).

    When set, every compile routes through ``POST /api/v1/compile`` instead
    of the local backend (docker by default). Assembly output can be
    requested separately. Empty (the default) keeps local execution.
    """
    recompile_url_from_project: bool = False
    """Whether :attr:`recompile_url` came from ``[compiler] recompile_url``.

    A checked-out tree names any host, so only a project endpoint needs
    ``REBREW_RECOMPILE_ALLOW_PROJECT_ENDPOINT`` before the operator
    ``REBREW_RECOMPILE_API_KEY`` may be sent to it.
    """
    recompile_emit_assembly: bool = False
    """Request assembly output on remote compiles.

    Off by default. When on, every remote compile (test, verify, match)
    sends it; ``match --collect-pairs`` writes local pairs and does not touch
    this flag. Current Recompile treats training consent separately.
    """
    recompile_concurrency: int = DEFAULT_RECOMPILE_CONCURRENCY
    """Remote compiles this process runs at once (``>= 1``), whatever ``jobs`` is.

    One :class:`rebrew.compiler.recompile_client.ServiceGate` per service and
    value holds every compile of the process: the excess waits for a slot, and
    a ``Retry-After`` one reply names holds them all back.
    """
    recompile_retries: int = DEFAULT_RECOMPILE_RETRIES
    """Re-attempts of failures the remote answer table marks retryable (``0`` means one attempt).

    This includes transport failures, transient HTTP statuses and service
    outcomes such as ``publish_failed``. Capacity/throttle waits do not spend
    this budget, and a compiler rejection is never re-POSTed.
    """

    # --- per-target version defines ---
    defines: list[str] = field(default_factory=list)
    """Per-target compile-time defines (``targets.<name>.defines``).

    Each entry becomes ``-D<name>`` (posix) or ``/D<name>`` (MSVC) on every
    compile for this target — the version switch that makes shared
    multi-version sources work (``#ifdef V2`` blocks in a shared .c).
    """

    # --- [llm] section: optional LLM-assisted GA seeding ---
    # Nonempty TOML ``[llm] endpoint``/``model`` beat nonempty env; an empty
    # env endpoint disables the TOML one for the run; a present
    # ``REBREW_LLM_API_KEY`` (even empty) beats TOML.
    llm_endpoint: str = ""
    llm_endpoint_from_project: bool = False
    """Whether :attr:`llm_endpoint` came from ``[llm].endpoint`` in the project
    file rather than ``REBREW_LLM_ENDPOINT``.

    The two have opposite trust: a checked-out tree names any host, so only a
    project endpoint needs ``REBREW_LLM_ALLOW_PROJECT_ENDPOINT`` before an
    operator key may be sent to it. The merged string alone cannot tell them
    apart, so the source is recorded here at load.
    """
    llm_api_key: str = field(default="", repr=False)
    llm_model: str = ""
    llm_max_requests: int = DEFAULT_LLM_MAX_REQUESTS
    """Process call budget from the environment or ``[llm].max_requests``."""
    llm_max_tokens: int = DEFAULT_LLM_MAX_TOKENS
    """Process token budget from the environment or ``[llm].max_tokens``."""
    llm_timeout: int = DEFAULT_LLM_TIMEOUT
    """Per-request timeout in seconds from the environment or ``[llm].timeout``."""
    cache_backend: str = "diskcache"  # compile-cache store ([cache] backend)
    cache_size_limit_mib: int = 0  # compile-cache cap in MiB; 0 = built-in default

    @property
    def cache_size_limit(self) -> int:
        """Compile-cache size cap in bytes.

        A positive ``[cache] size_limit_mib`` sets the cap. Zero uses the shared
        :data:`rebrew.compiler.cache.DEFAULT_CACHE_SIZE_LIMIT_MIB` (500 MiB).
        """

        mib = (
            self.cache_size_limit_mib
            if self.cache_size_limit_mib > 0
            else DEFAULT_CACHE_SIZE_LIMIT_MIB
        )
        return mib * BYTES_PER_MIB

    @property
    def posix_style(self) -> bool:
        """True when the compiler profile uses POSIX-style flags (-I/-o/-c).

        Read from the registry spec's ``flags_style``: gcc/clang/mingw/watcom
        take dash flags and ship their own headers, MSVC profiles use
        ``/I``/``/Fo``/``/c``.  Single source of truth for compile/flag routing
        across compiler/compile.py, compare/diff.py, matching/, and matcher/compiler.py.
        """
        return profile_flags_style(self.compiler_profile) == "posix"

    # --- Derived from arch ---
    #  Not stored: read via arch_pointer_size/arch_padding_bytes so every
    #  config agrees with ARCH_PRESETS.

    @property
    def pointer_size(self) -> int:
        """On-disk pointer width in bytes for :attr:`arch`."""
        return arch_pointer_size(self.arch)

    @property
    def padding_bytes(self) -> list[int]:
        """Inter-function fill byte values for :attr:`arch`."""
        return arch_padding_bytes(self.arch)

    # --- PE-specific (computed at load time if format == "pe") ---
    image_base: int = 0
    text_va: int = 0

    # --- Project-specific (loaded from TOML if present) ---
    iat_thunks: list[int] = field(default_factory=list)
    dll_exports: dict[int, str] = field(default_factory=dict)
    ignored_symbols: list[str] = field(default_factory=list)
    library_modules: set[str] = field(
        default_factory=set
    )  # Module names using LIBRARY metadata (e.g. {"MSVCRT", "ZLIB"})
    # External .lib code ("not our work"): module name -> archive to link
    # (e.g. "LIBCMT.lib", "references/dxsdk8/lib/d3dx8.lib"; "" = external code
    # with no separate archive). Their rows leave progress accounting,
    # `rebrew library match` ingests the archives by default, and
    # `rebrew build cmake-sources` emits them as REBREW_EXTERNAL_LIBS.
    external_libs: dict[str, str] = field(default_factory=dict)
    #: Inclusive ``(lo, hi)`` bands filled from a linked library, not project
    #: sources (``targets.<name>.external_ranges``); "work left" tools skip them.
    external_ranges: list[tuple[int, int]] = field(default_factory=list)
    #: Reviewed ``build check-data-placement --operands`` findings: tables with
    #: ``symbol``, ``variable`` and ``reason``.
    accepted_operands: list[dict[str, str]] = field(default_factory=list)
    crt_sources: dict[str, str] = field(default_factory=dict)
    source_ext: str = ".c"  # Source file extension (e.g. ".c", ".cpp")
    ghidra_program_path: str = ""
    ghidra_backend: str = "reva"  # "reva" (MCP) or "cli" (ghidra-cli binary)
    binsync_state_dir: str = ""  # BinSync state dir for field sync (--state-dir default)
    binsync_user: str = ""  # BinSync user rebrew writes as (branch binsync/<user>)
    inventory_file: str = (
        ""  # Function inventory path override (default: reversed_dir/function_structure.json)
    )
    #: True when multiple targets share ``reversed_dir`` without explicit ``inventory_file`` overrides.
    shared_reversed_dir: bool = False

    # --- Lint configuration ---
    lint_naming_convention: str = "none"  # "snake_case", "camelCase", or "none"
    lint_brace_style: str = "none"  # "same_line", "new_line", or "none"
    lint_indent_style: str = "none"  # "spaces", "tabs", or "none"
    lint_max_line_length: int = DEFAULT_LINT_MAX_LINE_LENGTH  # see DEFAULT_LINT_MAX_LINE_LENGTH

    # --- All known target names ---
    all_targets: list[str] = field(default_factory=list)

    # --- All known target modules (E012 allows stacked shared bindings) ---
    target_modules: set[str] = field(default_factory=set)

    # --- External library modules declared by ANY target: lint W035 must not
    # flag a LIBRARY row another target links (D3DX8 on the TL client). ---
    all_library_modules: set[str] = field(default_factory=set)

    # --- Names in ANY target's ``defines``: one that this target lacks is an
    # edition switch it compiles without. ---
    all_defines: set[str] = field(default_factory=set)

    # --- Linker settings for byte-identical reconstruction ([link]) ---
    link: LinkConfig = field(default_factory=LinkConfig)

    @property
    def capstone_arch(self) -> int:
        """Capstone CS_ARCH_* constant."""

        preset = ARCH_PRESETS.get(self.arch)
        name = preset.get("capstone_arch", "CS_ARCH_X86") if preset else "CS_ARCH_X86"
        if not hasattr(capstone, name):
            raise NotImplementedError(
                f"installed Capstone cannot disassemble {self.arch}; use IDA or xt-objdump"
            )
        return _capstone_const(name)

    @property
    def capstone_mode(self) -> int:
        """Capstone ``CS_MODE_*`` bits for this target.

        The preset supplies the architecture's base mode.  MIPS, PPC, and SH2
        also set ``CS_MODE_BIG_ENDIAN`` (IDO, GameCube/Wii, Saturn) unless the
        target image header is little-endian.  ARM sets that bit only when the
        image is big-endian.  x86 never sets it: capstone rejects the
        combination.
        """

        arch = getattr(self, "arch", "") or ""
        binary = getattr(self, "target_binary", None)
        binary_key = str(binary) if binary is not None else ""
        # The sniff outcome depends on (arch, binary path, binary identity):
        # a warm hit skips the deferred import, the header open, and the bit
        # folding. The stat identity keeps a replaced/rebuilt image at the
        # same path from serving the prior image's endianness for the
        # process life (one stat per access, already paid by sibling memos).
        stamp = stat_identity(Path(binary)) if binary is not None else (0, 0, 0, 0)
        key = (arch, binary_key, "mode", stamp)
        with _CAPSTONE_RESOLVE_CACHE_LOCK:
            cached = _CAPSTONE_RESOLVE_CACHE.get(key)
            if cached is not None:
                return cached
        from rebrew.formats.binary_loader import endian_mode_bits, sniff_image_endian

        preset = ARCH_PRESETS.get(arch)
        name = preset.get("capstone_mode", "CS_MODE_32") if preset else "CS_MODE_32"
        mode = _capstone_const(name)
        endian = ""
        if binary is not None:
            path = Path(binary)
            if path.is_file():
                endian = sniff_image_endian(path)
        value = mode | endian_mode_bits(arch, endian)
        with _CAPSTONE_RESOLVE_CACHE_LOCK:
            if len(_CAPSTONE_RESOLVE_CACHE) >= _CAPSTONE_RESOLVE_CACHE_MAX:
                _CAPSTONE_RESOLVE_CACHE.clear()
            _CAPSTONE_RESOLVE_CACHE[key] = value
        return value

    @property
    def metadata_dir(self) -> Path:
        """Directory for function, data and source-provenance metadata.

        Use the outermost directory with a logical ``rebrew-functions.toml`` store
        from the source directory up to the project root. If none exists, use the
        project root for sources inside it or derive the directory from the source
        path.
        """
        # target_name joins the key: the pgsql branch validates per target.
        key = (self.root, self.reversed_dir, self.target_name, self._metadata_candidate_stamp())
        with _METADATA_DIR_CACHE_LOCK:
            cached = _METADATA_DIR_CACHE.get(key)
            if cached is not None:
                return cached
        resolved = self._resolve_metadata_dir()
        with _METADATA_DIR_CACHE_LOCK:
            # Re-check: a peer may have stored this key while we walked.
            cached = _METADATA_DIR_CACHE.get(key)
            if cached is not None:
                return cached
            if len(_METADATA_DIR_CACHE) >= 64:
                _METADATA_DIR_CACHE.clear()
            _METADATA_DIR_CACHE[key] = resolved
            return resolved

    def _metadata_candidates(self) -> list[Path]:
        """Candidate metadata directories from innermost to outermost (up to ``self.root``)."""
        candidates: list[Path] = []
        candidate = (
            self.reversed_dir if self.root == self.reversed_dir else self.reversed_dir.parent
        )
        under_root = (
            self.root is not None and candidate != self.root and candidate.is_relative_to(self.root)
        )
        while True:
            candidates.append(candidate)
            if candidate == candidate.parent:
                break
            if self.root is not None and (candidate == self.root or not under_root):
                break
            candidate = candidate.parent
        if self.reversed_dir != candidate and self.reversed_dir not in candidates:
            candidates.insert(0, self.reversed_dir)
        return candidates

    def _metadata_candidate_stamp(self) -> tuple[Any, ...]:
        """Change token for the store at every directory :meth:`_resolve_metadata_dir` probes.

        The memo key carries this per-access probe, so a store appearing or
        disappearing mid-process (first ``rebrew init``/``register`` in a
        long-lived worker, an external ``rm``) changes the key and the walk
        re-runs, instead of the immortal pre-creation answer routing every
        later metadata read/write to the wrong directory.
        """
        candidates = self._metadata_candidates()
        # Fast path: when the outermost candidate is self.root and holds the
        # primary TOML metadata file (and pgsql validation is not active),
        # outermost is guaranteed to be self.root regardless of inner dirs.
        if (
            self.root is not None
            and candidates
            and candidates[-1] == self.root
            and "toml" in self.metadata_read_backends
            and "pgsql" not in self.metadata_read_backends
        ):
            try:
                st_root = (self.root / METADATA_FILENAME).stat()
            except OSError:
                pass
            else:
                if _stat_mod.S_ISREG(st_root.st_mode):
                    return (
                        (
                            "root-toml",
                            st_root.st_mtime_ns,
                            st_root.st_ctime_ns,
                            st_root.st_ino,
                            st_root.st_size,
                        ),
                    )
        # Every candidate's document is a row of the one database in the root, so the
        # database's own token covers them all without opening it.
        if (
            self.root is not None
            and self.metadata_read_backends == ("sqlite",)
            and self.metadata_write_backends == ("sqlite",)
            and (database := database_token(self.root)) is not None
        ):
            return database
        stamp: list[Any] = []
        toml_only = self.metadata_read_backends == ("toml",) and self.metadata_write_backends == (
            "toml",
        )
        for c in candidates:
            toml_fp = metadata_fingerprint(c / METADATA_FILENAME)
            if toml_fp:
                stamp.append(toml_fp)
                continue
            if toml_only:
                try:
                    st = c.stat()
                except OSError:
                    stamp.append(None)
                else:
                    stamp.append((st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_size))
                continue
            store = metadata_store(c / METADATA_FILENAME, root=self.root)
            if store.exists():
                stamp.append(True)
            else:
                try:
                    st = c.stat()
                except OSError:
                    stamp.append(None)
                else:
                    stamp.append((st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_size))
        return tuple(stamp)

    def _resolve_metadata_dir(self) -> Path:
        parent = self.reversed_dir.parent
        candidates = self._metadata_candidates()
        # Fast path matching _metadata_candidate_stamp: outermost root TOML
        # store wins immediately without importing metadata.storage.
        if (
            self.root is not None
            and candidates
            and candidates[-1] == self.root
            and "toml" in self.metadata_read_backends
            and "pgsql" not in self.metadata_read_backends
        ):
            try:
                st_root = (self.root / METADATA_FILENAME).stat()
            except OSError:
                pass
            else:
                if _stat_mod.S_ISREG(st_root.st_mode):
                    return self.root

        # Walk outermost-to-innermost: the first existing store is outermost.
        outermost: Path | None = self.reversed_dir if self.root == self.reversed_dir else None
        toml_only = self.metadata_read_backends == ("toml",) and self.metadata_write_backends == (
            "toml",
        )
        for candidate in reversed(candidates):
            if toml_only:
                exists = bool(metadata_fingerprint(candidate / METADATA_FILENAME))
            else:
                exists = (
                    "toml" in self.metadata_read_backends
                    and bool(metadata_fingerprint(candidate / METADATA_FILENAME))
                ) or metadata_store(candidate / METADATA_FILENAME, root=self.root).exists()
            if exists:
                outermost = candidate
                break
        if outermost is None:
            if self.root is not None and self.reversed_dir.is_relative_to(self.root):
                outermost = self.root
            else:
                outermost = (
                    parent.parent
                    if parent.parser.normcase(parent.name) == parent.parser.normcase("src")
                    else parent
                )
        if self.root is not None and "pgsql" in self.metadata_read_backends:
            raw = _read_project_toml_cached(self.root / "rebrew-project.toml")
            validate_source_directories(
                self.root,
                normalized_targets(raw["targets"]),
                self.target_name,
                raw.get("project", {}).get("shared_dir", "src/shared"),
                metadata_root=outermost,
            )
        return outermost

    def __post_init__(self) -> None:
        """Coerce string path arguments to :class:`pathlib.Path` instances."""
        for attr in (
            "root",
            "target_binary",
            "reversed_dir",
            "shared_dir",
            "bin_dir",
            "output_dir",
            "raw_link",
            "compiler_includes",
            "compiler_libs",
        ):
            val = getattr(self, attr)
            if val is not None and not isinstance(val, Path):
                setattr(self, attr, Path(val))

    def as_dict(self, redact_secrets: bool = True) -> dict[str, Any]:
        """Return configuration as a dictionary, optionally redacting sensitive keys."""

        return {
            "root": str(self.root),
            "target_name": self.target_name,
            "target_binary": str(self.target_binary),
            "binary_format": self.binary_format,
            "arch": self.arch,
            "reversed_dir": str(self.reversed_dir),
            "shared_dir": str(self.shared_dir) if self.shared_dir else None,
            "bin_dir": str(self.bin_dir),
            "module": self.module,
            "check_known_bindings": self.check_known_bindings,
            "content_window": self.content_window,
            "project_name": self.project_name,
            "default_jobs": self.default_jobs,
            "output_dir": str(self.output_dir),
            "raw_link": str(self.raw_link) if self.raw_link else None,
            "compiler_profile": self.compiler_profile,
            "compiler_command": self.compiler_command,
            "compiler_runner": self.compiler_runner,
            # Resolve through the same validating default the compile path
            # uses (utils.container_backend): a custom-path runtime reports
            # as-is, an unset/blank knob reports the docker default, and a
            # knob mutated after load is validated instead of echoed raw.
            "execution_backend": (
                self.execution_backend
                if self.execution_backend in ("unshare", "host", *CONTAINERD_SHIMS)
                else container_backend(self.execution_backend or None)
            ),
            "compiler_includes": str(self.compiler_includes),
            "compiler_libs": str(self.compiler_libs),
            "cflags": self.cflags,
            "cflags_presets": dict(self.cflags_presets),
            "base_cflags": self.base_cflags,
            "compile_timeout": self.compile_timeout,
            "recompile_url": self.recompile_url,
            "recompile_emit_assembly": self.recompile_emit_assembly,
            "recompile_retries": self.recompile_retries,
            "recompile_concurrency": self.recompile_concurrency,
            "defines": list(self.defines),
            "llm_endpoint": self.llm_endpoint,
            "llm_api_key": ("***" if self.llm_api_key else "")
            if redact_secrets
            else self.llm_api_key,
            "llm_model": self.llm_model,
            "llm_max_requests": self.llm_max_requests,
            "llm_max_tokens": self.llm_max_tokens,
            "llm_timeout": self.llm_timeout,
            "cache_backend": self.cache_backend,
            "metadata_backend": self.metadata_backend,
            "metadata_read_backends": list(self.metadata_read_backends),
            "metadata_write_backends": list(self.metadata_write_backends),
            # The resolved cap, not the raw field: 0 means "unset" and falls
            # back to the backend default, which is the value that matters.
            "cache_size_limit_mib": self.cache_size_limit_mib or DEFAULT_CACHE_SIZE_LIMIT_MIB,
            "all_targets": list(self.all_targets),
            "ghidra_program_path": self.ghidra_program_path,
            "ghidra_backend": self.ghidra_backend,
            "binsync_state_dir": self.binsync_state_dir,
            "binsync_user": self.binsync_user,
            "inventory_file": self.inventory_file,
            "source_ext": self.source_ext,
            "address_comments": {
                "style": self.address_comments.style,
                "regex": self.address_comments.regex,
                "template": self.address_comments.template,
            },
            "lint_naming_convention": self.lint_naming_convention,
            "lint_brace_style": self.lint_brace_style,
            "lint_indent_style": self.lint_indent_style,
            "lint_max_line_length": self.lint_max_line_length,
            "image_base": self.image_base,
            "text_va": self.text_va,
            "iat_thunks": list(self.iat_thunks),
            "dll_exports": {str(k): v for k, v in self.dll_exports.items()},
            "ignored_symbols": list(self.ignored_symbols),
            "library_modules": sorted(self.library_modules),
            "external_libs": dict(self.external_libs),
            "external_ranges": [[lo, hi] for lo, hi in self.external_ranges],
            "accepted_operands": [dict(entry) for entry in self.accepted_operands],
            "crt_sources": dict(self.crt_sources),
            "r2_bogus_vas": list(self.r2_bogus_vas),
            "target_modules": sorted(self.target_modules),
            "all_library_modules": sorted(self.all_library_modules),
            "all_defines": sorted(self.all_defines),
            "link": {
                "file_align": self.link.file_align,
                "stack_reserve": self.link.stack_reserve,
                "stack_commit": self.link.stack_commit,
                "tsaware": self.link.tsaware,
                "linker_version": self.link.linker_version,
                "os_version": self.link.os_version,
                "subsystem_version": self.link.subsystem_version,
                "timestamp": self.link.timestamp,
            },
        }

    def validate(self) -> None:
        """Validate configuration settings, raising :class:`ConfigError` on invalid values."""
        if self.arch:
            _check_known(self.arch, ARCH_PRESETS, "arch")
        if self.binary_format:
            _check_known(self.binary_format, KNOWN_FORMATS, "format")
        if self.ghidra_backend:
            _check_known(self.ghidra_backend, ("reva", "cli"), "ghidra_backend", sort=False)
        if self.compiler_profile and self.compiler_profile not in BUILTIN_MSVC_PROFILES:
            from rebrew.compiler.toolchain import TOOLCHAINS

            _check_known(self.compiler_profile, TOOLCHAINS, "profile")
        if self.cache_backend and self.cache_backend not in ("diskcache", "null"):
            known_backends = available_cache_backends()
            if self.cache_backend not in known_backends:
                raise ConfigError(
                    f"cache_backend {self.cache_backend!r} is not a registered backend "
                    f"(known: {', '.join(known_backends)})"
                )
        if (
            self.execution_backend
            and self.execution_backend not in _FAST_EXECUTION_BACKENDS
            and self.execution_backend not in COMPILER_EXECUTION_BACKENDS
        ):
            raise ConfigError(f"{EXECUTION_BACKEND_ERROR} (got {self.execution_backend!r})")
        for value, lo, hi, label, suffix in (
            (self.default_jobs, 1, MAX_PROJECT_JOBS, "project.jobs", ""),
            (self.compile_timeout, 1, MAX_COMPILE_TIMEOUT, "compiler.timeout", ""),
            (self.cache_size_limit_mib, 0, MAX_CACHE_SIZE_LIMIT_MIB, "cache.size_limit_mib", ""),
            (
                self.content_window,
                1,
                MAX_CONTENT_WINDOW,
                f"targets.{self.target_name}.content_window",
                ", the largest NE segment",
            ),
            (
                self.recompile_concurrency,
                1,
                MAX_RECOMPILE_CONCURRENCY,
                "compiler.recompile_concurrency",
                "",
            ),
            (self.recompile_retries, 0, MAX_RECOMPILE_RETRIES, "compiler.recompile_retries", ""),
        ):
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, int):
                raise ConfigError(f"{label} must be an integer, got {value!r}")
            if not lo <= value <= hi:
                raise ConfigError(f"{label} ({value}) must be {lo}..{hi}{suffix}")
        if self.lint_max_line_length is not None:
            if isinstance(self.lint_max_line_length, bool) or not isinstance(
                self.lint_max_line_length, int
            ):
                raise ConfigError(
                    f"lint_max_line_length must be an integer, got {self.lint_max_line_length!r}"
                )
            if self.lint_max_line_length < 0:
                raise ConfigError(
                    f"lint_max_line_length ({self.lint_max_line_length}) must be >= 0"
                )
        if (
            self.link.stack_reserve is not None
            and self.link.stack_commit is not None
            and self.link.stack_commit > self.link.stack_reserve
        ):
            raise ConfigError(
                f"link.stack_commit ({self.link.stack_commit}) exceeds link.stack_reserve "
                f"({self.link.stack_reserve}); the Windows loader rejects that image"
            )
        if self.recompile_url:
            validate_http_url(self.recompile_url, "compiler.recompile_url")
        if self.llm_endpoint:
            validate_http_url(self.llm_endpoint, "llm.endpoint")
        if self.llm_model:
            validate_llm_model(self.llm_model)
        if self.llm_api_key and self.llm_endpoint and not is_key_safe_endpoint(self.llm_endpoint):
            raise ConfigError(
                insecure_endpoint_message(from_project=self.llm_endpoint_from_project)
            )


def _check_known(
    value: Any,
    allowed: Any,
    field: str,
    *,
    prefix: str = "",
    sort: bool = True,
) -> str:
    if not isinstance(value, str) or value not in allowed:
        choices = ", ".join(sorted(allowed) if sort else allowed)
        raise ConfigError(f"{prefix}unknown {field} {value!r} (known: {choices})")
    return value


_PE_HEADER_READ = 64 * 1024


def pe_header_layout(bin_path: Path, fmt: str) -> dict[str, int] | None:
    """``image_base``/``.text`` facts from the PE header alone, or ``None``.

    Use the PE header parser for PE32 images with a ``.text`` section.
    PE32+, images without ``.text``, and other formats fall back to the
    caller's binary loader.
    """
    if fmt not in ("auto", "pe"):
        return None
    try:
        with bin_path.open("rb") as handle:
            data = handle.read(_PE_HEADER_READ)
    except OSError:
        return None
    from rebrew.formats.pe_headers import PE32_MAGIC, pe_image_base, pe_layout

    layout = pe_layout(data)
    if layout is None or layout.magic != PE32_MAGIC:
        return None
    text = next((section for section in layout.sections if section.name == ".text"), None)
    if text is None:
        return None
    image_base = pe_image_base(data)
    if image_base is None:
        return None
    return {
        "image_base": image_base,
        "text_va": image_base + text.virtual_address,
        "text_raw_offset": text.pointer_to_raw_data,
    }


def detect_binary_layout(
    bin_path: Path, fmt: str = "auto", root: Path | None = None, target: str = ""
) -> dict[str, int]:
    """Return the image base, ``.text`` VA and ``.text`` file offset.

    Try a current ``layout/<target>/rebrew-layout.toml`` when the root and
    target are supplied, then the PE header fast path, then ``load_binary``.
    An unsuccessful binary probe warns and returns zero for all three fields.
    The layout-package path was measured at about 1 ms versus 0.11 s to import
    LIEF for the full parse.
    """
    if root is not None and target:
        from rebrew.buildsys.layout_meta import read_layout_header

        hdr = read_layout_header(root, target, bin_path)
        if hdr is not None:
            return {
                "image_base": hdr["image_base"],
                "text_va": hdr["text_va"],
                "text_raw_offset": hdr["text_raw_offset"],
            }
    fast = pe_header_layout(bin_path, fmt)
    if fast is not None:
        return fast
    try:
        from rebrew.formats.binary_loader import load_binary

        info = load_binary(bin_path, fmt=fmt)
        return {
            "image_base": info.image_base,
            "text_va": info.text_va,
            "text_raw_offset": info.text_raw_offset,
        }
    except (ImportError, OSError, ValueError, AttributeError) as e:
        config_warn(f"Could not detect binary layout for {bin_path}: {e}")
        return {"image_base": 0, "text_va": 0, "text_raw_offset": 0}


# Well-known MSVC CRT source directory patterns (relative to the project's
# toolchain/ dir).  Each tuple is (relative_path_from_toolchain, origin_name).
_CRT_SOURCE_PATTERNS: list[tuple[str, str]] = [
    ("msvc/6.0-win32/VC98/CRT/SRC", "MSVCRT"),
    ("MSVC400/CRT/SRC", "MSVCRT"),
    ("msvc/4.2-win32/CRT/SRC", "MSVCRT"),
    ("msvc/7.0-win32/crt/src", "MSVCRT"),
]


def detect_crt_sources(root: Path) -> dict[str, str]:
    """Scan the ``toolchain/`` directory for known MSVC CRT source trees.

    Returns a dict mapping origin names (e.g. ``"MSVCRT"``) to relative paths
    suitable for use in ``crt_sources`` config entries.  Uses case-insensitive
    directory matching to handle varying MSVC packaging conventions.

    Only returns the *first* match per origin so that projects with multiple
    MSVC versions don't get duplicate entries.
    """
    tools_dir = root / "toolchain"
    if not tools_dir.is_dir():
        return {}

    found: dict[str, str] = {}
    for pattern, origin in _CRT_SOURCE_PATTERNS:
        if origin in found:
            continue  # first match wins per origin
        # Case-insensitive search: walk each component
        candidate = tools_dir
        for component in pattern.split("/"):
            matched_child = None
            if candidate.is_dir():
                # CRT path components are ASCII; skip NFC on the common walk.
                component_norm = (
                    component.casefold()
                    if component.isascii()
                    else unicodedata.normalize("NFC", component).casefold()
                )
                for child in candidate.iterdir():
                    child_name = child.name
                    child_norm = (
                        child_name.casefold()
                        if child_name.isascii()
                        else unicodedata.normalize("NFC", child_name).casefold()
                    )
                    if child.is_dir() and child_norm == component_norm:
                        matched_child = child
                        break
            if matched_child is None:
                break
            candidate = matched_child
        else:
            # All components matched
            rel = candidate.relative_to(root)
            found[origin] = rel.as_posix()

    return found


def find_root(start: Path | str | None = None) -> Path:
    """Walk up from cwd to find rebrew-project.toml.

    Since rebrew is an installable package, __file__ may point into
    site-packages rather than the project directory.  We therefore
    search from the current working directory upward, similar to how
    ``git`` locates ``.git/``.

    *start*, when given, is an EXPLICIT project root — returned verbatim
    (no walk-up); load_config(root=X) expects X to contain the toml.
    """
    if start is not None:
        # Verbatim, toml or not (find_root(tmp_path) expects pass-through;
        # load_config raises). No walk-up from an explicit root.
        return Path(start)
    found = walk_up_to_root(Path.cwd())
    if found is None:
        raise ConfigNotFoundError(
            "Could not find rebrew-project.toml in any parent of the current directory."
        )
    return found


def reference_binaries() -> frozenset[Path]:
    """The resolved reference binary of every target in the project around the working
    directory; empty outside a project.

    Reads only each target's ``binary``, so a writer can refuse to replace one
    without loading (and validating) every target's config.
    """
    found = walk_up_to_root(Path.cwd())
    if found is None:
        return frozenset()
    targets = normalized_targets(
        as_table(read_project_toml(found / "rebrew-project.toml").get("targets", {}), "targets")
    )
    paths = (
        resolve_path(found, data.get("binary"))
        for data in targets.values()
        if isinstance(data, dict)
    )
    return frozenset(resolved_path(path) for path in paths if path is not None)


def lint_enum(value: Any, allowed: frozenset[str], field_name: str) -> str:
    """Return a known lint enum value, raising on a typo.

    A misspelled ``naming_convention = "snake-case"`` used to pass load and
    then silently disable the style rule (``!= "none"`` but matches no branch).
    Failing at load matches the env/log-level parsers: the value the
    operator wrote names the rule they meant, so it must not resolve to
    ``"none"`` unnoticed.
    """
    text = as_str(value, "none", field_name)
    if text in allowed:
        return text
    raise ConfigError(f"{field_name} = {text!r} is not one of {', '.join(sorted(allowed))}")


def load_lint_settings(project_raw: Mapping[str, Any]) -> dict[str, Any]:
    """Parse ``[project.lint]`` into ProjectConfig field kwargs."""
    lint_raw = as_table(project_raw.get("lint", {}), "project.lint")
    unknown_lint = set(lint_raw) - KNOWN_LINT_KEYS
    if unknown_lint:
        config_warn(
            f"rebrew-project.toml [project.lint]: unrecognized keys: {', '.join(sorted(unknown_lint))}"
        )
    return {
        "lint_naming_convention": lint_enum(
            lint_raw.get("naming_convention"),
            KNOWN_LINT_NAMING,
            "project.lint.naming_convention",
        ),
        "lint_brace_style": lint_enum(
            lint_raw.get("brace_style"),
            KNOWN_LINT_BRACE,
            "project.lint.brace_style",
        ),
        "lint_indent_style": lint_enum(
            lint_raw.get("indent_style"),
            KNOWN_LINT_INDENT,
            "project.lint.indent_style",
        ),
        "lint_max_line_length": non_negative_int(
            lint_raw.get("max_line_length"),
            DEFAULT_LINT_MAX_LINE_LENGTH,
            "project.lint.max_line_length",
        ),
    }


def apply_compile_cache_config(cfg: ProjectConfig, raw: dict[str, Any]) -> None:
    """The shared owner for full-config and build-driver cache settings."""
    # Store is pluggable (rebrew.cache_backends entry points); keying is
    # fixed. Unknown keys warn; an unknown or empty *backend* fails here,
    # not at the first compile.
    cache_raw = as_table(raw.get("cache", {}), "cache")
    unknown_cache = set(cache_raw) - KNOWN_CACHE_KEYS
    if unknown_cache:
        config_warn(
            f"rebrew-project.toml [cache]: unrecognized keys: {', '.join(sorted(unknown_cache))}"
        )
    if "backend" in cache_raw:
        backend = as_str(cache_raw.get("backend"), "", "cache.backend").strip()
        if not backend:
            raise ConfigError("rebrew-project.toml [cache].backend must not be empty")
    else:
        backend = "diskcache"
    if backend not in ("diskcache", "null"):
        known_backends = available_cache_backends()
        if backend not in known_backends:
            raise ConfigError(
                f"rebrew-project.toml [cache].backend = {backend!r} is not a "
                f"registered backend (known: {', '.join(known_backends)})"
            )
    cfg.cache_backend = backend

    if "size_limit_mib" in cache_raw:
        raw_size = cache_raw.get("size_limit_mib")

        size_mib = try_parse_int(raw_size) if raw_size is not None else None
        if size_mib is None:
            raise ConfigError(
                f"rebrew-project.toml [cache].size_limit_mib = {raw_size!r} is not an integer"
            )
        if size_mib < 0:
            raise ConfigError("rebrew-project.toml [cache].size_limit_mib must be >= 0")
        if size_mib > MAX_CACHE_SIZE_LIMIT_MIB:
            config_warn(
                f"Expected at most {MAX_CACHE_SIZE_LIMIT_MIB} for cache.size_limit_mib, "
                f"got {size_mib!r}; clamping to {MAX_CACHE_SIZE_LIMIT_MIB}"
            )
            size_mib = MAX_CACHE_SIZE_LIMIT_MIB
        cfg.cache_size_limit_mib = size_mib


def load_compile_cache_config(root: Path) -> ProjectConfig:
    """Load only cache settings, without unrelated target/binary analysis."""
    cfg = ProjectConfig(root=root)
    apply_compile_cache_config(cfg, load_tomllib(root / "rebrew-project.toml"))
    return cfg


def validate_source_directories(
    root: Path,
    targets: Mapping[str, Any],
    target: str,
    shared_dir: Any = "src/shared",
    *,
    metadata_root: Path | None = None,
    read_backends: tuple[str, ...] | None = None,
    write_backends: tuple[str, ...] | None = None,
) -> None:
    """Reject source roots that cannot have metadata-relative file identities."""
    source_dirs = {
        f"[targets.{name}].reversed_dir": required_path(
            root, data.get("reversed_dir"), f"src/{name}", f"[targets.{name}].reversed_dir"
        )
        for name, data in targets.items()
    }
    if shared_dir is not None and str(shared_dir).strip():
        source_dirs["[project].shared_dir"] = required_path(
            root, shared_dir, "src/shared", "[project].shared_dir"
        )
    if metadata_root is None:
        if read_backends is None:
            try:
                reads, writes = backend_routes(
                    _read_project_toml_cached(root / "rebrew-project.toml").get("metadata", {})
                )
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
        else:
            reads = read_backends
            writes = write_backends if write_backends is not None else ("toml",)
        # A remote store's root is checked on first resolution, keeping config loads offline.
        if "pgsql" in reads:
            return
        metadata_root = ProjectConfig(
            root=root,
            reversed_dir=source_dirs[f"[targets.{target}].reversed_dir"],
            metadata_read_backends=reads,
            metadata_write_backends=writes,
        ).metadata_dir
    metadata_root = _fast_resolved_path(metadata_root)
    checked: set[Path] = set()
    for field_name, directory in source_dirs.items():
        if directory in checked:
            continue
        if not _fast_resolved_path(directory).is_relative_to(metadata_root):
            raise ConfigError(
                f"rebrew-project.toml {field_name} ({directory}) is outside metadata "
                f"directory {metadata_root}; move the store to the project root, "
                "or move the directory under the store"
            )
        checked.add(directory)


def load_config(
    root: Path | str | None = None,
    target: str | None = None,
) -> ProjectConfig:
    """Load rebrew-project.toml.

    Args:
        root: Project root directory.  Auto-detected if ``None``.
        target: Name of the target to load (key under ``[targets]``).
                ``None`` (default) uses ``project.default_target``.

    """
    root = find_root(root)
    toml_path = root / "rebrew-project.toml"
    if not toml_path.exists():
        raise ConfigNotFoundError(f"Config not found: {toml_path}")

    raw = _read_project_toml_cached(toml_path)

    project_raw = as_table(raw.get("project", {}), "project")
    targets_dict = normalized_targets(as_table(raw.get("targets", {}), "targets"))
    global_compiler_raw = as_table(raw.get("compiler", {}), "compiler")

    # --- Validate known keys to catch typos ---
    unknown_top = set(raw) - KNOWN_TOP_KEYS
    if unknown_top:
        config_warn(
            f"rebrew-project.toml: unrecognized top-level keys: {', '.join(sorted(unknown_top))}",
        )
    link_raw_section = as_table(raw.get("link", {}), "link")
    for sec_name, sec, known_keys in (
        ("compiler", global_compiler_raw, KNOWN_COMPILER_KEYS),
        ("project", project_raw, KNOWN_PROJECT_KEYS),
        ("link", link_raw_section, KNOWN_LINK_KEYS),
    ):
        if sec:
            unknown_sec = set(sec) - known_keys
            if unknown_sec:
                config_warn(
                    f"rebrew-project.toml [{sec_name}]: unrecognized keys: {', '.join(sorted(unknown_sec))}",
                )
    # read_project_toml has held every [targets.X] to a table.
    for tgt_name, tgt_data in targets_dict.items():
        if "marker" in tgt_data:
            raise ConfigError(
                f"rebrew-project.toml [targets.{tgt_name}]: marker was replaced by module; "
                "rename the key and retain its existing value"
            )
        unknown_tgt = set(tgt_data) - KNOWN_TARGET_KEYS
        if unknown_tgt:
            config_warn(
                f"rebrew-project.toml [targets.{tgt_name}]: unrecognized keys: {', '.join(sorted(unknown_tgt))}",
            )
        # Compiler settings belong to the selected target. A malformed
        # sibling must fail its own run without poisoning a healthy one.
        sibling_compiler = tgt_data.get("compiler")
        if isinstance(sibling_compiler, dict) and sibling_compiler:
            unknown_target_compiler = set(sibling_compiler) - KNOWN_COMPILER_KEYS
            if unknown_target_compiler:
                config_warn(
                    f"rebrew-project.toml [targets.{tgt_name}.compiler]: "
                    f"unrecognized keys: {', '.join(sorted(unknown_target_compiler))}",
                )

    if not targets_dict:
        raise ConfigKeyError("rebrew-project.toml has no [targets] section")
    all_target_names = list(targets_dict)
    for tgt_key in all_target_names:
        if not _is_fast_valid_target_name(tgt_key):
            validate_target_name(tgt_key, f"rebrew-project.toml [targets] key {tgt_key!r}")

    global_compiler = global_compiler_raw

    if target is None:
        target = project_default_target(raw)
        if target is None:
            raise ConfigKeyError(
                "rebrew-project.toml [project] is missing 'default_target'. "
                f'Add: default_target = "{all_target_names[0]}"'
            )
    # NFC like the keys: a name copied off macOS arrives NFD and would
    # compare as missing. ASCII target names are already NFC.
    if not target.isascii():
        target = unicodedata.normalize("NFC", target)
    if target not in targets_dict:
        raise ConfigKeyError(
            f"Target '{target}' not found in rebrew-project.toml. Targets: {', '.join(all_target_names)}"
        )
    tgt = targets_dict[target]
    target_compiler = as_table(tgt.get("compiler", {}), f"targets.{target}.compiler")
    compiler = {**global_compiler, **target_compiler}
    compiler_runner, compiler_command = split_compiler_runner(compiler)
    execution_backend = compiler.get("execution_backend", "")
    if "execution_backend" in compiler and (
        not isinstance(execution_backend, str)
        or (
            execution_backend not in _FAST_EXECUTION_BACKENDS
            and execution_backend not in COMPILER_EXECUTION_BACKENDS
        )
    ):
        raise ConfigError(EXECUTION_BACKEND_ERROR)
    backend_label = "compiler.execution_backend"
    # A per-machine override: a checkout shared across hosts (e.g. unshare on
    # Linux, podman on macOS) need not edit its tracked project file.
    override_backend = os.environ.get("REBREW_EXECUTION_BACKEND", "").strip()
    if override_backend:
        if (
            override_backend not in _FAST_EXECUTION_BACKENDS
            and override_backend not in COMPILER_EXECUTION_BACKENDS
        ):
            raise ConfigError(
                f"{EXECUTION_BACKEND_ERROR} (got REBREW_EXECUTION_BACKEND={override_backend!r})"
            )
        execution_backend = override_backend
        backend_label = "REBREW_EXECUTION_BACKEND"
    environment_backend = os.environ.get("REBREW_CONTAINER_RUNTIME", "").strip()
    if environment_backend and environment_backend != "unshare":
        # Fail at load, not at the first container run. ``unshare`` is an
        # execution backend, not a container frontend.
        from rebrew.utils import container_backend

        container_backend(environment_backend)
    if environment_backend and not execution_backend and environment_backend in CONTAINERD_SHIMS:
        execution_backend = environment_backend
        backend_label = "REBREW_CONTAINER_RUNTIME"

    sources = tgt

    # --- Validate value types for known fields ---
    # A typo'd format or arch fails; pe / x86_32 fallbacks would misread the binary.
    target_prefix = f"rebrew-project.toml [targets.{target}]: "
    fmt_val = _check_known(tgt.get("format", "pe"), KNOWN_FORMATS, "format", prefix=target_prefix)
    arch_name = _check_known(tgt.get("arch", "x86_32"), ARCH_PRESETS, "arch", prefix=target_prefix)

    # A typo'd profile fails too (an msvc-6.0 fallback would let `rebrew test`
    # demote earned STATUS). Valid = registered toolchain (plugins register via
    # rebrew.registry). `rebrew cfg target set-compiler` edits the TOML without
    # loading it, so a bad profile stays repairable.
    raw_profile = compiler.get("profile", "msvc-6.0")
    if isinstance(raw_profile, str) and raw_profile.strip() in BUILTIN_MSVC_PROFILES:
        profile_val = raw_profile.strip()
    else:
        from rebrew.compiler.toolchain import TOOLCHAINS

        profile_val = _check_known(
            raw_profile,
            TOOLCHAINS,
            "profile",
            prefix="rebrew-project.toml [compiler]: ",
        )

    # An unknown arch fails later in validate() (ConfigError naming known
    # arches); arch_pointer_size/arch_padding_bytes fall back until then.
    bin_rel = tgt.get("binary")
    if bin_rel is None:
        raise ConfigKeyError(f"Target '{target}' in rebrew-project.toml is missing 'binary' path")
    if isinstance(bin_rel, str) and not bin_rel.strip():
        raise ConfigKeyError(f"Target '{target}' in rebrew-project.toml has empty 'binary' path")
    resolved_bin = resolve_path(root, bin_rel)
    if resolved_bin is None:
        raise ConfigKeyError(f"Target '{target}' in rebrew-project.toml has invalid 'binary' path")
    bin_path: Path = resolved_bin

    reversed_dir = required_path(
        root, sources.get("reversed_dir"), f"src/{target}", f"[targets.{target}].reversed_dir"
    )
    # Shared sources: one root scanned for every target (one .c serving several
    # binaries via per-version anchors / #ifdefs). Explicitly empty = None (off).
    shared_dir_raw = project_raw.get("shared_dir", "src/shared")
    if shared_dir_raw is None or not str(shared_dir_raw).strip():
        shared_dir = None
    else:
        shared_dir = required_path(root, shared_dir_raw, "src/shared", "[project].shared_dir")
    bin_dir = required_path(
        root, sources.get("bin_dir"), f"bin/{target}", f"[targets.{target}].bin_dir"
    )
    output_dir = required_path(
        root, project_raw.get("output_dir"), "output", "[project].output_dir"
    )

    # A registered non-MSVC profile gets no MSVC directory default: an image
    # backend bind-mounts these paths, creating them in the project.
    if profile_val in BUILTIN_MSVC_PROFILES:
        msvc_dir_defaults = True
    else:
        from rebrew.compiler.toolchain import profile_family

        msvc_dir_defaults = profile_family(profile_val) in ("", "msvc")

    if compiler.get("includes") is None or compiler.get("libs") is None:
        from rebrew.compiler.toolchain import resolve_msvc_toolchain

        msvc_layout: tuple[str, str, str] | None = resolve_msvc_toolchain(root, profile_val)
    else:
        msvc_layout = None

    # Explicitly empty includes/libs means "no extra dir" (MinGW, MSVC repacks
    # without Lib); a missing key uses the default path.
    def _compiler_dir_path(key: str, default_rel: str, layout_idx: int) -> Path:
        raw = compiler.get(key)
        if raw is not None and not isinstance(raw, str):
            raise ConfigError(f"rebrew-project.toml compiler.{key} must be a path string")
        if (raw is not None and not raw.strip()) or (raw is None and not msvc_dir_defaults):
            return Path()
        default_dir = (
            msvc_layout[layout_idx]
            if msvc_layout is not None and msvc_layout[layout_idx]
            else default_rel
        )
        resolved = required_path(root, raw, default_dir, f"compiler.{key}")
        # No project tools/ (no --link-tools-from): fall back to the install's
        # vendored tree. Project-relative defaults only; explicit absolute paths stay.
        if not resolved.exists():
            alt = install_tool_alt(resolved, root)
            if alt is not None:
                return alt
        return resolved

    compiler_includes = _compiler_dir_path(
        "includes", "toolchain/msvc/6.0-win32/source/VC98/Include", 1
    )
    compiler_libs = _compiler_dir_path("libs", "toolchain/msvc/6.0-win32/source/VC98/Lib", 2)

    source_ext = parse_source_ext(tgt.get("source_ext", ".c"))

    defines = parse_defines(tgt.get("defines"), f"targets.{target}.defines")

    # A typo'd ghidra_backend fails instead of silently using the other transport.
    ghidra_backend_val = _check_known(
        tgt.get("ghidra_backend", "reva"),
        ("reva", "cli"),
        "ghidra_backend",
        prefix=target_prefix,
        sort=False,
    )

    # Remote recompile URL: env wins when present (even if empty); otherwise TOML
    if "REBREW_RECOMPILE_URL" in os.environ:
        recompile_raw = os.environ["REBREW_RECOMPILE_URL"].strip()
        recompile_label = "REBREW_RECOMPILE_URL"
        recompile_from_project = False
    else:
        recompile_raw = as_str(compiler.get("recompile_url"), "", "compiler.recompile_url").strip()
        recompile_label = "compiler.recompile_url"
        recompile_from_project = bool(recompile_raw)
    recompile_url_val = validate_http_url(recompile_raw, recompile_label) if recompile_raw else ""
    if recompile_url_val and execution_backend in ("unshare", "host", *CONTAINERD_SHIMS):
        # Name where the backend came from: a worker's environment is not the
        # tenant's project file.
        raise ConfigError(
            f"{backend_label} = {execution_backend} conflicts with remote recompile "
            f"({recompile_label})"
        )

    # Every target: a sibling's bad module must not wait for ``--target`` or
    # leak a blank or unsplittable module into ``target_modules``.
    modules_by_target = {
        n: target_module_value(
            t.get("module") if isinstance(t, dict) else None,
            n,
            f"targets.{n}.module",
        )
        for n, t in targets_dict.items()
        if isinstance(n, str)
    }

    # Every target's external libraries and library_modules: a LIBRARY row
    # belongs to whichever target links the archive.
    all_library_modules: set[str] = set()
    all_defines: set[str] = set()
    for _name, _t in targets_dict.items():
        if not isinstance(_t, dict):
            continue
        all_defines.update(
            define.partition("=")[0]
            for define in parse_defines(_t.get("defines"), f"targets.{_name}.defines")
        )
        if "library_modules" in _t:
            all_library_modules.update(parse_str_list(_t["library_modules"], "library_modules"))
            all_library_modules.discard("")
        _ext = _t.get("external_libs")
        if isinstance(_ext, dict) and _ext:
            all_library_modules.update(_ext)
            all_library_modules.discard("")

    # Resolve [metadata] routes once so both cfg and validate_source_directories
    # share them without re-reading rebrew-project.toml.
    raw_metadata = raw.get("metadata")
    fast_routes = _fast_backend_routes({} if raw_metadata is None else raw_metadata)
    if fast_routes is not None:
        metadata_reads, metadata_writes = fast_routes
    else:
        try:
            metadata_reads, metadata_writes = backend_routes(raw_metadata)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc

    inventory_file = (
        as_str(tgt["inventory_file"], "", f"targets.{target}.inventory_file")
        if "inventory_file" in tgt
        else ""
    )
    if not inventory_file and len(targets_dict) > 1:
        resolved_rev = _fast_resolved_path(reversed_dir)
        shared_reversed_dir = any(
            other_name != target
            and isinstance(other_data, dict)
            and not str(other_data.get("inventory_file") or "").strip()
            and _fast_resolved_path(
                required_path(
                    root,
                    other_data.get("reversed_dir"),
                    f"src/{other_name}",
                    f"[targets.{other_name}].reversed_dir",
                )
            )
            == resolved_rev
            for other_name, other_data in targets_dict.items()
        )
    else:
        shared_reversed_dir = False

    binsync_state_raw = (
        as_str(tgt["binsync_state_dir"], "", f"targets.{target}.binsync_state_dir")
        if "binsync_state_dir" in tgt
        else ""
    )

    cfg = ProjectConfig(
        root=root,
        target_name=target or "",
        target_binary=bin_path,
        binary_format=fmt_val,
        arch=arch_name,
        reversed_dir=reversed_dir,
        shared_dir=shared_dir,
        bin_dir=bin_dir,
        # Derived when blank: raw upper() ("SERVER.DLL") matches no annotation
        # module and would filter everything out of verify/todo/status.
        module=modules_by_target[target],
        address_comments=parse_address_comment_format(
            project_raw.get("address_comments"), tgt.get("address_comments")
        ),
        r2_bogus_vas=(
            parse_int_list(tgt["r2_bogus_vas"], "r2_bogus_vas") if "r2_bogus_vas" in tgt else []
        ),
        check_known_bindings=(
            _as_bool(tgt["check_known_bindings"], f"targets.{target}.check_known_bindings")
            if "check_known_bindings" in tgt
            else False
        ),
        content_window=(
            _content_window(tgt["content_window"], target)
            if "content_window" in tgt
            else DEFAULT_CONTENT_WINDOW
        ),
        # project-level defaults
        metadata_backend=metadata_reads[0],
        metadata_read_backends=metadata_reads,
        metadata_write_backends=metadata_writes,
        project_name=as_str(project_raw["name"], "", "project.name")
        if "name" in project_raw
        else "",
        default_jobs=(
            _fast_positive_int(
                project_raw["jobs"],
                DEFAULT_PROJECT_JOBS,
                "project.jobs",
                maximum=MAX_PROJECT_JOBS,
            )
            if "jobs" in project_raw
            else DEFAULT_PROJECT_JOBS
        ),
        output_dir=output_dir,
        raw_link=(
            required_path(root, tgt.get("raw_link"), "", f"targets.{target}.raw_link")
            if "raw_link" in tgt
            else None
        ),
        # compiler
        compiler_profile=profile_val,
        compiler_command=compiler_command,
        compiler_runner=compiler_runner,
        execution_backend=execution_backend,
        compiler_includes=compiler_includes,
        compiler_libs=compiler_libs,
        # User-facing defaults (optimization/codegen). base_cflags are always-on
        # flags prepended by compile_to_obj; they must stay separate.
        cflags=as_str(compiler["cflags"], "", "compiler.cflags") if "cflags" in compiler else "",
        cflags_explicit="cflags" in compiler,
        cflags_presets=merge_cflags_presets(
            global_compiler, target_compiler, target_name=target or ""
        ),
        defines=defines,
        base_cflags=as_str(
            compiler.get("base_cflags"),
            # The MSVC default (/nologo /c /MT) breaks posix-style compilers;
            # match init's base_cflags = "" so hand-written tomls work.
            "" if profile_flags_style(profile_val) == "posix" else "/nologo /c /MT",
            "compiler.base_cflags",
        ),
        compile_timeout=(
            _fast_positive_int(
                compiler["timeout"],
                DEFAULT_COMPILE_TIMEOUT,
                "compiler.timeout",
                maximum=MAX_COMPILE_TIMEOUT,
            )
            if "timeout" in compiler
            else DEFAULT_COMPILE_TIMEOUT
        ),
        recompile_url=recompile_url_val,
        recompile_url_from_project=recompile_from_project,
        recompile_emit_assembly=(
            _as_bool(compiler["recompile_emit_assembly"], "compiler.recompile_emit_assembly")
            if "recompile_emit_assembly" in compiler
            else False
        ),
        recompile_retries=(
            _fast_non_negative_int(
                compiler["recompile_retries"],
                DEFAULT_RECOMPILE_RETRIES,
                "compiler.recompile_retries",
                maximum=MAX_RECOMPILE_RETRIES,
            )
            if "recompile_retries" in compiler
            else DEFAULT_RECOMPILE_RETRIES
        ),
        recompile_concurrency=(
            _fast_positive_int(
                compiler["recompile_concurrency"],
                DEFAULT_RECOMPILE_CONCURRENCY,
                "compiler.recompile_concurrency",
                maximum=MAX_RECOMPILE_CONCURRENCY,
            )
            if "recompile_concurrency" in compiler
            else DEFAULT_RECOMPILE_CONCURRENCY
        ),
        # project-specific
        iat_thunks=(parse_int_list(tgt["iat_thunks"], "iat_thunks") if "iat_thunks" in tgt else []),
        dll_exports=(parse_hex_dict(tgt["dll_exports"]) if "dll_exports" in tgt else {}),
        ignored_symbols=(
            parse_str_list(tgt["ignored_symbols"], "ignored_symbols")
            if "ignored_symbols" in tgt
            else []
        ),
        library_modules=(
            set(parse_str_list(tgt["library_modules"], "library_modules"))
            if "library_modules" in tgt
            else set()
        ),
        # Library modules are upper-case ("D3DX8"); normalize so lookups
        # against parsed annotations never miss on spelling. An ELF library
        # keeps the name of its file ("libc.so.6").
        external_libs=(
            {
                k if is_elf_library_name(k) else k.upper(): v
                for k, v in parse_str_dict(tgt["external_libs"], "external_libs").items()
            }
            if "external_libs" in tgt
            else {}
        ),
        external_ranges=(
            _fast_parse_va_ranges(tgt["external_ranges"], f"targets.{target}.external_ranges")
            if "external_ranges" in tgt
            else []
        ),
        accepted_operands=(
            parse_accepted_operands(tgt["accepted_operands"], f"targets.{target}.accepted_operands")
            if "accepted_operands" in tgt
            else []
        ),
        crt_sources=(
            parse_str_dict(tgt["crt_sources"], "crt_sources") if "crt_sources" in tgt else {}
        ),
        source_ext=source_ext,
        ghidra_program_path=(
            as_str(tgt["ghidra_program_path"], "", f"targets.{target}.ghidra_program_path")
            if "ghidra_program_path" in tgt
            else ""
        ),
        ghidra_backend=ghidra_backend_val,
        # Project-relative, as `rebrew metadata backup` reads it: a run from a
        # subdirectory must not export into <cwd>/<dir>.
        binsync_state_dir=(
            str(root / Path(binsync_state_raw).expanduser()) if binsync_state_raw else ""
        ),
        binsync_user=(
            as_str(tgt["binsync_user"], "", f"targets.{target}.binsync_user")
            if "binsync_user" in tgt
            else ""
        ),
        inventory_file=inventory_file,
        shared_reversed_dir=shared_reversed_dir,
        all_targets=all_target_names,
        target_modules=set(modules_by_target.values()),
        all_library_modules=all_library_modules,
        all_defines=all_defines,
        # lint configuration — validated enums; unknown keys warn like other sections
        **(load_lint_settings(project_raw) if "lint" in project_raw else {}),
    )

    if "pgsql" not in metadata_reads:
        validate_source_directories(
            root,
            targets_dict,
            target,
            shared_dir_raw,
            metadata_root=cfg.metadata_dir,
            read_backends=metadata_reads,
            write_backends=metadata_writes,
        )

    if not cfg.crt_sources:
        cfg.crt_sources = detect_crt_sources(root)

    if cfg.target_binary.exists():
        layout = detect_binary_layout(
            cfg.target_binary,
            fmt=cfg.binary_format,
            root=root,
            target=str(getattr(cfg, "target_name", "") or ""),
        )
        cfg.image_base = layout["image_base"]
        cfg.text_va = layout["text_va"]
    else:
        # A typo'd/missing binary path silently leaves image_base/text_va at 0,
        # which surfaces later as baffling byte-offset math.  Warn at load time.
        config_warn(
            f"target binary not found: {cfg.target_binary}; "
            "image_base/text_va auto-detection skipped"
        )

    # --- [link] section: byte-identical PE reconstruction settings ---
    link_raw = link_raw_section
    if link_raw:

        def _opt_str(key: str) -> str | None:
            v = link_raw.get(key)
            if v is None or isinstance(v, str):
                return v
            # Unquoted (linker_version = 6.0) is a TOML float, not the string
            # --fix-headers matches. Fail at load: a silent drop looks like an
            # unexplained parity mismatch.
            raise ConfigError(f"Expected string for link.{key}, got {v!r}; quote the version")

        tsaware_raw = link_raw.get("tsaware")
        if tsaware_raw is None:
            tsaware_val: bool | None = None
        elif isinstance(tsaware_raw, bool):
            tsaware_val = tsaware_raw
        else:
            # Match _as_bool: reject stringy "false" (bool("false") is True).
            raise ConfigError(
                f"Expected boolean for link.tsaware, got {tsaware_raw!r}; "
                "write a TOML boolean (true/false)"
            )

        cfg.link = LinkConfig(
            file_align=parse_optional_int(link_raw.get("file_align"), "link.file_align"),
            stack_reserve=parse_optional_int(link_raw.get("stack_reserve"), "link.stack_reserve"),
            stack_commit=parse_optional_int(link_raw.get("stack_commit"), "link.stack_commit"),
            tsaware=tsaware_val,
            linker_version=_opt_str("linker_version"),
            os_version=_opt_str("os_version"),
            subsystem_version=_opt_str("subsystem_version"),
            timestamp=parse_optional_int(link_raw.get("timestamp"), "link.timestamp"),
        )
        # link.file_align is informational (VC6 /ALIGN cannot raise FileAlignment;
        # pe_headers.PATCHABLE, which parity iterates, excludes it): warn.
        if cfg.link.file_align is not None:
            config_warn(
                "link.file_align is informational only; FileAlignment cannot be "
                "patched into the header (it needs a relink) and is not applied by "
                "round-trip --fix-headers"
            )
        if (
            cfg.link.stack_reserve is not None
            and cfg.link.stack_commit is not None
            and cfg.link.stack_commit > cfg.link.stack_reserve
        ):
            raise ConfigError(
                "rebrew-project.toml link.stack_commit "
                f"({cfg.link.stack_commit}) exceeds link.stack_reserve "
                f"({cfg.link.stack_reserve}); the Windows loader rejects that image"
            )

    # --- [llm] section: optional LLM-assisted GA seeding ---
    # A present env var wins for endpoint, model, key, and budgets (empty
    # included, matching [compiler] recompile_url); otherwise TOML.
    llm_raw = as_table(raw.get("llm", {}), "llm") if "llm" in raw else {}
    if llm_raw:
        unknown_llm = set(llm_raw) - KNOWN_LLM_KEYS
        if unknown_llm:
            config_warn(
                f"rebrew-project.toml [llm]: unrecognized keys: {', '.join(sorted(unknown_llm))}"
            )

    raw_endpoint = (
        as_str(llm_raw["endpoint"], "", "llm.endpoint").strip() if "endpoint" in llm_raw else ""
    )
    # Present env wins (empty disables seeding for the run), matching
    # recompile_url and the api_key/budget knobs beside it. An env-named
    # host is the operator's own, so llm_endpoint_from_project stays False
    # and the env key may go there without the project-endpoint opt-in.
    if "REBREW_LLM_ENDPOINT" in os.environ:
        env_endpoint = os.environ["REBREW_LLM_ENDPOINT"].strip()
        cfg.llm_endpoint = (
            validate_http_url(env_endpoint, "REBREW_LLM_ENDPOINT") if env_endpoint else ""
        )
    elif raw_endpoint:
        cfg.llm_endpoint = validate_http_url(raw_endpoint, "llm.endpoint")
        cfg.llm_endpoint_from_project = True
    else:
        cfg.llm_endpoint = ""

    toml_api_key = (
        as_str(llm_raw["api_key"], "", "llm.api_key").strip() if "api_key" in llm_raw else ""
    )
    if toml_api_key:
        config_warn(
            "[llm].api_key is set in rebrew-project.toml; prefer "
            "REBREW_LLM_API_KEY in the environment so the key is not committed"
        )
    if "REBREW_LLM_API_KEY" in os.environ:
        cfg.llm_api_key = os.environ["REBREW_LLM_API_KEY"].strip()
    else:
        cfg.llm_api_key = toml_api_key

    toml_model = as_str(llm_raw["model"], "", "llm.model").strip() if "model" in llm_raw else ""
    # Present env wins (empty clears the TOML pin; the built-in default
    # applies), matching endpoint/api_key/budgets above. An operator
    # blanking the var must not silently keep billing the project's model.
    if "REBREW_LLM_MODEL" in os.environ:
        cfg.llm_model = os.environ["REBREW_LLM_MODEL"].strip()
    else:
        cfg.llm_model = toml_model

    if cfg.llm_model:
        validate_llm_model(cfg.llm_model)

    if cfg.llm_api_key:
        if not cfg.llm_endpoint:
            config_warn(
                "[llm].api_key is set but [llm].endpoint is empty; "
                "set endpoint (or REBREW_LLM_ENDPOINT) or LLM seeding stays disabled"
            )
        elif not is_key_safe_endpoint(cfg.llm_endpoint):
            raise ConfigError(insecure_endpoint_message(from_project=cfg.llm_endpoint_from_project))

    # Parsed (the LLM budget `rebrew cfg effective` reports); bad values raise
    # ConfigError at startup, not at the first billed request. A present env
    # knob wins over the [llm] field, as for [compiler] recompile_url.
    if "max_requests" in llm_raw or "REBREW_LLM_MAX_REQUESTS" in os.environ:
        cfg.llm_max_requests = llm_max_requests(
            llm_budget_value(llm_raw, "max_requests", "REBREW_LLM_MAX_REQUESTS")
        )
    if "max_tokens" in llm_raw or "REBREW_LLM_MAX_TOKENS" in os.environ:
        cfg.llm_max_tokens = llm_max_tokens(
            llm_budget_value(llm_raw, "max_tokens", "REBREW_LLM_MAX_TOKENS")
        )
    if "timeout" in llm_raw or "REBREW_LLM_TIMEOUT" in os.environ:
        cfg.llm_timeout = llm_timeout(llm_budget_value(llm_raw, "timeout", "REBREW_LLM_TIMEOUT"))

    # --- [cache] section: compile-cache backend selection ---
    if "cache" in raw:
        apply_compile_cache_config(cfg, raw)

    cfg.validate()
    # Affinity cap: a pinned process (taskset/cgroup cpuset) must not run more
    # local compile workers than usable cores (``available_cpus``:
    # sched_getaffinity/process_cpu_count). Remote compiles wait on the
    # service, not a core, so ``jobs`` with a recompile URL and
    # ``recompile_concurrency`` keep their values; explicit --jobs wins.
    if not cfg.recompile_url:
        cfg.default_jobs = min(cfg.default_jobs, _available_cpus())
    limit = worker_jobs_limit()
    if limit is not None:
        cfg.default_jobs = min(cfg.default_jobs, limit)
        cfg.recompile_concurrency = min(cfg.recompile_concurrency, limit)
    return cfg


#: Child-command variable a shared worker sets to its ``--max-jobs``.
WORKER_MAX_JOBS_ENV = "REBREW_WORKER_MAX_JOBS"
_WORKER_MAX_JOBS: ContextVar[int | None] = ContextVar("worker_max_jobs", default=None)


@contextmanager
def worker_max_jobs(limit: int) -> Generator[None]:
    """Clamp the parallel jobs and concurrent remote compiles of configs loaded in this call."""
    token = _WORKER_MAX_JOBS.set(limit)
    try:
        yield
    finally:
        _WORKER_MAX_JOBS.reset(token)


def worker_jobs_limit() -> int | None:
    """The shared worker's job limit for this call or child command, ``None`` outside one.

    A project's ``[project] jobs`` and ``[compiler] recompile_concurrency``
    are clamped to it by :func:`load_config`; a command an analyst runs keeps
    the project's values.
    """
    limit = _WORKER_MAX_JOBS.get()
    if limit is not None:
        return limit
    text = os.environ.get(WORKER_MAX_JOBS_ENV)
    if text is None:
        return None
    # ASCII digits only (``"²".isdigit()`` passes but ``int()`` raises).
    # Bound significant digits before ``int()``: a megabyte of zeros past
    # ``sys.get_int_max_str_digits()`` raises ValueError from the conversion
    # instead of a ConfigError naming the knob, and a shorter-but-huge digit
    # string past the ceiling is a typo that must not feed a semaphore.
    # Ceiling MAX_OPS_CONCURRENCY (1024) matches ``rebrew cfg effective`` and
    # ``[project] jobs``.
    significant = text.lstrip("0") if text.isascii() else text
    if (
        not text.isascii()
        or not text.isdigit()
        or len(significant) > len(str(MAX_OPS_CONCURRENCY))
        or not 1 <= int(significant or "0") <= MAX_OPS_CONCURRENCY
    ):
        raise ConfigError(
            f"{WORKER_MAX_JOBS_ENV} must be a positive integer <= {MAX_OPS_CONCURRENCY}, "
            f"got {text!r}"
        )
    return int(significant or "0")


def compiler_dir(value: Path | str | None) -> str:
    """A configured compiler directory as a flag or env value, ``""`` if unset.

    ``compiler.includes`` and ``compiler.libs`` may be explicitly empty
    ("no extra dir"). The loader stores that as a Path with no parts. Return
    an empty string so callers do not add the current directory as an include
    or library path.
    """
    if value is None:
        return ""
    text = str(value)
    return text if Path(text).parts else ""
