"""Configuration constants, architecture presets, warning helpers, and LinkConfig."""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass
from typing import TypedDict
lazy from collections.abc import Generator, Mapping
lazy from pathlib import Path

lazy from rebrew.compiler.toolchain_spec import FlagsStyle
lazy from rebrew.metadata.storage import metadata_write_lock
lazy from rebrew.utils import (
    console,
    error_text,
    untrusted_text,
)
lazy from rebrew.workspace.config import CONFIG_NAME


class ConfigWarning(UserWarning):
    """Config problem already printed to stderr by :func:`config_warn`.

    :func:`rebrew.cli.run_cli` ignores this category so a CLI run shows each
    warning once, not a second time through Python's warning display.
    """


def config_warn(msg: str) -> None:
    """Emit a ConfigWarning and print a user-facing config warning to stderr."""
    import warnings

    warnings.warn(msg, ConfigWarning, stacklevel=2)
    # Quotes rebrew-project.toml values: render literally (no markup, no ESC).
    console.print(f"[yellow]warning:[/yellow] {error_text(untrusted_text(msg))}")


# ---------------------------------------------------------------------------
# Canonical project filenames and env-var names
#
# Defined in config (importable by every module) to avoid cycles with higher
# layers (``rebrew.metadata.functions``, ``rebrew.compiler.toolchain``,
# ``rebrew.skills``).
# ---------------------------------------------------------------------------

METADATA_FILENAME = "rebrew-functions.toml"
"""Function metadata TOML, read and written through ``ProjectConfig.metadata_dir``."""


@contextlib.contextmanager
def project_toml_lock(root: Path | str) -> Generator[Path]:
    """Hold the ``rebrew-project.toml`` read-modify-write lock and yield its path.

    Hold it across read, edit and write so concurrent edits keep each other's
    changes. Uses TOML file locking whatever the metadata backend.
    """
    root_path = Path(root)
    with metadata_write_lock(root_path, CONFIG_NAME):
        yield root_path / CONFIG_NAME


TOOLCHAIN_OVERLAY_ENV = "REBREW_TOOLCHAIN_OVERLAY_DIR"
"""Env var naming a directory of project-level toolchain ``*.toml`` overlays.

Each file holds one or more ``name = { … }`` tables of :class:`ToolchainSpec`
fields: the project-level overlay that adds custom compilers without touching
rebrew source.
"""

REBREW_SKILLS_DIR_ENV = "REBREW_SKILLS_DIR"
"""Env var naming a directory of user/community skills (one SKILL.md dir per
skill).  Unset means packaged skills only."""

REBREW_FLIRT_SIGS_DIR_ENV = "REBREW_FLIRT_SIGS_DIR"
"""Env var naming the recondb checkout (``*.sig``/``*.pat`` files).

Absent from the environment the sibling checkout is used.  A wrong value here
is the quiet kind of misconfiguration: the loader skips a directory that is not
one, so signature matching silently runs on fewer patterns."""

REBREW_PROJECTS_ROOT_ENV = "REBREW_PROJECTS_ROOT"
"""Env var naming the directory ``tools/audit_projects.py`` scans.  Without it
the audit walks the parent of the rebrew checkout, so a wrong value reports
zero projects rather than failing."""

LLM_PROJECT_ENDPOINT_TRUST_ENV = "REBREW_LLM_ALLOW_PROJECT_ENDPOINT"
"""Env var opting in to sending the env LLM key to a project-supplied
``[llm].endpoint``.  A cloned project file names the destination, so the
refusal is the default and this is the only way past it.  Parsed by
:func:`parse_env_bool`, so ``0``/``false``/``no``/``off`` keep the refusal."""

RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV = "REBREW_RECOMPILE_ALLOW_PROJECT_ENDPOINT"
"""Env var opting in to sending ``REBREW_RECOMPILE_API_KEY`` to a
project-supplied ``[compiler] recompile_url``.  A cloned project file names
the destination, so the refusal is the default and this is the only way past
it.  Parsed by :func:`parse_env_bool`, so negated spellings keep the refusal."""

DECOMPME_API_ENV = "REBREW_DECOMPME_API"
"""Env var naming the decomp.me instance to upload to.

The scratch claim token the server issues is printed and kept in the upload
ledger, so the host that receives it is worth pinning once in the environment
instead of retyping ``--api`` per invocation.  A set-but-empty value is read as
unset (the flag's own value then applies), so a leftover blank export does not
break every upload."""


KUNA_SPECS_ENV = "KUNA_SPECS"
"""Env var naming a SLEIGH specs root the host ``kuna`` binary reads in place of its own.

The one documented directory knob outside the ``REBREW_`` namespace: kuna
reads it itself, and a value that is not a directory fails every decompile,
so it is checked like every other path knob and kept from kuna.  Read by
:mod:`rebrew.decompiler`, and reported by ``rebrew cfg effective``."""

XVFB_DISPLAY_ENV = "REBREW_XVFB_DISPLAY"
"""Env var recording the display rebrew's Xvfb lives on.  Written by
:mod:`rebrew.compiler.headless`; an operator may pin it, and only a local ``:N`` /
``:N.S`` display can ever be adopted."""

ALLOW_PRIVATE_DOWNLOAD_ENV = "REBREW_OPS_ALLOW_PRIVATE_DOWNLOAD"
"""Env var opting ``rebrew ops`` downloads of presigned URLs to private hosts.

Unset/empty keeps the SSRF refusal; a truthy value disables it.  Parsed
strictly by :func:`parse_env_bool`, so ``0``/``false``/``no``/``off`` keep the
refusal and a typo raises instead of silently granting the bypass."""

STRICT_REPLIES_ENV = "REBREW_OPS_STRICT_REPLIES"
"""Env var making an op fail on a reply member its declaration does not name.

Set (to ``1``) by rebrew's test suite, so a member a reply builder adds and
``rebrew.ops.replies`` does not declare fails the test that builds it.  Unset, the
member is dropped and logged.  Parsed by :func:`parse_env_bool`."""

GHIDRA_MCP_ENDPOINT_ENV = "REBREW_GHIDRA_MCP_ENDPOINT"
"""Env var naming the ReVa MCP endpoint of a Ghidra the ``ghidra`` decompiler uses.

Unset/empty: ``rebrew ops`` offers no ``ghidra`` decompiler, and ``rebrew
decompile`` and ``rebrew doctor`` use :data:`rebrew.ghidra.DEFAULT_MCP_ENDPOINT`.
A set value must be an ``http(s)`` URL with a host and without credentials."""

OTLP_ENDPOINT_ENV = "REBREW_OTLP_ENDPOINT"
"""Env var holding the OTLP/HTTP collector base URL for trace export.

Unset/empty leaves export off.  A set value must be an ``http(s)`` URL with a
host and no credentials; validated by :func:`validate_http_url` at telemetry
setup and in ``env_knob_errors``.  Plain ``http://`` to a non-loopback host is
refused unless :data:`OTLP_ALLOW_HTTP_ENV` is set."""

OTLP_ALLOW_HTTP_ENV = "REBREW_OTLP_ALLOW_HTTP"
"""Env var letting :data:`OTLP_ENDPOINT_ENV` be plain ``http://`` to a non-loopback host.

For an in-cluster collector behind a network policy.  Unset/empty keeps the
refusal; parsed strictly by :func:`parse_env_bool`.  When it lets an endpoint
through, the process logs one warning naming it at telemetry setup."""

#: A local X display, the only form :mod:`rebrew.compiler.headless` can resolve: the
#: socket probe and the ``/proc`` scan both key on ``/tmp/.X11-unix/X<n>``.
ENV_DISPLAY_RE = re.compile(r":\d+(?:\.\d+)?")

KEY_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")

#: Host label validators shared by env/ops entry points, compiled once.
HOSTNAME_RE = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?")
SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")

# ---------------------------------------------------------------------------
# Canonical filename for the function structure cache
# ---------------------------------------------------------------------------

FUNCTION_STRUCTURE_JSON = "function_structure.json"
"""Tool-agnostic structural cache: ``[{va, size, name?}]``.

Function *boundaries* (VA + size) from any RE tool (Ghidra, radare2, rizin).
Names are hints used only without a source annotation, which always wins.
"""

#: Seconds before a compile subprocess is killed. Single source for the
#: ``ProjectConfig.compile_timeout`` default, the ``[compiler] timeout``
#: fallback, and ``getattr(cfg, ...)`` fallbacks in ``rebrew.compiler.compile``.
DEFAULT_COMPILE_TIMEOUT = 60

#: Default ``[project] jobs``. Single source for ``ProjectConfig.default_jobs``,
#: the ``[project] jobs`` fallback, and the value ``rebrew init`` writes.
DEFAULT_PROJECT_JOBS = 4

#: Default ``[targets.<name>] content_window``: the minimum run of reference
#: bytes found anywhere in the rebuild that counts as matching content
#: (``rebrew binary ne-compare`` and the ``rebrew status`` NE file score).
DEFAULT_CONTENT_WINDOW = 32

#: Largest ``content_window``: the largest NE segment (a 16-bit length, where 0 means
#: 65,536 bytes).  Overlap is counted per segment, so a longer window could match no segment.
MAX_CONTENT_WINDOW = 0x10000

#: Re-attempts of a retryable remote-compile failure; single source for ``ProjectConfig.recompile_retries``, its ``[compiler]`` fallback, and
#: the ``getattr`` fallback in ``rebrew.compiler.compile``.
DEFAULT_RECOMPILE_RETRIES = 2
#: Highest ``[compiler] recompile_retries`` honored before clamping (as
#: :data:`MAX_LLM_MAX_REQUESTS`). Each re-attempt waits ``retry_backoff_delay``
#: (capped at ``RETRY_BACKOFF_CAP``); unclamped, a mistyped 20000 retries one
#: transient 503 for about 44 hours.
MAX_RECOMPILE_RETRIES = 20
#: Highest ``[project] jobs`` honored before clamping: a thread count, so
#: 10**400 overflows thread creation; 1024 exceeds useful host parallelism.
MAX_PROJECT_JOBS = 1024
#: Highest ``[compiler] timeout`` honored before clamping (seconds, one day);
#: consumers ``float()`` it, so unbounded ints raise ``OverflowError``.
MAX_COMPILE_TIMEOUT = 86_400
#: Highest ``[compiler] recompile_concurrency`` honored before clamping.
MAX_RECOMPILE_CONCURRENCY = 1024
#: Highest ops serve/worker cap honored before refusing (as
#: ``MAX_PROJECT_JOBS``): concurrency is a ``BoundedSemaphore`` count and
#: ``max_jobs`` a thread-pool/jobs clamp, so 10**400 would exhaust resources.
MAX_OPS_CONCURRENCY = 1024
#: Highest ``REBREW_OPS_MAX_DOWNLOAD`` honored (bytes, 16 GiB): a disk-fill
#: budget for presigned-binary downloads streamed to disk. The 256 MiB default
#: exceeds any game binary; 16 GiB allows deliberate raises, not typos.
MAX_OPS_DOWNLOAD_BYTES = 16 << 30
#: Highest ``[cache] size_limit_mib`` honored before clamping: the byte cap
#: (after MiB-to-bytes) must fit diskcache's signed 64-bit SQLite ``INTEGER``,
#: else the store fails to open and every compile misses.
MAX_CACHE_SIZE_LIMIT_MIB = (2**63 - 1) // (1024 * 1024)

#: Remote compiles one process runs at once; single source for
#: ``ProjectConfig.recompile_concurrency``, its ``[compiler]`` fallback, and the
#: ``getattr`` fallback in ``rebrew.compiler.compile``. Below
#: :data:`DEFAULT_PROJECT_JOBS` so a service sees fewer in-flight compiles than
#: workers.
DEFAULT_RECOMPILE_CONCURRENCY = 2

#: Maximum C source line length for lint W027 (0 disables). Single source for ``ProjectConfig.lint_max_line_length``, the
#: ``[project.lint] max_line_length`` fallback, and ``rebrew.lint``.
DEFAULT_LINT_MAX_LINE_LENGTH = 200
#: ``REBREW_LLM_MAX_REQUESTS`` process ceiling: the default budget, and the
#: highest value honored before clamping.
DEFAULT_LLM_MAX_REQUESTS = 32
MAX_LLM_MAX_REQUESTS = 10_000
#: ``REBREW_LLM_MAX_TOKENS`` process ceiling on billed LLM tokens. A call
#: ceiling alone does not bound spend (a ``--watch`` run on a long function can
#: buy tens of millions of tokens). The default exceeds what the default call
#: budget can spend, so it binds only after that budget is raised.
DEFAULT_LLM_MAX_TOKENS = 500_000
MAX_LLM_MAX_TOKENS = 100_000_000
#: ``REBREW_LLM_TIMEOUT`` per-request HTTP seconds. The default suits a hosted
#: API; a CPU-local model needs the upper end; below :data:`MIN_LLM_TIMEOUT`
#: cannot cover one request.
DEFAULT_LLM_TIMEOUT = 90
MIN_LLM_TIMEOUT = 5
MAX_LLM_TIMEOUT = 1_800
# ---------------------------------------------------------------------------
# Architecture presets
# ---------------------------------------------------------------------------


class ArchPreset(TypedDict):
    """One row of :data:`ARCH_PRESETS`: Capstone names plus layout sizes."""

    capstone_arch: str
    capstone_mode: str
    pointer_size: int
    padding_bytes: list[int]


# PE-only arches (alpha/alpha64/ia64) Capstone cannot disassemble (see
# capstone_config_for): layout only, so they avoid x86 pointer/padding defaults.
_ARCH_PRESET_ROWS: tuple[tuple[str, str, str, int, tuple[int, ...]], ...] = (
    ("xtensa", "CS_ARCH_XTENSA", "CS_MODE_LITTLE_ENDIAN", 4, (0x00,)),
    ("x86_16", "CS_ARCH_X86", "CS_MODE_16", 2, (0x90, 0x00)),
    ("x86_32", "CS_ARCH_X86", "CS_MODE_32", 4, (0xCC, 0x90)),
    ("x86_64", "CS_ARCH_X86", "CS_MODE_64", 8, (0xCC, 0x90)),
    ("arm32", "CS_ARCH_ARM", "CS_MODE_ARM", 4, (0x00,)),
    ("arm32-thumb", "CS_ARCH_ARM", "CS_MODE_THUMB", 4, (0x00,)),
    ("thumb", "CS_ARCH_ARM", "CS_MODE_THUMB", 4, (0x00,)),
    ("arm64", "CS_ARCH_ARM64", "CS_MODE_ARM", 8, (0x00,)),
    ("mips32", "CS_ARCH_MIPS", "CS_MODE_MIPS32", 4, (0x00,)),
    ("mips64", "CS_ARCH_MIPS", "CS_MODE_MIPS64", 8, (0x00,)),
    ("ppc32", "CS_ARCH_PPC", "CS_MODE_32", 4, (0x60, 0x00, 0x00, 0x00)),  # `nop`
    ("ppc64", "CS_ARCH_PPC", "CS_MODE_64", 8, (0x60, 0x00, 0x00, 0x00)),
    ("sh2", "CS_ARCH_SH", "CS_MODE_SH2", 4, (0x00,)),
    ("alpha", "CS_ARCH_ALPHA", "CS_MODE_LITTLE_ENDIAN", 4, (0x00,)),
    ("alpha64", "CS_ARCH_ALPHA64", "CS_MODE_LITTLE_ENDIAN", 8, (0x00,)),
    ("ia64", "CS_ARCH_IA64", "CS_MODE_LITTLE_ENDIAN", 8, (0x00,)),
)

ARCH_PRESETS: dict[str, ArchPreset] = {
    name: {
        "capstone_arch": cs_arch,
        "capstone_mode": cs_mode,
        "pointer_size": ptr_size,
        "padding_bytes": list(pad),
    }
    for name, cs_arch, cs_mode, ptr_size, pad in _ARCH_PRESET_ROWS
}

#: Arches whose data is big-endian by default (IDO, Saturn, PowerPC; x86 and
#: ARM are little). Must agree with
#: :func:`rebrew.formats.binary_loader.endian_mode_bits`, or data and
#: instructions decode with opposite endianness. Little-endian MIPS/PPC builds
#: override via the image header, as capstone_mode does.
_ARCH_BIG_ENDIAN = frozenset({"mips32", "mips64", "ppc32", "ppc64", "sh2"})

#: Pointer width for an arch with no preset: like x86_32 (the default arch)
#: rather than failing.
_DEFAULT_POINTER_SIZE = 4

#: Fill bytes for an arch with no preset, matching x86_32 (see
#: :data:`_DEFAULT_POINTER_SIZE`).
_DEFAULT_PADDING_BYTES: list[int] = [0xCC, 0x90]


def arch_pointer_size(arch: str) -> int:
    """On-disk pointer width in bytes for *arch*.

    The single source of truth for how wide a pointer-sized slot is in a
    target's data, so a reader cannot disagree with the preset table.
    """
    preset = ARCH_PRESETS.get(arch)
    return int(preset["pointer_size"]) if preset else _DEFAULT_POINTER_SIZE


def arch_padding_bytes(arch: str) -> list[int]:
    """Inter-function fill byte values for *arch*.

    The counterpart to :func:`arch_pointer_size`: both read the preset table
    so a config, a loader, and a gap classifier cannot disagree about the
    target's data layout.
    """
    preset = ARCH_PRESETS.get(arch)
    return list(preset["padding_bytes"]) if preset else list(_DEFAULT_PADDING_BYTES)


def arch_is_big_endian(arch: str) -> bool:
    """True when *arch* stores data big-endian by default.

    A target that reverses the default (a little-endian MIPS build) does not
    answer through this name alone; pass its image ``endian`` to
    :func:`arch_byte_order` instead.
    """
    return arch in _ARCH_BIG_ENDIAN


def arch_byte_order(arch: str, endian: str = "") -> str:
    """Return the ``struct`` byte-order prefix for target data.

    ``BinaryInfo.endian`` overrides the architecture default when it is
    ``"big"`` or ``"little"``. For example, little-endian MIPS uses ``"<"``.
    Any other value, including ``""``, falls back to :func:`arch_is_big_endian`.
    """
    if endian == "big":
        return ">"
    if endian == "little":
        return "<"
    return ">" if arch_is_big_endian(arch) else "<"


#: IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE, the only bit ``link.tsaware``
#: owns; other DllCharacteristics bits (DYNAMIC_BASE, NX_COMPAT, ...) survive.
TSAWARE_BIT = 0x8000


@dataclass(slots=True)
class LinkConfig:
    """Declarative linker settings for byte-identical PE reconstruction.

    Mirrors the ``[link]`` section of ``rebrew-project.toml``.  ``rebrew
    build round-trip --fix-headers`` patches the reasm copy with these values, and
    the round-trip report's ``header_parity`` compares them against the
    original binary so header mismatches are visible alongside .text bytes.
    """

    file_align: int | None = None
    stack_reserve: int | None = None
    stack_commit: int | None = None
    tsaware: bool | None = None  # sets or clears TSAWARE_BIT in dll_characteristics
    linker_version: str | None = None  # e.g. "5.12"
    os_version: str | None = None  # e.g. "5.0"
    subsystem_version: str | None = None  # e.g. "4.0"
    timestamp: int | None = None  # seconds since epoch, hex-accepting

    @staticmethod
    def _version_pair(
        label: str, ver: str | None, *, maximum: int = 65535
    ) -> tuple[int, int] | None:
        """Parse a ``"N.N"`` version string into ``(major, minor)``, or None.

        Warns on malformed values (``"5"``, ``"abc"``) instead of silently
        dropping them — a typo'd ``linker_version`` otherwise makes
        ``--fix-headers`` skip the patch while the parity report shows a
        mismatch the user cannot explain.
        """
        if not ver:
            return None
        try:
            major, minor = ver.split(".", 1)
            # Bare int() also accepts underscores ("5_0" -> 50) and Unicode
            # digits ("٥" -> 5), so "5_0.1" would patch linker 50.1 instead of
            # warning. Only ASCII decimal digits count, matching env/int parsers.
            if not (major.isascii() and major.isdigit() and minor.isascii() and minor.isdigit()):
                raise ValueError("not a decimal N.N version")
            # Bound significant digits before int(): a 5000-digit component
            # builds a huge int (or, past sys.get_int_max_str_digits(), raises
            # the conversion-limit ValueError) just to fail the range check,
            # while leading-zero padding of a valid version ("0005.12",
            # printed by %-formatted configs) must stay valid. Stripping
            # zeros first keeps both spellings on the range check alone.
            major_sig = major.lstrip("0") or "0"
            minor_sig = minor.lstrip("0") or "0"
            if len(major_sig) > len(str(maximum)) or len(minor_sig) > len(str(maximum)):
                raise ValueError("out of range")
            maj, mn = int(major_sig), int(minor_sig)
            if not (0 <= maj <= maximum and 0 <= mn <= maximum):
                raise ValueError("out of range")
            return maj, mn
        except ValueError:
            config_warn(
                f"link.{label} = {ver!r} is not a valid 'N.N' version: "
                "the header patch for it will be skipped"
            )
            return None

    def to_patch_fields(self, original_fields: Mapping[str, int] | None = None) -> dict[str, int]:
        """Map configured values to pe_headers field labels (empty if unset).

        *original_fields* are the target's current header values.  They are
        needed only by the bit-flag ``tsaware`` setting, which sets or clears
        one bit of ``dll_characteristics`` rather than replacing the word: a
        target carrying ``DYNAMIC_BASE`` / ``NX_COMPAT`` keeps them either way.
        Without them the existing word is assumed to be 0.
        """
        fields: dict[str, int] = {}
        # Linker version members are 1-byte (255 max), OS/subsystem 2-byte
        # (65535); wider values mask-wrap in patch_pe_headers (300 -> 44).
        vp = self._version_pair("linker_version", self.linker_version, maximum=255)
        if vp is not None:
            fields["linker_version_major"], fields["linker_version_minor"] = vp
        for label, ver in (
            ("os_version", self.os_version),
            ("subsystem_version", self.subsystem_version),
        ):
            vp = self._version_pair(label, ver)
            if vp is not None:
                fields[f"{label}_major"], fields[f"{label}_minor"] = vp
        if self.tsaware is not None:
            current = (original_fields or {}).get("dll_characteristics", 0)
            fields["dll_characteristics"] = (
                current | TSAWARE_BIT if self.tsaware else current & ~TSAWARE_BIT
            )
        if self.stack_reserve is not None:
            fields["stack_reserve"] = self.stack_reserve
        if self.stack_commit is not None:
            fields["stack_commit"] = self.stack_commit
        if self.timestamp is not None:
            fields["timestamp"] = self.timestamp
        return fields


BUILTIN_MSVC_PROFILES = frozenset(
    {
        "msvc-1.0",
        "msvc-1.5",
        "msvc-1.52",
        "msvc-2.0",
        "msvc-2.1",
        "msvc-4.0",
        "msvc-4.1",
        "msvc-4.2",
        "msvc-5.0",
        "msvc-5.0-sp1",
        "msvc-5.0-sp2",
        "msvc-5.0-sp3",
        "msvc-6.0",
        "msvc-6.0-sp1",
        "msvc-6.0-sp2",
        "msvc-6.0-sp3",
        "msvc-6.0-sp4",
        "msvc-6.0-sp5",
        "msvc-6.0-sp5-crt",
        "msvc-6.0-sp5-pp",
        "msvc-6.0-sp6",
        "msvc-6.0-win9x",
        "msvc-7.0",
        "msvc-7.0-rtm",
        "msvc-7.0-sp1",
        "msvc-7.1",
        "msvc-7.1-sp1",
        "msvc-8.0",
        "msvc-8.0-portable",
        "msvc-8.0-sp1",
        "msvc-9.0",
        "msvc-9.0-sp1",
        "msvc-10.0",
        "msvc-10.0-sp1",
        "msvc-11.0",
        "msvc-12.0-u4",
        "msvc-ppc-14.00.2110",
        "msvc-ppc-14.00.4609",
        "msvc-ppc-16.00.10224",
        "msvc-ppc-16.00.11886",
    }
)


def profile_flags_style(profile: str) -> FlagsStyle | None:
    """The registered toolchain spec's ``flags_style`` for *profile*.

    ``None`` when *profile* is not a registry toolchain."""
    if profile in BUILTIN_MSVC_PROFILES:
        return "msvc"
    from rebrew.compiler.toolchain import TOOLCHAINS

    spec = TOOLCHAINS.get(profile)
    return getattr(spec, "flags_style", None)


DEFAULT_ADDRESS_COMMENT_REGEX = r"ADDRESS:\s+(?P<module>\S+)\s+(?P<va>0x[0-9a-fA-F]+)\s*"
ADDRESS_COMMENT_TEMPLATES = {
    "c89": "/* ADDRESS: $module $va */",
    "cpp": "// ADDRESS: $module $va",
    "delphi": "{ ADDRESS: $module $va }",
}


# ---------------------------------------------------------------------------
# Known TOML keys — validated at load time to catch typos
# ---------------------------------------------------------------------------

KNOWN_TOP_KEYS = {"targets", "compiler", "project", "link", "llm", "cache", "metadata"}

KNOWN_CACHE_KEYS = {"backend", "size_limit_mib"}

KNOWN_LLM_KEYS = {
    "endpoint",
    "api_key",
    "model",
    "max_requests",
    "max_tokens",
    "timeout",
}

KNOWN_LINK_KEYS = {
    "file_align",
    "stack_reserve",
    "stack_commit",
    "tsaware",
    "linker_version",
    "os_version",
    "subsystem_version",
    "timestamp",
}

KNOWN_TARGET_KEYS = {
    "address_comments",
    "binary",
    "arch",
    "format",
    "module",
    "reversed_dir",
    "bin_dir",
    "compiler",
    "defines",  # per-target compile-time defines (shared multi-version sources)
    "check_known_bindings",
    "content_window",
    "r2_bogus_vas",
    "iat_thunks",
    "dll_exports",
    "ignored_symbols",
    "library_modules",
    "external_libs",
    "external_ranges",  # address bands filled by a statically linked library
    "accepted_operands",  # reviewed findings of `build check-data-placement --operands`
    "crt_sources",
    "source_ext",
    "ghidra_program_path",
    "ghidra_backend",
    "binsync_state_dir",
    "binsync_user",
    "inventory_file",
    "origins",  # written by `rebrew cfg target add`; editor/UI only — NOT
    # used for annotation filtering (module filters come from the
    # annotations themselves).
    "raw_link",  # pre-postlink image. A missing file must not fall back to
    # the postlinked build/<target>. An unrecognised key is one a rewriter drops.
    "layout",  # Legacy inline layout block, retained so config rewriters preserve it.
    # `rebrew build layout --layout-config` emits the standalone
    # layout/<target>/rebrew-layout.toml document.
}

KNOWN_COMPILER_KEYS = {
    "command",
    "runner",
    "execution_backend",
    "gust_guest_root",
    "includes",
    "libs",
    "cflags",
    "profile",
    "base_cflags",
    "timeout",
    "recompile_url",  # remote compile backend (or REBREW_RECOMPILE_URL env)
    "recompile_emit_assembly",  # assembly output for remote compiles
    "recompile_retries",  # re-attempts of a retryable remote-compile failure
    "recompile_concurrency",  # remote compiles one process runs at once
    "cflags_presets",  # written by `rebrew cfg module set-cflags` without --target (per-origin compiler flag overrides)
}

KNOWN_PROJECT_KEYS = {
    "address_comments",
    "name",
    "jobs",
    "output_dir",
    "default_target",
    "shared_dir",  # project-level shared sources root (multi-version)
    "lint",
}

KNOWN_LINT_KEYS = {
    "naming_convention",
    "brace_style",
    "indent_style",
    "max_line_length",
}

KNOWN_LINT_NAMING = frozenset({"none", "snake_case", "camelCase"})
KNOWN_LINT_BRACE = frozenset({"none", "same_line", "new_line"})
KNOWN_LINT_INDENT = frozenset({"none", "spaces", "tabs"})

KNOWN_FORMATS = {"pe", "elf", "macho", "ne", "mz"}
