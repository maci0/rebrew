"""compiler/toolchain_spec.py — the value types for one toolchain.

ToolchainSpec describes how to invoke a compiler version; ToolchainSource
pins the assembly source for its host tree.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, cast, get_args
lazy from pathlib import Path

#: Flag syntax a toolchain takes: MSVC's ``/I``/``/Fo``/``/c`` or POSIX's
#: ``-I``/``-o``/``-c``.  Drives config's ``posix_style`` and the default
#: flag axes an unlisted profile sweeps.
FlagsStyle = Literal["msvc", "posix"]


def flags_style_from_str(value: object) -> FlagsStyle:
    """Validate a declared ``flags_style``.

    Raises ``ValueError`` on anything but the two supported syntaxes so a
    misdeclared toolchain fails loud at load instead of silently taking MSVC
    flag axes.  ``None`` (the field is absent) defaults to ``"msvc"``, the
    :class:`ToolchainSpec` default; an explicit empty string is a
    misdeclaration and raises like any other invalid value."""
    style = "msvc" if value is None else str(value)
    if style not in ("msvc", "posix"):
        raise ValueError(f"flags_style must be 'msvc' or 'posix', got {style!r}")
    return cast("FlagsStyle", style)


#: How a compiler takes its input and emits its object, beyond flag syntax:
#: ``msvc`` (``/Fo<obj> <src>``), ``posix`` (``-c -o <obj> <src>``), ``dos``
#: (``<src> <flags>`` with a FAT-uppercased object), ``borland``
#: (``<flags> -c <src>``, object named after the source stem), ``watcom``
#: (``<flags> -fo=<obj> -zq <src>``).
#: ``pipeline`` uses POSIX single-source arguments and disables batch dispatch.
ArgStyle = Literal["msvc", "posix", "pipeline", "dos", "borland", "watcom"]

ARG_STYLES: frozenset[str] = frozenset(get_args(ArgStyle))


def arg_style_from_str(value: object) -> ArgStyle:
    """Validate a declared ``arg_style``; ``None`` leaves it derived."""
    style = str(value)
    if style not in ARG_STYLES:
        raise ValueError(f"arg_style must be one of {sorted(ARG_STYLES)}, got {style!r}")
    return cast("ArgStyle", style)


#: How an image's wrapper loads its compiler: a native ELF binary (``native``,
#: the spelling packaged specs use), a PE loader (``wine`` / ``wibo`` / ``zine``,
#: see ``config.env.PE_RUNNERS``), or a DOS emulator (``dosbox`` / ``dosemu2`` /
#: ``daze``).  ``exec`` is the recompile-toolchains manifest's spelling for
#: ``native``; it is accepted at the declaration boundary and normalized, never
#: stored — consumers switch on the exact string.
ToolchainRuntime = Literal["native", "wine", "wibo", "zine", "dosbox", "dosemu2", "daze"]

TOOLCHAIN_RUNTIMES: frozenset[str] = frozenset(get_args(ToolchainRuntime))


def toolchain_runtime_from_str(value: object) -> ToolchainRuntime:
    """Validate a declared ``runtime``; ``None`` defaults to ``"native"``.

    Raises ``ValueError`` on anything else so a misdeclared toolchain fails
    loud at load instead of silently missing the PE-runner override, the
    dosemu2 KVM gate, and the wine gates that switch on the exact string.
    The manifest's ``exec`` spelling normalizes to ``"native"``."""
    raw = "native" if value is None else str(value)
    runtime = "native" if raw == "exec" else raw
    if runtime not in TOOLCHAIN_RUNTIMES:
        raise ValueError(
            f"runtime must be one of {sorted(TOOLCHAIN_RUNTIMES | {'exec'})}, got {raw!r}"
        )
    return cast("ToolchainRuntime", runtime)


#: Extraction layout of a pinned toolchain source archive.  The vendor path
#: switches on the exact string (``7z-strip1`` → 7z + flatten, ``tar-strip1``
#: → tar with one component stripped, ``tar`` → plain tar); any other value
#: silently took the plain-tar branch, feeding a misdeclared layout's archive
#: to the wrong extractor after a verified download.
SourceLayout = Literal["tar", "tar-strip1", "7z-strip1"]

SOURCE_LAYOUTS_KNOWN: frozenset[str] = frozenset(get_args(SourceLayout))


def source_layout_from_str(value: object) -> SourceLayout:
    """Validate a declared source ``layout``; ``None`` defaults to ``"tar"``."""
    layout = "tar" if value is None else str(value)
    if layout not in SOURCE_LAYOUTS_KNOWN:
        raise ValueError(f"layout must be one of {sorted(SOURCE_LAYOUTS_KNOWN)}, got {layout!r}")
    return cast("SourceLayout", layout)


@dataclass(frozen=True)
class ToolchainSpec:
    """How to invoke one compiler version."""

    name: str  # e.g. "msvc-6.0", "delphi-1.0", "watcom-2.0-win32"
    image: str | None  # docker image tag, e.g. "rebrew/msvc:6.0-win32"; None = host-only
    binary: str = ""  # host executable name (vendored dir)
    image_entrypoint: str | None = None  # absolute in-image wrapper the image
    # declares as ENTRYPOINT (e.g. "/usr/local/bin/cl"); the docker runner
    # passes it explicitly, so a consumer that overrides the image entrypoint
    # still names the same wrapper
    runtime: ToolchainRuntime = "native"  # The wrapper encapsulates the loader.
    # dosemu2 also requires a KVM device; host plugins use this for env setup

    def __post_init__(self) -> None:
        """Validate the enum fields and normalize ``runtime``'s manifest spelling.

        Every construction path (packaged table, entry-point provider, overlay
        TOML) funnels here, so consumers may switch on the exact strings: a
        typo'd ``flags_style`` silently took MSVC flag axes, a typo'd
        ``arg_style`` fell through to the MSVC ``/Fo`` branch, and a typo'd
        ``runtime`` silently missed the PE-runner override, KVM, and wine
        gates.  All three fail here, however the spec was built."""
        object.__setattr__(self, "runtime", toolchain_runtime_from_str(self.runtime))
        object.__setattr__(self, "flags_style", flags_style_from_str(self.flags_style))
        if self.arg_style is not None:
            object.__setattr__(self, "arg_style", arg_style_from_str(self.arg_style))
        # ``bits`` gates exact-match too (== 16 for the 16-bit NE loop, in
        # (None, 32) for unshare); a typo'd 61 silently read as a 32-bit
        # profile in init's arch derivation.
        if self.bits is not None and self.bits not in (8, 16, 32, 64):
            raise ValueError(f"bits must be 8, 16, 32, or 64, got {self.bits!r}")
        # A dash-leading image tag or id would be read as a ``docker run``
        # flag by every container caller that places it positionally (the
        # ``--`` terminators there are defence in depth, not the contract).
        if self.image is not None and self.image.startswith("-"):
            raise ValueError(f"toolchain image must not start with '-': {self.image!r}")

    flags_style: FlagsStyle = "msvc"  # flag syntax: /I,/Fo,/c vs -I,-o,-c
    arg_style: ArgStyle | None = None  # input/output argument dialect; None =
    # derive from flags_style (posix or msvc).  A DOS/borland/watcom compiler
    # declares its own dialect, so no profile-name list is needed to pick the
    # argument order.
    obj_ext: str = ".obj"
    # Vendored host tree used by build tooling, not a compile fallback.
    host_path: str | Path | None = None
    host_bin: str = "Bin"  # subdir of host_path holding the compiler (Bin for
    # MSVC, binl for Watcom, "" for the root — Delphi)
    tool_root: str | None = None  # container dir holding the command-line tools
    # (e.g. "/opt/msvc6.0/VC98/Bin"); the CMake toolchain wrapper
    # (rebrew build driver cl --/link/lib) calls the tools there directly via `wine`, and
    # both it and the compile runner derive the Include/Lib dirs from it
    # (rebrew.compiler.toolchain.image_msvc_env)
    bits: int | None = None  # target code model: 8 / 16 / 32 / 64; None = unknown
    # (assumed 32-bit by detection's arch-alignment check).  A toolchain
    # registered with bits=16 is allowed on x86_16 DOS/NE targets instead of
    # being flagged as a 32/64-bit compiler.
    description: str = ""
    withdrawn: str = ""  # why the profile is not offered; "" = offered.  A
    # withdrawn compiler is listed with this reason but never offered (init,
    # sweeps) or run: a compile that names it is refused before anything is
    # sent (rebrew.compiler.toolchain.CompilerNotOffered).  A project that
    # names it still loads, so stored evidence keeps its profile.

    @property
    def effective_arg_style(self) -> ArgStyle:
        """The argument dialect to invoke this compiler with.

        Explicit ``arg_style`` wins; otherwise POSIX-style flag syntax implies
        POSIX argument order and everything else MSVC's."""
        return self.arg_style or ("posix" if self.flags_style == "posix" else "msvc")

    @property
    def family(self) -> str:
        """Unversioned compiler family — the toolchain/ top-level dir.

        Derived from the image repository basename (``rebrew/msvc:…`` ->
        ``msvc``) so the folder layout and the image tag can never drift.
        Host-only specs have no repository to derive from: fall back to the
        full name verbatim, which is not a toolchain/ directory.
        """
        if self.image and ":" in self.image:
            repo = self.image.rsplit(":", 1)[0]
            return repo.rsplit("/", 1)[-1]
        return self.name


@dataclass(frozen=True)
class ToolchainSource:
    """Pinned assembly source for one toolchain.

    A remote download verified by ``sha256``.  ``host_dir`` is the
    ``<family>/<version>-<arch>`` dir in the recompile-toolchains checkout
    that the vendored host tree is assembled into; ``layout`` drives the
    extraction.
    """

    url: str = ""
    sha256: str = ""
    layout: SourceLayout = "tar"  # tar | tar-strip1 | 7z-strip1
    host_dir: str = ""  # <family>/<version>-<arch> (host tree target)

    def __post_init__(self) -> None:
        """Reject an unknown ``layout`` at construction.

        The vendor extractor falls through to plain tar for any value it does
        not name, so a typo must fail here rather than mis-feed the archive."""
        object.__setattr__(self, "layout", source_layout_from_str(self.layout))

    commit: str = ""  # GitHub default-branch commit sha the pin was taken from
    # (codeload URLs).  `rebrew toolchain check-updates` compares the live
    # branch sha against this to detect upstream drift cheaply (no download).
