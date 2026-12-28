"""compiler/toolchain_spec.py — the value types for one toolchain.

ToolchainSpec describes how to invoke a compiler version; ToolchainSource
pins the assembly source for its host tree.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, cast
lazy from pathlib import Path

#: Flag syntax a toolchain takes: MSVC's ``/I``/``/Fo``/``/c`` or POSIX's
#: ``-I``/``-o``/``-c``.  Drives config's ``posix_style`` and the default
#: flag axes an unlisted profile sweeps.
FlagsStyle = Literal["msvc", "posix"]
_FLAGS_STYLES: frozenset[str] = frozenset({"msvc", "posix"})


def flags_style_from_str(value: object) -> FlagsStyle:
    """Validate a declared ``flags_style``.

    ``None`` (absent) defaults to ``"msvc"``; anything else but ``"posix"``,
    including ``""``, raises ``ValueError`` so a misdeclared toolchain fails at
    load instead of silently taking MSVC flag axes. Surrounding whitespace
    and case are spelling, not meaning: a hand-written overlay's ``"POSIX"``
    is the same declaration, so it normalizes rather than failing load."""
    style = ("msvc" if value is None else str(value)).strip().lower()
    if style not in _FLAGS_STYLES:
        raise ValueError(f"flags_style must be 'msvc' or 'posix', got {value!r}")
    return cast("FlagsStyle", style)


#: How a compiler takes its input and emits its object, beyond flag syntax:
#: ``msvc`` (``/Fo<obj> <src>``), ``posix`` (``-c -o <obj> <src>``), ``dos``
#: (``<src> <flags>`` with a FAT-uppercased object), ``borland``
#: (``<flags> -c <src>``, object named after the source stem), ``watcom``
#: (``<flags> -fo=<obj> -zq <src>``).
#: ``pipeline`` uses POSIX single-source arguments and disables batch dispatch.
ArgStyle = Literal["msvc", "posix", "pipeline", "dos", "borland", "watcom"]

ARG_STYLES: frozenset[str] = frozenset({"msvc", "posix", "pipeline", "dos", "borland", "watcom"})


def arg_style_from_str(value: object) -> ArgStyle:
    """Validate a declared ``arg_style``; ``None`` leaves it derived."""
    style = str(value).strip().lower()
    if style not in ARG_STYLES:
        raise ValueError(f"arg_style must be one of {', '.join(sorted(ARG_STYLES))}, got {value!r}")
    return cast("ArgStyle", style)


#: How an image's wrapper loads its compiler: a native ELF binary (``native``,
#: the spelling packaged specs use), a PE loader (``wine`` / ``wibo`` / ``zine``,
#: see ``config.env.PE_RUNNERS``), or a DOS emulator (``dosbox`` / ``dosemu2`` /
#: ``daze``).  ``exec`` is the recompile-toolchains manifest's spelling for
#: ``native``; it is accepted at the declaration boundary and normalized, never
#: stored — consumers switch on the exact string.
ToolchainRuntime = Literal["native", "wine", "wibo", "zine", "dosbox", "dosemu2", "daze"]

TOOLCHAIN_RUNTIMES: frozenset[str] = frozenset(
    {"native", "wine", "wibo", "zine", "dosbox", "dosemu2", "daze"}
)


def toolchain_runtime_from_str(value: object) -> ToolchainRuntime:
    """Validate a declared ``runtime``; ``None`` defaults to ``"native"``.

    The manifest's ``exec`` normalizes to ``"native"``. Anything else raises
    ``ValueError`` so a misdeclared toolchain fails at load instead of silently
    missing the PE-runner override and the dosemu2 KVM and wine gates."""
    raw = ("native" if value is None else str(value)).strip().lower()
    runtime = "native" if raw == "exec" else raw
    if runtime not in TOOLCHAIN_RUNTIMES:
        raise ValueError(
            f"runtime must be one of {', '.join(sorted(TOOLCHAIN_RUNTIMES | {'exec'}))}, got {value!r}"
        )
    return cast("ToolchainRuntime", runtime)


#: Extraction layout of a pinned toolchain source archive: ``7z-strip1`` (7z +
#: flatten), ``tar-strip1`` (tar, one component stripped), ``tar`` (plain).
#: The vendor path switches on the exact string; unknown values would fall to
#: plain tar.
SourceLayout = Literal["tar", "tar-strip1", "7z-strip1"]

SOURCE_LAYOUTS_KNOWN: frozenset[str] = frozenset({"tar", "tar-strip1", "7z-strip1"})


def source_layout_from_str(value: object) -> SourceLayout:
    """Validate a declared source ``layout``; ``None`` defaults to ``"tar"``."""
    layout = ("tar" if value is None else str(value)).strip().lower()
    if layout not in SOURCE_LAYOUTS_KNOWN:
        raise ValueError(
            f"layout must be one of {', '.join(sorted(SOURCE_LAYOUTS_KNOWN))}, got {value!r}"
        )
    return cast("SourceLayout", layout)


@dataclass(frozen=True, slots=True)
class ToolchainSpec:
    """How to invoke one compiler version."""

    name: str  # e.g. "msvc-6.0", "delphi-1.0", "watcom-2.0-win32"
    image: str | None  # docker image tag, e.g. "rebrew/msvc:6.0-win32"; None = host-only
    binary: str = ""  # host executable name (vendored dir)
    image_entrypoint: str | None = None  # Absolute in-image wrapper the image
    # declares as ENTRYPOINT (e.g. "/usr/local/bin/cl"); the docker runner
    # passes it explicitly so entrypoint overrides keep the same wrapper.
    runtime: ToolchainRuntime = "native"  # The wrapper encapsulates the loader.
    # dosemu2 also requires a KVM device; host plugins use this for env setup

    def __post_init__(self) -> None:
        """Validate the enum fields and normalize ``runtime``'s manifest spelling.

        Every construction path (packaged table, entry-point provider, overlay
        TOML) funnels here, so consumers may switch on exact strings; typos
        would otherwise silently select MSVC flag axes, the MSVC ``/Fo``
        branch, or skip the PE-runner override and KVM/wine gates."""
        if type(self.runtime) is not str or self.runtime not in TOOLCHAIN_RUNTIMES:
            object.__setattr__(self, "runtime", toolchain_runtime_from_str(self.runtime))
        if type(self.flags_style) is not str or self.flags_style not in _FLAGS_STYLES:
            object.__setattr__(self, "flags_style", flags_style_from_str(self.flags_style))
        if self.arg_style is not None and (
            type(self.arg_style) is not str or self.arg_style not in ARG_STYLES
        ):
            object.__setattr__(self, "arg_style", arg_style_from_str(self.arg_style))
        # ``bits`` is exact-matched (== 16 for the NE loop, in (None, 32) for
        # unshare); a typo like 61 read as 32-bit in init's arch derivation.
        # Type first: ``32.0 in (8, 16, 32, 64)`` is True, so a float bits
        # from an entry-point provider passed as a code model and serialized
        # as ``32.0``; bool is an int subclass and must not pass as 1.
        if self.bits is not None and (
            type(self.bits) is not int or self.bits not in (8, 16, 32, 64)
        ):
            raise ValueError(f"bits must be 8, 16, 32, or 64, got {self.bits!r}")
        # A dash-leading image would parse as a ``docker run`` flag where placed
        # positionally (``--`` terminators there are defence in depth only).
        if self.image is not None and self.image.startswith("-"):
            raise ValueError(f"toolchain image must not start with '-': {self.image!r}")

    flags_style: FlagsStyle = "msvc"  # flag syntax: /I,/Fo,/c vs -I,-o,-c
    arg_style: ArgStyle | None = None  # input/output argument dialect; None =
    # derive from flags_style (posix or msvc). DOS/borland/watcom compilers
    # declare their own.
    obj_ext: str = ".obj"
    # Vendored host tree used by build tooling, not a compile fallback.
    host_path: str | Path | None = None
    host_bin: str = "Bin"  # subdir of host_path holding the compiler (Bin for
    # MSVC, binl for Watcom, "" for the root — Delphi)
    tool_root: str | None = None  # container dir holding the command-line tools
    # (e.g. "/opt/msvc6.0/VC98/Bin"); `rebrew build driver cl|link|lib` runs
    # them there via `wine`; it and the compile runner derive Include/Lib from
    # it, see toolchain.image_msvc_env
    bits: int | None = None  # target code model: 8 / 16 / 32 / 64; None = unknown
    # (detection's arch check assumes 32). bits=16 is allowed on x86_16 DOS/NE
    # targets.
    description: str = ""
    withdrawn: str = ""  # why the profile is not offered; "" = offered. Listed
    # with this reason, never offered (init, sweeps) or run: a compile naming it
    # is refused before sending (rebrew.compiler.toolchain.CompilerNotOffered).
    # Projects naming it still load, keeping stored evidence's profile.

    @property
    def effective_arg_style(self) -> ArgStyle:
        """The argument dialect to invoke this compiler with.

        Explicit ``arg_style`` wins; else POSIX flag syntax implies POSIX, all
        else MSVC."""
        return self.arg_style or ("posix" if self.flags_style == "posix" else "msvc")

    @property
    def family(self) -> str:
        """Unversioned compiler family — the toolchain/ top-level dir.

        The image repository basename (``rebrew/msvc:…`` -> ``msvc``), so folder
        layout and image tag cannot drift. Host-only specs return the full name,
        which is not a toolchain/ directory.
        """
        if self.image and ":" in self.image:
            repo = self.image.rsplit(":", 1)[0]
            return repo.rsplit("/", 1)[-1]
        return self.name


@dataclass(frozen=True, slots=True)
class ToolchainSource:
    """Pinned assembly source for one toolchain.

    A remote download verified by ``sha256``. ``host_dir`` is the
    recompile-toolchains ``<family>/<version>-<arch>`` dir receiving the host
    tree; ``layout`` drives extraction.
    """

    url: str = ""
    sha256: str = ""
    layout: SourceLayout = "tar"  # tar | tar-strip1 | 7z-strip1
    host_dir: str = ""  # <family>/<version>-<arch> (host tree target)

    def __post_init__(self) -> None:
        """Reject an unknown ``layout`` at construction.

        The extractor treats unknown values as plain tar, so typos must fail here."""
        if type(self.layout) is not str or self.layout not in SOURCE_LAYOUTS_KNOWN:
            object.__setattr__(self, "layout", source_layout_from_str(self.layout))

    commit: str = ""  # GitHub default-branch commit sha the pin was taken from
    # (codeload URLs); `rebrew toolchain check-updates` compares the live branch
    # sha to detect upstream drift without downloading.
