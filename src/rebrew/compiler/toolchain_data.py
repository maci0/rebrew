"""compiler/toolchain_data.py — the packaged toolchain registry and source pins.

rebrew.config profiles map to these by name; the runner builds public
TOOLCHAINS from BUILTIN_TOOLCHAINS, entry-point providers, and the project
overlay. Source pins come from the vendored recompile-toolchains manifest the
images build from.
"""

from __future__ import annotations

from functools import lru_cache  # decorator: definition-time use
from pathlib import Path  # module statement: definition-time use
lazy import hashlib
lazy import json
lazy from collections.abc import Mapping
lazy from types import MappingProxyType
lazy from typing import Any

from rebrew.compiler.toolchain_paths import vendored_path
from rebrew.compiler.toolchain_spec import SourceLayout, ToolchainSource, ToolchainSpec

#: recompile-toolchains' generated consumer manifest, vendored byte for byte from
#: release :data:`TOOLCHAINS_RELEASE` (``toolchains.json``): every profile's
#: image tag and the source pin (url, sha256, commit) that image builds from.
#: Re-vendor it from a new release, not by hand: docs/TOOLCHAIN.md.
TOOLCHAINS_MANIFEST = Path(__file__).with_name("toolchains.json")
TOOLCHAINS_RELEASE = "1.20.0"
TOOLCHAINS_MANIFEST_SHA256 = "324690f5568c774939bdb666a429a3cfc1ee307b7a25dc7e5c77763ec0edf328"

#: Profiles ``rebrew toolchain vendor`` assembles on the host, with each pinned
#: archive's extraction layout as the image's install recipe uses it
#: (``tar-strip1`` drops a codeload tarball's top directory). Pins come from
#: :func:`pinned_sources`.
SOURCE_LAYOUTS: dict[str, SourceLayout] = {
    "gcc-16.2.0": "tar-strip1",
    "clang-23.1.4": "tar-strip1",
    "msvc-6.0": "tar-strip1",
    "msvc-2.0": "tar-strip1",
    "msvc-4.1": "tar-strip1",
    "msvc-5.0-sp1": "tar-strip1",
    "msvc-5.0-sp2": "tar-strip1",
    "msvc-5.0-sp3": "tar-strip1",
    "msvc-6.0-sp1": "tar-strip1",
    "msvc-6.0-sp2": "tar-strip1",
    "msvc-6.0-sp4": "tar-strip1",
    "msvc-6.0-sp3": "tar-strip1",
    "msvc-6.0-sp5": "tar-strip1",
    "msvc-6.0-sp5-pp": "tar-strip1",
    "msvc-6.0-sp6": "tar-strip1",
    "msvc-7.0": "tar-strip1",
    "msvc-7.0-rtm": "tar-strip1",
    "msvc-7.0-sp1": "tar-strip1",
    "msvc-7.1": "tar-strip1",
    "msvc-7.1-sp1": "tar-strip1",
    "msvc-8.0": "tar-strip1",
    "msvc-8.0-sp1": "tar-strip1",
    "msvc-9.0": "tar-strip1",
    "msvc-9.0-sp1": "tar-strip1",
    "msvc-11.0": "tar-strip1",
    "msvc-10.0": "tar-strip1",
    "msvc-10.0-sp1": "tar-strip1",
    "msvc-1.5": "tar-strip1",
    "msvc-1.0": "tar-strip1",
    "msvc-1.52": "tar-strip1",
    "delphi-1.0": "tar-strip1",
    # decompals/ido-static-recomp release assets hold the binaries at the top.
    "ido-5.3": "tar",
    "ido-7.1": "tar",
    "clang-18.1.8": "tar-strip1",
    "clang-16.0.4": "tar-strip1",
    "gcc-14.2.0": "tar-strip1",
    "gcc-12.3.0": "tar-strip1",
    # niXman/mingw-builds-binaries 7z archives wrap their tree in mingw32/.
    "mingw-16.2.0": "7z-strip1",
    "mingw-14.2.0": "7z-strip1",
    "watcom-2.0-win16": "tar-strip1",
    "borland-5.5": "tar-strip1",
    "borland-2.0": "tar-strip1",
    "borland-3.1": "tar-strip1",
    "watcom-2.0-win32": "tar-strip1",
    "msvc-4.2": "tar-strip1",
    "msvc-5.0": "tar-strip1",
    "msvc-4.0": "tar-strip1",
}


@lru_cache(maxsize=8)
def _toolchains_manifest(path: Path) -> dict[str, Any]:  # type: ignore[misc]
    """Parsed manifest at *path*, cached against re-reading and re-hashing the
    280 KB file; keyed on path so a swapped file (tests monkeypatch
    :data:`TOOLCHAINS_MANIFEST`) re-verifies."""
    from rebrew.compiler.toolchain import ToolchainError

    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != TOOLCHAINS_MANIFEST_SHA256:
        raise ToolchainError(
            f"{path.name} is not the recompile-toolchains "
            f"{TOOLCHAINS_RELEASE} manifest (sha256 differs); re-vendor it",
            kind="validation",
        )
    manifest: dict[str, Any] = json.loads(data)
    return manifest


def toolchains_manifest() -> dict[str, Any]:
    """The vendored recompile-toolchains manifest, checked against its pinned sha256.

    Raises :class:`rebrew.compiler.toolchain.ToolchainError` (``kind
    "validation"``) when the file holds other bytes than the vendored release.
    """
    return _toolchains_manifest(TOOLCHAINS_MANIFEST)


@lru_cache(maxsize=1)
def manifest_sources() -> Mapping[str, ToolchainSource]:
    """The pinned source of every profile in the vendored manifest.

    Unlike :func:`pinned_sources` (the ``SOURCE_LAYOUTS`` subset), covers image
    profiles too, so drift checks (``rebrew toolchain check-updates`` /
    ``update``) verify built images' pins. ``layout`` and ``host_dir`` stay
    empty: images unpack in the recompile-toolchains Dockerfile.
    """
    sources: dict[str, ToolchainSource] = {}
    for entry in toolchains_manifest()["toolchains"]:
        pin = entry["source"]
        sources[entry["id"]] = ToolchainSource(
            url=pin["url"],
            sha256=pin["sha256"],
            commit=pin.get("commit") or "",
        )
    return MappingProxyType(sources)


@lru_cache(maxsize=1)
def pinned_sources() -> Mapping[str, ToolchainSource]:
    """The pinned source of every profile in :data:`SOURCE_LAYOUTS`.

    ``url``, ``sha256`` and ``commit`` are the image's manifest pin, so a host
    tree is the image's tree. ``host_dir`` is the image's recompile-toolchains
    directory: ``rebrew/<family>:<dir>`` builds from ``<family>/<dir>``
    (``build.sh`` tag rule).
    """
    from rebrew.compiler.toolchain import ToolchainError

    published = {entry["id"]: entry for entry in toolchains_manifest()["toolchains"]}
    sources: dict[str, ToolchainSource] = {}
    for name, layout in SOURCE_LAYOUTS.items():
        entry = published.get(name)
        if entry is None:
            raise ToolchainError(
                f"recompile-toolchains {TOOLCHAINS_RELEASE} publishes no profile {name!r}",
                kind="validation",
                name=name,
            )
        pin = entry["source"]
        family, _, directory = entry["image"]["tag"].removeprefix("rebrew/").partition(":")
        sources[name] = ToolchainSource(
            url=pin["url"],
            sha256=pin["sha256"],
            commit=pin.get("commit") or "",
            layout=layout,
            host_dir=f"{family}/{directory}",
        )
    return MappingProxyType(sources)


#: ENTRYPOINT wrapper per image tag, from the pinned recompile-toolchains
#: Dockerfiles, so consumers overriding the entrypoint name the same wrapper.
IMAGE_ENTRYPOINTS: dict[str, str] = {
    "rebrew/borland:2.0-win16": "/usr/local/bin/tcc",
    "rebrew/borland:3.1-win16": "/usr/local/bin/tcc",
    "rebrew/borland:5.5-win32": "/usr/local/bin/bcc",
    "rebrew/clang:16.0.4-linux-x64": "/usr/local/bin/clang",
    "rebrew/clang:18.1.8-linux-x64": "/usr/local/bin/clang",
    "rebrew/delphi:1.0-win16": "/usr/local/bin/dcc",
    "rebrew/gcc:12.3.0-linux-x64": "/usr/local/bin/gcc",
    "rebrew/gcc:14.2.0-linux-x64": "/usr/local/bin/gcc",
    "rebrew/ido:5.3-linux": "/usr/local/bin/cc",
    "rebrew/ido:5.3-n64": "/usr/local/bin/cc",
    "rebrew/ido:7.1-linux": "/usr/local/bin/cc",
    "rebrew/ido:7.1-n64": "/usr/local/bin/cc",
    "rebrew/mingw:14.2.0-win32": "/usr/local/bin/mingw",
    "rebrew/mingw:16.2.0-win32": "/usr/local/bin/mingw",
    "rebrew/msvc:1.0-win16": "/usr/local/bin/cl10",
    "rebrew/msvc:1.5-win16": "/usr/local/bin/cl15",
    "rebrew/msvc:1.52-win16": "/usr/local/bin/cl16",
    "rebrew/msvc:10.0-sp1-win32": "/usr/local/bin/cl",
    "rebrew/msvc:10.0-win32": "/usr/local/bin/cl",
    "rebrew/msvc:11.0-win32": "/usr/local/bin/cl",
    "rebrew/msvc:2.0-win32": "/usr/local/bin/cl",
    "rebrew/msvc:4.0-win32": "/usr/local/bin/cl",
    "rebrew/msvc:4.1-win32": "/usr/local/bin/cl",
    "rebrew/msvc:4.2-win32": "/usr/local/bin/cl",
    "rebrew/msvc:5.0-sp1-win32": "/usr/local/bin/cl",
    "rebrew/msvc:5.0-sp2-win32": "/usr/local/bin/cl",
    "rebrew/msvc:5.0-sp3-win32": "/usr/local/bin/cl",
    "rebrew/msvc:5.0-win32": "/usr/local/bin/cl",
    "rebrew/msvc:6.0-sp1-win32": "/usr/local/bin/cl",
    "rebrew/msvc:6.0-sp2-win32": "/usr/local/bin/cl",
    "rebrew/msvc:6.0-sp3-win32": "/usr/local/bin/cl",
    "rebrew/msvc:6.0-sp4-win32": "/usr/local/bin/cl",
    "rebrew/msvc:6.0-sp5-pp-win32": "/usr/local/bin/cl",
    "rebrew/msvc:6.0-sp5-win32": "/usr/local/bin/cl",
    "rebrew/msvc:6.0-sp6-win32": "/usr/local/bin/cl",
    "rebrew/msvc:6.0-win32": "/usr/local/bin/cl",
    "rebrew/msvc:6.0-win9x-win32": "/usr/local/bin/cl",
    "rebrew/msvc:7.0-rtm-win32": "/usr/local/bin/cl",
    "rebrew/msvc:7.0-sp1-win32": "/usr/local/bin/cl",
    "rebrew/msvc:7.0-win32": "/usr/local/bin/cl",
    "rebrew/msvc:7.1-sp1-win32": "/usr/local/bin/cl",
    "rebrew/msvc:7.1-win32": "/usr/local/bin/cl",
    "rebrew/msvc:8.0-sp1-win32": "/usr/local/bin/cl",
    "rebrew/msvc:8.0-win32": "/usr/local/bin/cl",
    "rebrew/msvc:9.0-sp1-win32": "/usr/local/bin/cl",
    "rebrew/msvc:9.0-win32": "/usr/local/bin/cl",
    "rebrew/watcom:2.0-win16": "/usr/local/bin/wcc",
    "rebrew/watcom:2.0-win32": "/usr/local/bin/wcc386",
}


def _specs(
    rows: tuple[tuple[str, str, str], ...],
    **defaults: Any,
) -> dict[str, ToolchainSpec]:
    return {
        name: ToolchainSpec(name=name, image=image, description=description, **defaults)
        for name, image, description in rows
    }


def _vendored(rel: str) -> Path | None:
    p = vendored_path(rel)
    return p if p.exists() else None


def _msvc_win32_specs(
    rows: tuple[tuple[str, str, str, str, str, str], ...],
) -> dict[str, ToolchainSpec]:
    return {
        name: ToolchainSpec(
            name=name,
            image=image,
            binary="cl",
            runtime="wine",
            flags_style="msvc",
            obj_ext=".obj",
            tool_root=tool_root,
            host_path=_vendored(vrel),
            host_bin=host_bin,
            description=description,
        )
        for name, image, tool_root, vrel, host_bin, description in rows
    }


def _posix(
    name: str,
    image: str,
    description: str,
    *,
    binary: str = "cc",
    runtime: Any = "native",
    bits: int = 32,
    **extra: Any,
) -> ToolchainSpec:
    return ToolchainSpec(
        name=name,
        image=image,
        binary=binary,
        image_entrypoint=f"/usr/local/bin/{binary}",
        runtime=runtime,
        flags_style="posix",
        obj_ext=".o",
        bits=bits,
        description=description,
        **extra,
    )


#: Packaged toolchain registry, the base discovered toolchains merge onto.
#: Public :data:`TOOLCHAINS` adds entry-point providers and the project TOML
#: overlay; keep packaged specs distinct from user components.
BUILTIN_TOOLCHAINS: dict[str, ToolchainSpec] = {
    **_specs(
        (
            (
                "vbcc-0.9h-p2-amiga",
                "rebrew/vbcc:0.9h-p2-amiga",
                "VBCC 0.9h p2 / VASM 2.0d / VLINK 0.18a; Amiga Hunk compile-only, matching unsupported",
            ),
            (
                "ack-6.2-7afa32a-linux386",
                "rebrew/ack:6.2-7afa32a-linux386",
                "ack-6.2-7afa32a-linux386; compile-only, matching unsupported",
            ),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    "cc65-2.19-c64": _posix(
        "cc65-2.19-c64",
        "rebrew/cc65:2.19-c64",
        "cc65-2.19-c64; compile-only, matching unsupported",
        bits=8,
    ),
    "devkita64-16.1.0-1": _posix(
        "devkita64-16.1.0-1", "rebrew/devkita64:16.1.0-1-elf", "devkitA64 GCC 16.1.0-1", bits=64
    ),
    **_specs(
        (
            ("devkitarm-16.1.0-1", "rebrew/devkitarm:16.1.0-1-elf", "devkitARM GCC 16.1.0-1"),
            ("devkitppc-16.2.0-1", "rebrew/devkitppc:16.2.0-1-elf", "devkitPPC GCC 16.2.0-1"),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    "gbdk-4.5.0-sm83": _posix(
        "gbdk-4.5.0-sm83",
        "rebrew/gbdk:4.5.0-sm83-gb",
        "gbdk-4.5.0-sm83; compile-only, matching unsupported",
        bits=8,
    ),
    "ia16-gcc-6.3.0-20260612": _posix(
        "ia16-gcc-6.3.0-20260612",
        "rebrew/ia16:6.3.0-20260612-msdos",
        "IA-16 GCC 6.3.0 (20260612)",
        bits=16,
    ),
    **_specs(
        (
            (
                "llvm-mos-23.3.0-c64",
                "rebrew/llvm-mos:23.3.0-c64-mos",
                "llvm-mos-23.3.0-c64; compile-only, matching unsupported",
            ),
            (
                "llvm-mos-23.3.0-nes",
                "rebrew/llvm-mos:23.3.0-nes-mos",
                "llvm-mos-23.3.0-nes; compile-only, matching unsupported",
            ),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=8,
    ),
    "mintelf-gcc-15.2.0": _posix(
        "mintelf-gcc-15.2.0", "rebrew/mintelf:15.2.0-atari", "MiNT ELF GCC 15.2.0"
    ),
    **_specs(
        (
            ("quickc-1.0", "rebrew/quickc:1.0-msdos", "Microsoft QuickC 1.0 (16-bit, DOSBox)"),
            ("quickc-2.0", "rebrew/quickc:2.0-msdos", "Microsoft QuickC 2.0 (16-bit, DOSBox)"),
            ("quickc-2.50", "rebrew/quickc:2.50-msdos", "Microsoft QuickC 2.50"),
            ("quickc-2.51", "rebrew/quickc:2.51-msdos", "Microsoft QuickC 2.51 (16-bit, DOSBox)"),
        ),
        binary="quickc",
        image_entrypoint="/usr/local/bin/quickc",
        runtime="dosbox",
        flags_style="msvc",
        obj_ext=".obj",
        bits=16,
        arg_style="dos",
    ),
    "retro68-16.0.0-0cbd3cb-m68k": _posix(
        "retro68-16.0.0-0cbd3cb-m68k",
        "rebrew/retro68:16.0.0-0cbd3cb-m68k-macos",
        "Retro68 m68k GCC 16.0.0",
    ),
    **_specs(
        (
            (
                "sdcc-4.6.0-8051",
                "rebrew/sdcc:4.6.0-8051",
                "sdcc-4.6.0-8051; compile-only, matching unsupported",
            ),
            (
                "sdcc-4.6.0-sm83",
                "rebrew/sdcc:4.6.0-sm83",
                "sdcc-4.6.0-sm83; compile-only, matching unsupported",
            ),
            (
                "sdcc-4.6.0-stm8",
                "rebrew/sdcc:4.6.0-stm8",
                "sdcc-4.6.0-stm8; compile-only, matching unsupported",
            ),
            (
                "sdcc-4.6.0-z80",
                "rebrew/sdcc:4.6.0-z80",
                "sdcc-4.6.0-z80; compile-only, matching unsupported",
            ),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="native",
        flags_style="posix",
        obj_ext=".rel",
        bits=8,
    ),
    "watcom-2.0-20261001-win16": ToolchainSpec(
        name="watcom-2.0-20261001-win16",
        image="rebrew/watcom:2.0-20261001-win16",
        binary="wcc",
        image_entrypoint="/usr/local/bin/wcc",
        runtime="native",
        flags_style="posix",
        obj_ext=".obj",
        bits=16,
        description="Open Watcom 2.0 (win16, native) 2026-10-01",
        arg_style="watcom",
    ),
    "watcom-2.0-20261001-win32": ToolchainSpec(
        name="watcom-2.0-20261001-win32",
        image="rebrew/watcom:2.0-20261001-win32",
        binary="wcc386",
        image_entrypoint="/usr/local/bin/wcc386",
        runtime="native",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Open Watcom 2.0 (win32, native) 2026-10-01",
        arg_style="watcom",
    ),
    "z88dk-2.4-sccz80": _posix(
        "z88dk-2.4-sccz80",
        "rebrew/z88dk:2.4-sccz80-z80",
        "z88dk-2.4-sccz80; compile-only, matching unsupported",
        bits=8,
    ),
    "agbcc": _posix(
        "agbcc", "rebrew/agbcc:gba", "agbcc (GBA)", binary="agbcc", arg_style="pipeline"
    ),
    "agbcc-arm-gba": _posix(
        "agbcc-arm-gba",
        "rebrew/agbcc:arm-gba",
        "agbcc (ARM mode, GBA)",
        binary="agbcc_arm",
        arg_style="pipeline",
    ),
    "agbcc-fe8j": _posix(
        "agbcc-fe8j",
        "rebrew/agbcc:fe8j-gba",
        "agbcc FE8J (GBA)",
        binary="agbcc",
        arg_style="pipeline",
    ),
    "agbcc-old-gba": _posix(
        "agbcc-old-gba",
        "rebrew/agbcc:old-gba",
        "agbcc (old front end, GBA)",
        binary="old_agbcc",
        arg_style="pipeline",
    ),
    "agbccpp": _posix(
        "agbccpp", "rebrew/agbccpp:gba", "agbccpp (GBA)", binary="agbccpp", arg_style="pipeline"
    ),
    **_specs(
        (
            ("armcc-4.0-771", "rebrew/armcc:4.0-771-3ds", "ARMCC 4.0-771 (3DS)"),
            ("armcc-4.0-821", "rebrew/armcc:4.0-821-3ds", "ARMCC 4.0-821 (3DS)"),
            ("armcc-4.0-865", "rebrew/armcc:4.0-865-3ds", "ARMCC 4.0-865 (3DS)"),
            ("armcc-4.0-902", "rebrew/armcc:4.0-902-3ds", "ARMCC 4.0-902 (3DS)"),
            ("armcc-4.1-1049", "rebrew/armcc:4.1-1049-3ds", "ARMCC 4.1-1049 (3DS)"),
            ("armcc-4.1-1440", "rebrew/armcc:4.1-1440-3ds", "ARMCC 4.1-1440 (3DS)"),
            ("armcc-4.1-1454", "rebrew/armcc:4.1-1454-3ds", "ARMCC 4.1-1454 (3DS)"),
            ("armcc-4.1-561", "rebrew/armcc:4.1-561-3ds", "ARMCC 4.1-561 (3DS)"),
            ("armcc-4.1-713", "rebrew/armcc:4.1-713-3ds", "ARMCC 4.1-713 (3DS)"),
            ("armcc-4.1-791", "rebrew/armcc:4.1-791-3ds", "ARMCC 4.1-791 (3DS)"),
            ("armcc-4.1-844", "rebrew/armcc:4.1-844-3ds", "ARMCC 4.1-844 (3DS)"),
            ("armcc-4.1-894", "rebrew/armcc:4.1-894-3ds", "ARMCC 4.1-894 (3DS)"),
            ("armcc-4.1-921", "rebrew/armcc:4.1-921-3ds", "ARMCC 4.1-921 (3DS)"),
            ("armcc-5.04-82", "rebrew/armcc:5.04-82-3ds", "ARMCC 5.04-82 (3DS)"),
        ),
        binary="armcc",
        image_entrypoint="/usr/local/bin/armcc",
        runtime="wine",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    "bootlin-m68k-glibc-2026.08-1": _posix(
        "bootlin-m68k-glibc-2026.08-1",
        "rebrew/bootlin:m68k-glibc-2026.08-1-linux",
        "bootlin-m68k-glibc-2026.08-1",
    ),
    "borland-1.0": ToolchainSpec(
        name="borland-1.0",
        image="rebrew/borland:1.0-msdos",
        binary="tcc",
        image_entrypoint="/usr/local/bin/tcc",
        runtime="dosbox",
        flags_style="posix",
        obj_ext=".obj",
        bits=16,
        description="Turbo C 1.0 (16-bit, DOSBox)",
        arg_style="dos",
    ),
    **_specs(
        (
            (
                "borland-2.0-decompme",
                "rebrew/borland:2.0-decompme-win16",
                "Borland C++ 2.0 (decomp.me repack)",
            ),
            (
                "borland-3.1-decompme",
                "rebrew/borland:3.1-decompme-win16",
                "Borland C++ 3.1 (decomp.me repack)",
            ),
        ),
        binary="bcc",
        image_entrypoint="/usr/local/bin/bcc",
        runtime="dosbox",
        flags_style="posix",
        obj_ext=".obj",
        bits=16,
        arg_style="dos",
    ),
    "borland-5.0": ToolchainSpec(
        name="borland-5.0",
        image="rebrew/borland:5.0-win32",
        binary="bcc",
        image_entrypoint="/usr/local/bin/bcc",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Borland C++ 5.0 (win32, wine)",
        arg_style="borland",
        tool_root="/opt/bcc50/BIN",
    ),
    "borland-5.6": ToolchainSpec(
        name="borland-5.6",
        image="rebrew/borland:5.6-win32",
        binary="bcc",
        image_entrypoint="/usr/local/bin/bcc",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Borland C++ 5.6 (win32, wine)",
        arg_style="borland",
    ),
    "borland-tcpp-1.0": ToolchainSpec(
        name="borland-tcpp-1.0",
        image="rebrew/borland:tcpp-1.0-msdos",
        binary="tcc",
        image_entrypoint="/usr/local/bin/tcc",
        runtime="dosbox",
        flags_style="posix",
        obj_ext=".obj",
        bits=16,
        description="Turbo C++ 1.0 (16-bit, DOSBox)",
        arg_style="dos",
    ),
    "clang-3.9.1": ToolchainSpec(
        name="clang-3.9.1",
        image="rebrew/clang:3.9.1-switch",
        binary="clang",
        image_entrypoint="/usr/local/bin/clang",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=64,  # AArch64 ELF64 objects (Switch)
        description="Clang 3.9.1 (Switch)",
    ),
    "clang-4.0.1": ToolchainSpec(
        name="clang-4.0.1",
        image="rebrew/clang:4.0.1-switch",
        binary="clang",
        image_entrypoint="/usr/local/bin/clang",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=64,  # AArch64 ELF64 objects (Switch)
        description="Clang 4.0.1 (Switch)",
    ),
    "clang-8.0.0": ToolchainSpec(
        name="clang-8.0.0",
        image="rebrew/clang:8.0.0-switch",
        binary="clang",
        image_entrypoint="/usr/local/bin/clang",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=64,  # AArch64 ELF64 objects (Switch)
        description="Clang 8.0.0 (Switch)",
    ),
    "clang-9.0.0": ToolchainSpec(
        name="clang-9.0.0",
        image="rebrew/clang:9.0.0-switch",
        binary="clang",
        image_entrypoint="/usr/local/bin/clang",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=64,  # AArch64 ELF64 objects (Switch)
        description="Clang 9.0.0 (Switch)",
    ),
    "djgpp-12.2.0": _posix("djgpp-12.2.0", "rebrew/djgpp:12.2.0-msdos", "djgpp-12.2.0"),
    "ee-gcc-2.9-990721": ToolchainSpec(
        name="ee-gcc-2.9-990721",
        image="rebrew/ee-gcc:2.9-990721-ps2",
        binary="ee-gcc",
        image_entrypoint="/usr/local/bin/ee-gcc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
        description="EE-GCC 2.9-990721 (PS2)",
        # The manifest row's `withdrawn`, which tests/test_toolchain.py holds it to.
        withdrawn=(
            "its cc1 prints the error for a missing include or an `#error` line and "
            "still exits 0, so the driver assembles an object from source that did "
            "not preprocess; the image is not built or offered as ee-gcc-2.9-990721 "
            "until the wrapper fails such a compile"
        ),
    ),
    **_specs(
        (
            ("ee-gcc-2.9-991111", "rebrew/ee-gcc:2.9-991111-ps2", "EE-GCC 2.9-991111 (PS2)"),
            (
                "ee-gcc-2.9-991111-01",
                "rebrew/ee-gcc:2.9-991111-01-ps2",
                "EE-GCC 2.9-991111-01 (PS2)",
            ),
            (
                "ee-gcc-2.9-991111-01-dtls13010",
                "rebrew/ee-gcc:2.9-991111-01-dtls13010-ps2",
                "EE-GCC 2.9-991111-01-dtls13010 (PS2)",
            ),
            ("ee-gcc-2.9-991111a", "rebrew/ee-gcc:2.9-991111a-ps2", "EE-GCC 2.9-991111a (PS2)"),
        ),
        binary="ee-gcc",
        image_entrypoint="/usr/local/bin/ee-gcc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            (
                "ee-gcc-2.9-991111b-r4",
                "rebrew/ee-gcc:2.9-991111b-r4-ps2",
                "EE-GCC 2.9-991111b-r4 (PS2)",
            ),
            ("ee-gcc-2.95.2-273a", "rebrew/ee-gcc:2.95.2-273a-ps2", "EE-GCC 2.95.2-273a (PS2)"),
            ("ee-gcc-2.95.2-274", "rebrew/ee-gcc:2.95.2-274-ps2", "EE-GCC 2.95.2-274 (PS2)"),
            ("ee-gcc-2.95.3-107", "rebrew/ee-gcc:2.95.3-107-ps2", "EE-GCC 2.95.3-107 (PS2)"),
            ("ee-gcc-2.95.3-114", "rebrew/ee-gcc:2.95.3-114-ps2", "EE-GCC 2.95.3-114 (PS2)"),
            ("ee-gcc-2.95.3-136", "rebrew/ee-gcc:2.95.3-136-ps2", "EE-GCC 2.95.3-136 (PS2)"),
        ),
        binary="ee-gcc",
        image_entrypoint="/usr/local/bin/ee-gcc",
        runtime="wine",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    "ee-gcc-2.96": _posix(
        "ee-gcc-2.96", "rebrew/ee-gcc:2.96-ps2", "EE-GCC 2.96 (PS2)", binary="ee-gcc"
    ),
    "ee-gcc-3.2-030210-beta2": _posix(
        "ee-gcc-3.2-030210-beta2",
        "rebrew/ee-gcc:3.2-030210-beta2-ps2",
        "EE-GCC 3.2-030210-beta2 (PS2)",
        binary="ee-gcc",
        runtime="wine",
    ),
    **_specs(
        (
            ("ee-gcc-3.2-030926", "rebrew/ee-gcc:3.2-030926-ps2", "EE-GCC 3.2-030926 (PS2)"),
            ("ee-gcc-3.2-040921", "rebrew/ee-gcc:3.2-040921-ps2", "EE-GCC 3.2-040921 (PS2)"),
        ),
        binary="ee-gcc",
        image_entrypoint="/usr/local/bin/ee-gcc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            ("gcc-2.5.7-mipsel", "rebrew/gcc:2.5.7-mipsel-ps1", "GCC 2.5.7 (PS1)"),
            ("gcc-2.5.7-psx", "rebrew/gcc:2.5.7-psx-ps1", "GCC 2.5.7-psx (PS1)"),
            ("gcc-2.6.0-mipsel", "rebrew/gcc:2.6.0-mipsel-ps1", "GCC 2.6.0 (PS1)"),
            ("gcc-2.6.0-psx", "rebrew/gcc:2.6.0-psx-ps1", "GCC 2.6.0-psx (PS1)"),
            ("gcc-2.6.3-mipsel", "rebrew/gcc:2.6.3-mipsel-ps1", "GCC 2.6.3 (PS1)"),
            ("gcc-2.6.3-ps1", "rebrew/gcc:2.6.3-ps1", "GCC 2.6.3 (PS1)"),
            ("gcc-2.7.0-mipsel", "rebrew/gcc:2.7.0-mipsel-ps1", "GCC 2.7.0-mipsel (PS1)"),
            ("gcc-2.7.1-mipsel", "rebrew/gcc:2.7.1-mipsel-ps1", "GCC 2.7.1-mipsel (PS1)"),
            ("gcc-2.7.2-cdk", "rebrew/gcc:2.7.2-cdk-ps1", "GCC 2.7.2-cdk (PS1)"),
            ("gcc-2.7.2-kmc", "rebrew/gcc:2.7.2-kmc-n64", "GCC 2.7.2 KMC (N64)"),
            ("gcc-2.7.2-mipsel", "rebrew/gcc:2.7.2-mipsel-ps1", "GCC 2.7.2 (PS1)"),
            ("gcc-2.7.2-psx", "rebrew/gcc:2.7.2-psx-ps1", "GCC 2.7.2 psx (PS1)"),
        ),
        binary="gcc",
        image_entrypoint="/usr/local/bin/gcc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            ("gcc-2.7.2-sn0001", "rebrew/gcc:2.7.2-sn0001-n64", "GCC 2.7.2 SN0001 (N64)"),
            (
                "gcc-2.7.2-sn0001-cxx",
                "rebrew/gcc:2.7.2-sn0001-cxx-n64",
                "GCC 2.7.2 SN0001 C++ (N64)",
            ),
            ("gcc-2.7.2-sn0004", "rebrew/gcc:2.7.2-sn0004-n64", "GCC 2.7.2 SN0004 (N64)"),
            ("gcc-2.7.2-sn0006", "rebrew/gcc:2.7.2-sn0006-n64", "GCC 2.7.2 SN0006 (N64)"),
            (
                "gcc-2.7.2-sn0006-cxx",
                "rebrew/gcc:2.7.2-sn0006-cxx-n64",
                "GCC 2.7.2 SN0006 C++ (N64)",
            ),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="wibo",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
        arg_style="pipeline",
    ),
    "gcc-2.7.2-snew": _posix(
        "gcc-2.7.2-snew", "rebrew/gcc:2.7.2-snew-n64", "GCC 2.7.2 SNEW (N64)", arg_style="pipeline"
    ),
    **_specs(
        (
            ("gcc-2.7.2.1-mipsel", "rebrew/gcc:2.7.2.1-mipsel-ps1", "GCC 2.7.2.1 (PS1)"),
            ("gcc-2.7.2.2-mipsel", "rebrew/gcc:2.7.2.2-mipsel-ps1", "GCC 2.7.2.2 (PS1)"),
            ("gcc-2.7.2.3-mipsel", "rebrew/gcc:2.7.2.3-mipsel-ps1", "GCC 2.7.2.3 (PS1)"),
            ("gcc-2.8.0-mipsel", "rebrew/gcc:2.8.0-mipsel-ps1", "GCC 2.8.0 (PS1)"),
            ("gcc-2.8.0-psx", "rebrew/gcc:2.8.0-psx-ps1", "GCC 2.8.0-psx (PS1)"),
            ("gcc-2.8.1-mipsel", "rebrew/gcc:2.8.1-mipsel-ps1", "GCC 2.8.1 (PS1)"),
            ("gcc-2.8.1-pm", "rebrew/gcc:2.8.1-pm-n64", "GCC 2.8.1 PM (N64)"),
            ("gcc-2.8.1-psx", "rebrew/gcc:2.8.1-psx-ps1", "GCC 2.8.1-psx (PS1)"),
        ),
        binary="gcc",
        image_entrypoint="/usr/local/bin/gcc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            ("gcc-2.8.1-sn", "rebrew/gcc:2.8.1-sn-n64", "GCC 2.8.1 SN (N64)"),
            ("gcc-2.8.1-sn-cxx", "rebrew/gcc:2.8.1-sn-cxx-n64", "GCC 2.8.1 SN C++ (N64)"),
            ("gcc-2.8.1-snew-cxx", "rebrew/gcc:2.8.1-snew-cxx-n64", "GCC 2.8.1 SNEW C++ (N64)"),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="wibo",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
        arg_style="pipeline",
    ),
    **_specs(
        (
            ("gcc-2.91.66-mipsel", "rebrew/gcc:2.91.66-mipsel-ps1", "GCC 2.91.66-mipsel (PS1)"),
            ("gcc-2.91.66-psx", "rebrew/gcc:2.91.66-psx-ps1", "GCC 2.91.66-psx (PS1)"),
            ("gcc-2.95.2-mipsel", "rebrew/gcc:2.95.2-mipsel-ps1", "GCC 2.95.2 (PS1)"),
            ("gcc-2.95.2-ps1", "rebrew/gcc:2.95.2-ps1", "GCC 2.95.2 (PS1)"),
            ("gcc-2.96", "rebrew/gcc:2.96-gba", "GCC 2.96 Camelot (GBA)"),
        ),
        binary="gcc",
        image_entrypoint="/usr/local/bin/gcc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    "gcc-3.1-1041": _posix(
        "gcc-3.1-1041",
        "rebrew/gcc:3.1-1041-macos",
        "Apple GCC 3.1, build 1041 (macOS)",
        arg_style="pipeline",
    ),
    "gcc-3.2-rh8": _posix(
        "gcc-3.2-rh8",
        "rebrew/gcc:3.2-rh8-linux-i386",
        "GCC 3.2 (Red Hat 8, i386 Linux)",
        binary="gcc",
    ),
    **_specs(
        (
            ("gcc-4.0.0-5026", "rebrew/gcc:4.0.0-5026-macos", "Apple GCC 4.0.0 build 5026 (macOS)"),
            ("gcc-4.0.1-5363", "rebrew/gcc:4.0.1-5363-macos", "Apple GCC 4.0.1 build 5363 (macOS)"),
            ("gcc-4.0.1-5370", "rebrew/gcc:4.0.1-5370-macos", "Apple GCC 4.0.1 build 5370 (macOS)"),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
        arg_style="pipeline",
    ),
    **_specs(
        (
            (
                "gcc-4.4.0-mips64-elf",
                "rebrew/gcc:4.4.0-mips64-elf-n64",
                "GCC 4.4.0 mips64-elf (N64)",
            ),
            ("gcc-egcs-1.1.2-4", "rebrew/gcc:egcs-1.1.2-4-n64", "EGCS 1.1.2-4 (N64)"),
            ("gcc-egcs-1.1.2-4c", "rebrew/gcc:egcs-1.1.2-4c-n64", "EGCS 1.1.2-4c (N64)"),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    "ghs-5.3.22": _posix(
        "ghs-5.3.22",
        "rebrew/ghs:5.3.22-wiiu",
        "Green Hills 5.3.22 (Wii U)",
        binary="cxppc",
        runtime="wine",
    ),
    "icc-5.0.1-010525z": _posix(
        "icc-5.0.1-010525z",
        "rebrew/icc:5.0.1-010525z-win32",
        "Intel C++ 5.0.1 (win32)",
        binary="icl",
        runtime="wibo",
    ),
    **_specs(
        (
            ("ido-4.1", "rebrew/ido:4.1-n64", "IDO 4.1 (N64, qemu-irix-4.0)"),
            ("ido-5.2", "rebrew/ido:5.2-n64", "IDO 5.2 (N64, qemu-irix)"),
            ("ido-5.3-cxx", "rebrew/ido:5.3-cxx-n64", "IDO 5.3 C++ (N64, qemu-irix)"),
            ("ido-5.3-irix", "rebrew/ido:5.3-irix-n64", "IDO 5.3 IRIX originals (N64, qemu-irix)"),
            ("ido-5.3-linux", "rebrew/ido:5.3-linux", "IDO 5.3 (MIPS, N64)"),
            (
                "ido-5.3-mipspro6.2-cxx",
                "rebrew/ido:5.3-mipspro6.2-cxx-n64",
                "IDO 5.3 with MIPSpro 6.2 C++ (N64)",
            ),
            ("ido-6.0", "rebrew/ido:6.0-n64", "IDO 6.0 (N64, qemu-irix)"),
            ("ido-6.2", "rebrew/ido:6.2-n64", "IDO 6.2 (MIPS, N64)"),
            ("ido-7.1-cxx", "rebrew/ido:7.1-cxx-n64", "IDO 7.1 C++ (MIPS, N64)"),
            ("ido-7.1-linux", "rebrew/ido:7.1-linux", "IDO 7.1 (MIPS, N64)"),
            ("ido-mipspro-744", "rebrew/ido:mipspro-744-n64", "MIPSpro 7.4.4 (N64, qemu-irix)"),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    "iop-gcc-2.8.1": _posix(
        "iop-gcc-2.8.1", "rebrew/iop-gcc:2.8.1-ps2", "IOP-GCC 2.8.1 (PS2)", binary="iop-gcc"
    ),
    "iop-gcc-2.95.2-102": _posix(
        "iop-gcc-2.95.2-102",
        "rebrew/iop-gcc:2.95.2-102-ps2",
        "IOP-GCC 2.95.2-102 (PS2)",
        binary="iop-gcc",
        runtime="wine",
    ),
    **_specs(
        (
            ("msc-3.0", "rebrew/msc:3.0-msdos", "Microsoft C 3.0 (16-bit, DOSBox)"),
            ("msc-4.0", "rebrew/msc:4.0-msdos", "Microsoft C 4.0 (16-bit, DOSBox)"),
            ("msc-5.0", "rebrew/msc:5.0-msdos", "Microsoft C 5.0 (16-bit, DOSBox)"),
        ),
        binary="msc",
        image_entrypoint="/usr/local/bin/msc",
        runtime="dosbox",
        flags_style="msvc",
        obj_ext=".obj",
        bits=16,
        arg_style="dos",
    ),
    "msc-5.1": ToolchainSpec(
        name="msc-5.1",
        image="rebrew/msc:5.1-msdos",
        binary="mscl",
        image_entrypoint="/usr/local/bin/mscl",
        runtime="dosbox",
        flags_style="msvc",
        obj_ext=".obj",
        bits=16,
        description="Microsoft C 5.1 (DOS)",
        arg_style="dos",
    ),
    "msc-6.0": ToolchainSpec(
        name="msc-6.0",
        image="rebrew/msc:6.0-msdos",
        binary="msc60",
        image_entrypoint="/usr/local/bin/msc60",
        runtime="dosbox",
        flags_style="msvc",
        obj_ext=".obj",
        bits=16,
        description="Microsoft C 6.0 (DOS)",
        arg_style="dos",
    ),
    "msvc-12.0-u4": ToolchainSpec(
        name="msvc-12.0-u4",
        image="rebrew/msvc:12.0-u4-win32",
        binary="cl",
        image_entrypoint="/usr/local/bin/cl",
        runtime="wine",
        flags_style="msvc",
        obj_ext=".obj",
        bits=32,
        description="msvc-12.0-u4",
        tool_root="/opt/msvc12.0-u4/msvc12/bin",
    ),
    "msvc-6.0-sp5-crt": ToolchainSpec(
        name="msvc-6.0-sp5-crt",
        image="rebrew/msvc:6.0-sp5-crt-win32",
        binary="cl",
        image_entrypoint="/usr/local/bin/cl",
        tool_root="/opt/msvc6.0-sp5-crt/VC98/Bin",
        runtime="wine",
        flags_style="msvc",
        obj_ext=".obj",
        bits=32,
        description="MSVC 6.0-sp5 with native VC6 CRT (win32, wine)",
    ),
    "msvc-8.0-portable": ToolchainSpec(
        name="msvc-8.0-portable",
        image="rebrew/msvc:8.0-portable-win32",
        binary="cl",
        image_entrypoint="/usr/local/bin/cl",
        tool_root="/opt/msvc8.0-portable/bin",
        runtime="wine",
        flags_style="msvc",
        obj_ext=".obj",
        bits=32,
        description="MSVC 8.0 portable repack (win32)",
    ),
    **_specs(
        (
            (
                "msvc-ppc-14.00.2110",
                "rebrew/msvc-ppc:14.00.2110-x360",
                "MSVC PPC 14.00.2110 (Xbox 360)",
            ),
            (
                "msvc-ppc-16.00.11886",
                "rebrew/msvc-ppc:16.00.11886-x360",
                "MSVC PPC 16.00.11886 (Xbox 360)",
            ),
        ),
        binary="cl",
        image_entrypoint="/usr/local/bin/cl",
        runtime="wine",
        flags_style="msvc",
        obj_ext=".obj",
        bits=32,
    ),
    **_specs(
        (
            ("mwcc-2.3.3-144", "rebrew/mwcc:2.3.3-144-gc", "MWCC 2.3.3-144 (GameCube)"),
            ("mwcc-2.3.3-159", "rebrew/mwcc:2.3.3-159-gc", "MWCC 2.3.3-159 (gc)"),
            ("mwcc-2.3.3-159p1", "rebrew/mwcc:2.3.3-159p1-gc", "MWCC 2.3.3-159p1 (GameCube)"),
            ("mwcc-2.3.3-163", "rebrew/mwcc:2.3.3-163-gc", "MWCC 2.3.3 b163 (GameCube)"),
            ("mwcc-2.3.3-163e", "rebrew/mwcc:2.3.3-163e-gc", "MWCC 2.3.3-163e (GameCube)"),
            ("mwcc-2.3.3-163n", "rebrew/mwcc:2.3.3-163n-gc", "MWCC 2.3.3-163n (GameCube)"),
            ("mwcc-2.4.2-53", "rebrew/mwcc:2.4.2-53-gc", "MWCC 2.4.2-53 (GameCube)"),
            ("mwcc-2.4.2-81", "rebrew/mwcc:2.4.2-81-gc", "MWCC 2.4.2-81 (gc)"),
            ("mwcc-2.4.2-81r", "rebrew/mwcc:2.4.2-81r-gc", "MWCC 2.4.2-81r (GameCube)"),
            ("mwcc-2.4.7-105", "rebrew/mwcc:2.4.7-105-gc", "MWCC 2.4.7-105 (GameCube)"),
            ("mwcc-2.4.7-107", "rebrew/mwcc:2.4.7-107-gc", "MWCC 2.4.7-107 (GameCube)"),
            ("mwcc-2.4.7-108", "rebrew/mwcc:2.4.7-108-gc", "MWCC 2.4.7-108 (gc)"),
            ("mwcc-2.4.7-92", "rebrew/mwcc:2.4.7-92-gc", "MWCC 2.4.7-92 (GameCube)"),
            ("mwcc-2.4.7-92p1", "rebrew/mwcc:2.4.7-92p1-wii", "MWCC 2.4.7 92p1 (Wii)"),
            ("mwcc-4.1-51213", "rebrew/mwcc:4.1-51213-gc", "MWCC 4.1-51213 (GameCube)"),
            ("mwcc-4.1-60126", "rebrew/mwcc:4.1-60126-gc", "MWCC 4.1-60126 (GameCube)"),
            ("mwcc-4.1-60209", "rebrew/mwcc:4.1-60209-gc", "MWCC 4.1-60209 (GameCube)"),
            ("mwcc-4.1-60831", "rebrew/mwcc:4.1-60831-gc", "MWCC 4.1-60831 (GameCube)"),
            ("mwcc-4.2-127", "rebrew/mwcc:4.2-127-wii", "MWCC 4.2-127 (Wii)"),
            ("mwcc-4.2-140", "rebrew/mwcc:4.2-140-wii", "MWCC 4.2-140 (Wii)"),
            ("mwcc-4.2-142", "rebrew/mwcc:4.2-142-wii", "MWCC 4.2-142 (Wii)"),
            ("mwcc-4.2-60308", "rebrew/mwcc:4.2-60308-gc", "MWCC 4.2-60308 (GameCube)"),
            ("mwcc-4.2-60422", "rebrew/mwcc:4.2-60422-gc", "MWCC 4.2-60422 (GameCube)"),
            ("mwcc-4.3-145", "rebrew/mwcc:4.3-145-wii", "MWCC 4.3-145 (Wii)"),
            ("mwcc-4.3-151", "rebrew/mwcc:4.3-151-wii", "MWCC 4.3-151 (Wii)"),
            ("mwcc-4.3-172", "rebrew/mwcc:4.3-172-wii", "MWCC 4.3-172 (Wii)"),
            ("mwcc-4.3-188", "rebrew/mwcc:4.3-188-wii", "MWCC 4.3-188 (Wii)"),
            ("mwcc-4.3-202", "rebrew/mwcc:4.3-202-wii", "MWCC 4.3-202 (Wii)"),
            ("mwcc-4.3-213", "rebrew/mwcc:4.3-213-wii", "MWCC 4.3-213 (wii)"),
        ),
        binary="mwcceppc",
        image_entrypoint="/usr/local/bin/mwcceppc",
        runtime="wine",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            ("mwccarm-2.0-56", "rebrew/mwccarm:2.0-56-nds", "MWCCARM 2.0-56 (NDS)"),
            ("mwccarm-2.0-72", "rebrew/mwccarm:2.0-72-nds", "MWCCARM 2.0-72 (NDS)"),
            ("mwccarm-2.0-79", "rebrew/mwccarm:2.0-79-nds", "MWCCARM 2.0-79 (NDS)"),
            ("mwccarm-2.0-82", "rebrew/mwccarm:2.0-82-nds", "MWCCARM 2.0-82 (NDS)"),
            ("mwccarm-2.0-84", "rebrew/mwccarm:2.0-84-nds", "MWCCARM 2.0-84 (NDS)"),
            ("mwccarm-2.0-87", "rebrew/mwccarm:2.0-87-nds", "MWCCARM 2.0-87 (NDS)"),
            ("mwccarm-3.0-114", "rebrew/mwccarm:3.0-114-nds", "MWCCARM 3.0-114 (NDS)"),
            ("mwccarm-3.0-123", "rebrew/mwccarm:3.0-123-nds", "MWCCARM 3.0-123 (NDS)"),
            ("mwccarm-3.0-126", "rebrew/mwccarm:3.0-126-nds", "MWCCARM 3.0-126 (NDS)"),
            ("mwccarm-3.0-131", "rebrew/mwccarm:3.0-131-nds", "MWCCARM 3.0-131 (NDS)"),
            ("mwccarm-3.0-133", "rebrew/mwccarm:3.0-133-nds", "MWCCARM 3.0-133 (NDS)"),
            ("mwccarm-3.0-134", "rebrew/mwccarm:3.0-134-nds", "MWCCARM 3.0-134 (NDS)"),
            ("mwccarm-3.0-136", "rebrew/mwccarm:3.0-136-nds", "MWCCARM 3.0-136 (NDS)"),
            ("mwccarm-3.0-137", "rebrew/mwccarm:3.0-137-nds", "MWCCARM 3.0-137 (NDS)"),
            ("mwccarm-3.0-138", "rebrew/mwccarm:3.0-138-nds", "MWCCARM 3.0-138 (NDS)"),
            ("mwccarm-3.0-139", "rebrew/mwccarm:3.0-139-nds", "MWCCARM 3.0-139 (NDS)"),
            ("mwccarm-4.0-1018", "rebrew/mwccarm:4.0-1018-nds", "MWCCARM 4.0-1018 (NDS)"),
            ("mwccarm-4.0-1024", "rebrew/mwccarm:4.0-1024-nds", "MWCCARM 4.0-1024 (NDS)"),
            ("mwccarm-4.0-1026", "rebrew/mwccarm:4.0-1026-nds", "MWCCARM 4.0-1026 (NDS)"),
            ("mwccarm-4.0-1027", "rebrew/mwccarm:4.0-1027-nds", "MWCCARM 4.0-1027 (NDS)"),
            ("mwccarm-4.0-1028", "rebrew/mwccarm:4.0-1028-nds", "MWCCARM 4.0-1028 (NDS)"),
            ("mwccarm-4.0-1034", "rebrew/mwccarm:4.0-1034-nds", "MWCCARM 4.0-1034 (NDS)"),
            ("mwccarm-4.0-1036", "rebrew/mwccarm:4.0-1036-nds", "MWCCARM 4.0-1036 (NDS)"),
            ("mwccarm-4.0-1051", "rebrew/mwccarm:4.0-1051-nds", "MWCCARM 4.0-1051 (NDS)"),
        ),
        binary="mwccarm",
        image_entrypoint="/usr/local/bin/mwccarm",
        runtime="wibo",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            ("mwccpsp-3.0.1-121", "rebrew/mwccpsp:3.0.1-121-psp", "MWCCPSP 3.0.1-121 (PSP)"),
            ("mwccpsp-3.0.1-134", "rebrew/mwccpsp:3.0.1-134-psp", "MWCCPSP 3.0.1-134 (PSP)"),
            ("mwccpsp-3.0.1-139", "rebrew/mwccpsp:3.0.1-139-psp", "MWCCPSP 3.0.1-139 (PSP)"),
            ("mwccpsp-3.0.1-147", "rebrew/mwccpsp:3.0.1-147-psp", "MWCCPSP 3.0.1-147 (PSP)"),
            ("mwccpsp-3.0.1-151", "rebrew/mwccpsp:3.0.1-151-psp", "MWCCPSP 3.0.1-151 (PSP)"),
            ("mwccpsp-3.0.1-180", "rebrew/mwccpsp:3.0.1-180-psp", "MWCCPSP 3.0.1-180 (PSP)"),
            ("mwccpsp-3.0.1-192", "rebrew/mwccpsp:3.0.1-192-psp", "MWCCPSP 3.0.1-192 (PSP)"),
            ("mwccpsp-3.0.1-201", "rebrew/mwccpsp:3.0.1-201-psp", "MWCCPSP 3.0.1-201 (PSP)"),
            ("mwccpsp-3.0.1-205", "rebrew/mwccpsp:3.0.1-205-psp", "MWCCPSP 3.0.1-205 (PSP)"),
            ("mwccpsp-3.0.1-210", "rebrew/mwccpsp:3.0.1-210-psp", "MWCCPSP 3.0.1-210 (PSP)"),
            ("mwccpsp-3.0.1-219", "rebrew/mwccpsp:3.0.1-219-psp", "MWCCPSP 3.0.1-219 (PSP)"),
        ),
        binary="mwccpsp",
        image_entrypoint="/usr/local/bin/mwccpsp",
        runtime="wibo",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            ("mwcps2-2.3-991202", "rebrew/mwcps2:2.3-991202-ps2", "MWCPS2 2.3-991202 (PS2)"),
            ("mwcps2-2.3.3-000906", "rebrew/mwcps2:2.3.3-000906-ps2", "MWCPS2 2.3.3-000906 (PS2)"),
        ),
        binary="mwcps2",
        image_entrypoint="/usr/local/bin/mwcps2",
        runtime="wibo",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    "mwcps2-2.4-001213": _posix(
        "mwcps2-2.4-001213",
        "rebrew/mwcps2:2.4-001213-ps2",
        "MWCPS2 2.4-001213 (PS2)",
        binary="mwccps2",
        runtime="wibo",
    ),
    "mwcps2-3.0-011126": _posix(
        "mwcps2-3.0-011126",
        "rebrew/mwcps2:3.0-011126-ps2",
        "MWCPS2 3.0-011126 (PS2)",
        binary="mwcps2",
        runtime="wibo",
    ),
    "mwcps2-3.0.1-020123": _posix(
        "mwcps2-3.0.1-020123",
        "rebrew/mwcps2:3.0.1-020123-ps2",
        "MWCPS2 3.0.1-020123 (PS2)",
        binary="mwccps2",
        runtime="wibo",
    ),
    **_specs(
        (
            (
                "mwcps2-3.0.1b103-040528",
                "rebrew/mwcps2:3.0.1b103-040528-ps2",
                "MWCPS2 3.0.1b103-040528 (PS2)",
            ),
            (
                "mwcps2-3.0.1b119-040914",
                "rebrew/mwcps2:3.0.1b119-040914-ps2",
                "MWCPS2 3.0.1b119-040914 (PS2)",
            ),
            (
                "mwcps2-3.0.1b145-050209",
                "rebrew/mwcps2:3.0.1b145-050209-ps2",
                "MWCPS2 3.0.1b145-050209 (PS2)",
            ),
            (
                "mwcps2-3.0.1b151-050317",
                "rebrew/mwcps2:3.0.1b151-050317-ps2",
                "MWCPS2 3.0.1b151-050317 (PS2)",
            ),
            (
                "mwcps2-3.0.1b198-051011",
                "rebrew/mwcps2:3.0.1b198-051011-ps2",
                "MWCPS2 3.0.1b198-051011 (PS2)",
            ),
            (
                "mwcps2-3.0.1b205-051227",
                "rebrew/mwcps2:3.0.1b205-051227-ps2",
                "MWCPS2 3.0.1b205-051227 (PS2)",
            ),
            (
                "mwcps2-3.0.1b210-060308",
                "rebrew/mwcps2:3.0.1b210-060308-ps2",
                "MWCPS2 3.0.1b210-060308 (PS2)",
            ),
            (
                "mwcps2-3.0.1b44-030325",
                "rebrew/mwcps2:3.0.1b44-030325-ps2",
                "MWCPS2 3.0.1b44-030325 (PS2)",
            ),
            (
                "mwcps2-3.0.1b51-030512",
                "rebrew/mwcps2:3.0.1b51-030512-ps2",
                "MWCPS2 3.0.1b51-030512 (PS2)",
            ),
            (
                "mwcps2-3.0.1b74-030811",
                "rebrew/mwcps2:3.0.1b74-030811-ps2",
                "MWCPS2 3.0.1b74-030811 (PS2)",
            ),
            (
                "mwcps2-3.0.1b75-030916",
                "rebrew/mwcps2:3.0.1b75-030916-ps2",
                "MWCPS2 3.0.1b75-030916 (PS2)",
            ),
            (
                "mwcps2-3.0.1b87-031208",
                "rebrew/mwcps2:3.0.1b87-031208-ps2",
                "MWCPS2 3.0.1b87-031208 (PS2)",
            ),
            (
                "mwcps2-3.0.1b95-040309",
                "rebrew/mwcps2:3.0.1b95-040309-ps2",
                "MWCPS2 3.0.1b95-040309 (PS2)",
            ),
        ),
        binary="mwcps2",
        image_entrypoint="/usr/local/bin/mwcps2",
        runtime="wibo",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    "mwcps2-3.0.3": _posix(
        "mwcps2-3.0.3",
        "rebrew/mwcps2:3.0.3-ps2",
        "MWCPS2 3.0.3 (PS2)",
        binary="mwccps2",
        runtime="wine",
    ),
    **_specs(
        (
            (
                "mwcps2-3.0b22-020926",
                "rebrew/mwcps2:3.0b22-020926-ps2",
                "MWCPS2 3.0b22-020926 (PS2)",
            ),
            (
                "mwcps2-3.0b38-030307",
                "rebrew/mwcps2:3.0b38-030307-ps2",
                "MWCPS2 3.0b38-030307 (PS2)",
            ),
            (
                "mwcps2-3.0b50-030527",
                "rebrew/mwcps2:3.0b50-030527-ps2",
                "MWCPS2 3.0b50-030527 (PS2)",
            ),
            (
                "mwcps2-3.0b52-030722",
                "rebrew/mwcps2:3.0b52-030722-ps2",
                "MWCPS2 3.0b52-030722 (PS2)",
            ),
        ),
        binary="mwcps2",
        image_entrypoint="/usr/local/bin/mwcps2",
        runtime="wibo",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            (
                "ndk-r8e-4.4.3",
                "rebrew/ndk:r8e-4.4.3-android-x86",
                "Android NDK r8e GCC 4.4.3 (x86)",
            ),
            ("ndk-r8e-4.7", "rebrew/ndk:r8e-4.7-android-x86", "Android NDK r8e GCC 4.7 (x86)"),
        ),
        binary="ndk-gcc",
        image_entrypoint="/usr/local/bin/ndk-gcc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            ("prodg-3.5", "rebrew/prodg:3.5-gc", "ProDG 3.5 (GameCube)"),
            ("prodg-3.5b140", "rebrew/prodg:3.5b140-gc", "PRODG 3.5b140 (GameCube)"),
            ("prodg-3.7", "rebrew/prodg:3.7-gc", "PRODG 3.7 (GameCube)"),
            ("prodg-3.8.1", "rebrew/prodg:3.8.1-gc", "ProDG 3.8.1 (GameCube)"),
            ("prodg-3.9.3", "rebrew/prodg:3.9.3-gc", "ProDG 3.9.3 (GameCube)"),
        ),
        binary="ngccc",
        image_entrypoint="/usr/local/bin/ngccc",
        runtime="wine",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            ("ps2dev-2.0.0-ee", "rebrew/ps2dev:2.0.0-ee-ps2", "ps2dev-2.0.0-ee"),
            ("ps2dev-2.0.0-iop", "rebrew/ps2dev:2.0.0-iop-ps2", "ps2dev-2.0.0-iop"),
            ("psp-gcc-1.3.1", "rebrew/psp-gcc:1.3.1-psp", "PSP GCC 1.3.1"),
            ("pspdev-20261001", "rebrew/pspdev:20261001-psp", "pspdev-20261001"),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    "pspsnc-1.2.7503.0": _posix(
        "pspsnc-1.2.7503.0",
        "rebrew/pspsnc:1.2.7503.0-psp",
        "PSPSNC 1.2.7503.0 (PSP)",
        binary="pspsnc",
        runtime="wine",
    ),
    **_specs(
        (
            ("psyq-2.6.3-221", "rebrew/psyq:2.6.3-ps1", "PSY-Q 2.6.3 (PlayStation 1, dosemu2)"),
            ("psyq-3.3", "rebrew/psyq:3.3-ps1", "PSY-Q 3.3 (PlayStation 1, dosemu2)"),
            ("psyq-3.5", "rebrew/psyq:3.5-ps1", "PSY-Q 3.5 (PlayStation 1, dosemu2)"),
            ("psyq-3.6", "rebrew/psyq:3.6-ps1", "PSY-Q 3.6 (PlayStation 1, dosemu2)"),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="dosemu2",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
        arg_style="pipeline",
    ),
    **_specs(
        (
            ("psyq-4.0", "rebrew/psyq:4.0-ps1", "PSY-Q 4.0 (PS1)"),
            ("psyq-4.1", "rebrew/psyq:4.1-ps1", "PSY-Q 4.1 (PS1)"),
            ("psyq-4.3", "rebrew/psyq:4.3-ps1", "PSY-Q 4.3 (PS1)"),
            ("psyq-4.4", "rebrew/psyq:4.4-ps1", "PSY-Q 4.4 (PS1)"),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="wibo",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
        arg_style="pipeline",
    ),
    "psyq-4.5": _posix("psyq-4.5", "rebrew/psyq:4.5-ps1", "PSY-Q 4.5 (PS1)"),
    "psyq-4.6": _posix(
        "psyq-4.6", "rebrew/psyq:4.6-ps1", "PSY-Q 4.6 (PS1)", runtime="wine", arg_style="pipeline"
    ),
    "saturn-cygnus-2.7-96Q3": _posix(
        "saturn-cygnus-2.7-96Q3",
        "rebrew/saturn:cygnus-2.7-96Q3-saturn",
        "Saturn Cygnus 2.7-96Q3 (dosemu2)",
        runtime="dosemu2",
        arg_style="pipeline",
    ),
    "saturn-cygnus-2.7-96Q3-native64": _posix(
        "saturn-cygnus-2.7-96Q3-native64",
        "rebrew/saturn:cygnus-2.7-96Q3-native64-saturn",
        "Saturn Cygnus 2.7-96Q3 (native64)",
        arg_style="pipeline",
    ),
    **_specs(
        (
            ("shc-5.0r10", "rebrew/shc:5.0r10-dreamcast", "SHC 5.0r10 (Dreamcast)"),
            ("shc-5.0r26", "rebrew/shc:5.0r26-dreamcast", "SHC 5.0r26 (Dreamcast)"),
            ("shc-5.0r28", "rebrew/shc:5.0r28-dreamcast", "SHC 5.0r28 (Dreamcast)"),
            ("shc-5.0r31", "rebrew/shc:5.0r31-dreamcast", "SHC 5.0r31 (Dreamcast)"),
            ("shc-5.0r32", "rebrew/shc:5.0r32-dreamcast", "SHC 5.0r32 (Dreamcast)"),
            ("shc-5.1r01", "rebrew/shc:5.1r01-dreamcast", "SHC 5.1r01 (Dreamcast)"),
            ("shc-5.1r03", "rebrew/shc:5.1r03-dreamcast", "SHC 5.1r03 (Dreamcast)"),
            ("shc-5.1r04", "rebrew/shc:5.1r04-dreamcast", "SHC 5.1r04 (Dreamcast)"),
            ("shc-5.1r08", "rebrew/shc:5.1r08-dreamcast", "SHC 5.1r08 (Dreamcast)"),
            ("shc-5.1r11", "rebrew/shc:5.1r11-dreamcast", "SHC 5.1r11 (Dreamcast)"),
            ("shc-5.1r13", "rebrew/shc:5.1r13-dreamcast", "SHC 5.1r13 (Dreamcast)"),
        ),
        binary="shc",
        image_entrypoint="/usr/local/bin/shc",
        runtime="wine",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
        arg_style="pipeline",
    ),
    "watcom-10.0a": ToolchainSpec(
        name="watcom-10.0a",
        image="rebrew/watcom:10.0a-win32",
        binary="wcc386",
        image_entrypoint="/usr/local/bin/wcc386",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Watcom C/C++ 10.0a (DOS-era release) (win32)",
        arg_style="watcom",
    ),
    "watcom-10.0a-cxx": ToolchainSpec(
        name="watcom-10.0a-cxx",
        image="rebrew/watcom:10.0a-cxx-win32",
        binary="wpp386",
        image_entrypoint="/usr/local/bin/wpp386",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Watcom C++ 10.0a (DOS-era release) (win32)",
        arg_style="watcom",
    ),
    "watcom-10.5": ToolchainSpec(
        name="watcom-10.5",
        image="rebrew/watcom:10.5-win32",
        binary="wcc386",
        image_entrypoint="/usr/local/bin/wcc386",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Watcom C/C++ 10.5 (win32)",
        arg_style="watcom",
    ),
    "watcom-10.5-cxx": ToolchainSpec(
        name="watcom-10.5-cxx",
        image="rebrew/watcom:10.5-cxx-win32",
        binary="wpp386",
        image_entrypoint="/usr/local/bin/wpp386",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Watcom C/C++ 10.5 (win32)",
        arg_style="watcom",
    ),
    "watcom-10.5a": ToolchainSpec(
        name="watcom-10.5a",
        image="rebrew/watcom:10.5a-win32",
        binary="wcc386",
        image_entrypoint="/usr/local/bin/wcc386",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Watcom C/C++ 10.5a (win32)",
        arg_style="watcom",
    ),
    "watcom-10.5a-cxx": ToolchainSpec(
        name="watcom-10.5a-cxx",
        image="rebrew/watcom:10.5a-cxx-win32",
        binary="wpp386",
        image_entrypoint="/usr/local/bin/wpp386",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Watcom C/C++ 10.5a (win32)",
        arg_style="watcom",
    ),
    "watcom-10.6": ToolchainSpec(
        name="watcom-10.6",
        image="rebrew/watcom:10.6-win32",
        binary="wcc386",
        image_entrypoint="/usr/local/bin/wcc386",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Watcom C/C++ 10.6 (win32)",
        arg_style="watcom",
    ),
    "watcom-10.6-cxx": ToolchainSpec(
        name="watcom-10.6-cxx",
        image="rebrew/watcom:10.6-cxx-win32",
        binary="wpp386",
        image_entrypoint="/usr/local/bin/wpp386",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Watcom C/C++ 10.6 (win32)",
        arg_style="watcom",
    ),
    "watcom-11.0": ToolchainSpec(
        name="watcom-11.0",
        image="rebrew/watcom:11.0-win32",
        binary="wcc386",
        image_entrypoint="/usr/local/bin/wcc386",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Watcom C/C++ 11.0 (win32)",
        arg_style="watcom",
    ),
    "watcom-11.0-cxx": ToolchainSpec(
        name="watcom-11.0-cxx",
        image="rebrew/watcom:11.0-cxx-win32",
        binary="wpp386",
        image_entrypoint="/usr/local/bin/wpp386",
        runtime="wine",
        flags_style="posix",
        obj_ext=".obj",
        bits=32,
        description="Watcom C/C++ 11.0 (win32)",
        arg_style="watcom",
    ),
    **_specs(
        (
            (
                "gcc-2.5.7-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.5.7-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.5.7-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.5.7-psx-maspsx-4ffa8b5",
                "rebrew/gcc:2.5.7-psx-maspsx-4ffa8b5-ps1",
                "gcc-2.5.7-psx-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.6.0-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.6.0-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.6.0-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.6.0-psx-maspsx-4ffa8b5",
                "rebrew/gcc:2.6.0-psx-maspsx-4ffa8b5-ps1",
                "gcc-2.6.0-psx-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.6.3-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.6.3-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.6.3-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.6.3-ps1-maspsx-4ffa8b5",
                "rebrew/gcc:2.6.3-maspsx-4ffa8b5-ps1",
                "gcc-2.6.3-ps1-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.7.0-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.7.0-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.7.0-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.7.1-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.7.1-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.7.1-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.7.2-cdk-maspsx-4ffa8b5",
                "rebrew/gcc:2.7.2-cdk-maspsx-4ffa8b5-ps1",
                "gcc-2.7.2-cdk-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.7.2-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.7.2-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.7.2-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.7.2-psx-maspsx-4ffa8b5",
                "rebrew/gcc:2.7.2-psx-maspsx-4ffa8b5-ps1",
                "gcc-2.7.2-psx-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.7.2.1-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.7.2.1-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.7.2.1-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.7.2.2-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.7.2.2-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.7.2.2-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.7.2.3-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.7.2.3-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.7.2.3-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.8.0-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.8.0-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.8.0-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.8.0-psx-maspsx-4ffa8b5",
                "rebrew/gcc:2.8.0-psx-maspsx-4ffa8b5-ps1",
                "gcc-2.8.0-psx-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.8.1-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.8.1-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.8.1-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.8.1-psx-maspsx-4ffa8b5",
                "rebrew/gcc:2.8.1-psx-maspsx-4ffa8b5-ps1",
                "gcc-2.8.1-psx-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.91.66-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.91.66-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.91.66-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.91.66-psx-maspsx-4ffa8b5",
                "rebrew/gcc:2.91.66-psx-maspsx-4ffa8b5-ps1",
                "gcc-2.91.66-psx-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.95.2-mipsel-maspsx-4ffa8b5",
                "rebrew/gcc:2.95.2-mipsel-maspsx-4ffa8b5-ps1",
                "gcc-2.95.2-mipsel-maspsx-4ffa8b5",
            ),
            (
                "gcc-2.95.2-ps1-maspsx-4ffa8b5",
                "rebrew/gcc:2.95.2-maspsx-4ffa8b5-ps1",
                "gcc-2.95.2-ps1-maspsx-4ffa8b5",
            ),
        ),
        binary="gcc",
        image_entrypoint="/usr/local/bin/gcc",
        runtime="native",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
    ),
    **_specs(
        (
            (
                "psyq-2.6.3-221-daze-0.3.0",
                "rebrew/psyq:2.6.3-daze-0.3.0-ps1",
                "psyq-2.6.3-221-daze-0.3.0",
            ),
            ("psyq-3.3-daze-0.3.0", "rebrew/psyq:3.3-daze-0.3.0-ps1", "psyq-3.3-daze-0.3.0"),
            ("psyq-3.5-daze-0.3.0", "rebrew/psyq:3.5-daze-0.3.0-ps1", "psyq-3.5-daze-0.3.0"),
            ("psyq-3.6-daze-0.3.0", "rebrew/psyq:3.6-daze-0.3.0-ps1", "psyq-3.6-daze-0.3.0"),
            (
                "saturn-cygnus-2.7-96Q3-daze-0.3.0",
                "rebrew/saturn:cygnus-2.7-96Q3-daze-0.3.0-saturn",
                "saturn-cygnus-2.7-96Q3-daze-0.3.0",
            ),
        ),
        binary="cc",
        image_entrypoint="/usr/local/bin/cc",
        runtime="daze",
        flags_style="posix",
        obj_ext=".o",
        bits=32,
        arg_style="pipeline",
    ),
    "gcc-16.2.0": _posix(
        "gcc-16.2.0",
        "rebrew/gcc:16.2.0-linux-x64",
        "GCC 16.2.0 (ELF/x86_64, C only, built from source) toolchain image",
        binary="gcc",
        bits=64,
    ),
    "clang-23.1.4": _posix(
        "clang-23.1.4",
        "rebrew/clang:23.1.4-linux-x64",
        "Clang 23.1.4 (ELF/x86_64, native, LLVM release build) toolchain image",
        binary="clang",
        bits=64,
    ),
    "mwcc-4.1-51213p1": _posix(
        "mwcc-4.1-51213p1",
        "rebrew/mwcc:4.1-51213p1-gc",
        "MWCC 4.1-51213p1 (CodeWarrior GameCube, PE/x86_32) toolchain image",
        binary="mwcceppc",
        runtime="wine",
    ),
    "saturn-cygnus-2.7-96Q3-native": _posix(
        "saturn-cygnus-2.7-96Q3-native",
        "rebrew/saturn:cygnus-2.7-96Q3-native-saturn",
        "Cygnus 2.7-96Q3 (SH-2, Sega Saturn, native Linux i386 reproduction) toolchain image",
        arg_style="pipeline",
    ),
    "shc-5.0r32-sh2": _posix(
        "shc-5.0r32-sh2",
        "rebrew/shc:5.0r32-saturn",
        "SHC 5.0r32 (SH-2, Sega Saturn, PE compiler and ROF-to-ELF pipeline) toolchain image",
        runtime="wibo",
        arg_style="pipeline",
    ),
    "msvc-4.0": ToolchainSpec(
        name="msvc-4.0",
        image="rebrew/msvc:4.0-win32",
        binary="cl",
        runtime="wine",
        flags_style="msvc",
        obj_ext=".obj",
        tool_root="/opt/msvc4.0/BIN",
        host_path=_vendored("msvc/4.0-win32"),
        description="MSVC 4.0 (32-bit PE, C89) — docker image (wine inside)",
    ),
    "msvc-4.2": ToolchainSpec(
        name="msvc-4.2",
        image="rebrew/msvc:4.2-win32",
        binary="cl",
        runtime="wine",
        flags_style="msvc",
        obj_ext=".obj",
        tool_root="/opt/msvc4.2/bin",
        host_path=_vendored("msvc/4.2-win32"),
        description="MSVC 4.2 (32-bit PE, C89) — docker image (wine inside)",
    ),
    "msvc-5.0": ToolchainSpec(
        name="msvc-5.0",
        image="rebrew/msvc:5.0-win32",
        binary="cl",
        runtime="wine",
        flags_style="msvc",
        obj_ext=".obj",
        tool_root="/opt/msvc5.0/bin",
        host_path=_vendored("msvc/5.0-win32"),
        description="MSVC 5.0 (32-bit PE, C89) — docker image (wine inside)",
    ),
    "msvc-6.0": ToolchainSpec(
        name="msvc-6.0",
        image="rebrew/msvc:6.0-win32",
        binary="cl",
        runtime="wine",
        flags_style="msvc",
        obj_ext=".obj",
        tool_root="/opt/msvc6.0/VC98/Bin",
        host_path=_vendored("msvc/6.0-win32"),
        description="MSVC 6.0 (32-bit PE, C89) — docker image (wine inside)",
    ),
    "delphi-1.0": ToolchainSpec(
        name="delphi-1.0",
        image="rebrew/delphi:1.0-win16",
        binary="DCC.EXE",
        runtime="dosbox",
        bits=16,  # 16-bit target (arch-alignment check)
        flags_style="msvc",
        obj_ext=".exe",  # DCC emits a linked NE, not an object
        host_path=_vendored("delphi/1.0-win16"),
        description="Borland Delphi 1.0 (16-bit NE) — DOSBox",
    ),
    "mingw-16.2.0": ToolchainSpec(
        name="mingw-16.2.0",
        image="rebrew/mingw:16.2.0-win32",
        binary="i686-w64-mingw32-gcc",
        runtime="wine",  # the mingw-builds driver is a Windows PE binary
        flags_style="posix",
        obj_ext=".obj",  # PE/COFF object for the i686-w64-mingw32 target
        description="MinGW-w64 GCC 16.2.0 (PE/x86_32) — docker image (wine inside)",
    ),
    "mingw-14.2.0": ToolchainSpec(
        name="mingw-14.2.0",
        image="rebrew/mingw:14.2.0-win32",
        binary="i686-w64-mingw32-gcc",
        runtime="wine",  # the mingw-builds driver is a Windows PE binary
        flags_style="posix",
        obj_ext=".obj",  # PE/COFF object for the i686-w64-mingw32 target
        description="MinGW-w64 GCC 14.2.0 (PE/x86_32) — docker image (wine inside)",
    ),
    "gcc-14.2.0": ToolchainSpec(
        name="gcc-14.2.0",
        image="rebrew/gcc:14.2.0-linux-x64",
        binary="gcc",
        runtime="native",  # the compiler runs natively in the image
        flags_style="posix",
        obj_ext=".o",  # ELF x86_64 object
        description="GCC 14.2.0 (ELF/x86_64) — docker image (native, built from source)",
    ),
    "gcc-12.3.0": ToolchainSpec(
        name="gcc-12.3.0",
        image="rebrew/gcc:12.3.0-linux-x64",
        binary="gcc",
        runtime="native",  # the compiler runs natively in the image
        flags_style="posix",
        obj_ext=".o",  # ELF x86_64 object
        description="GCC 12.3.0 (ELF/x86_64) — docker image (native, built from source)",
    ),
    "clang-18.1.8": ToolchainSpec(
        name="clang-18.1.8",
        image="rebrew/clang:18.1.8-linux-x64",
        binary="clang",
        runtime="native",  # the compiler runs natively in the image
        flags_style="posix",
        obj_ext=".o",  # ELF x86_64 object
        description="Clang 18.1.8 (ELF/x86_64) — docker image (native, LLVM release build)",
    ),
    "clang-16.0.4": ToolchainSpec(
        name="clang-16.0.4",
        image="rebrew/clang:16.0.4-linux-x64",
        binary="clang",
        runtime="native",  # the compiler runs natively in the image
        flags_style="posix",
        obj_ext=".o",  # ELF x86_64 object
        description="Clang 16.0.4 (ELF/x86_64) — docker image (native, LLVM release build)",
    ),
    "ido-5.3": ToolchainSpec(
        name="ido-5.3",
        image="rebrew/ido:5.3-n64",
        binary="cc",
        runtime="native",  # ido-static-recomp binaries run natively on Linux
        flags_style="posix",
        obj_ext=".o",  # ELF MIPS object
        description="IDO 5.3 reimplementation (MIPS-II BE, N64) — docker image (native Linux)",
    ),
    "ido-7.1": ToolchainSpec(
        name="ido-7.1",
        image="rebrew/ido:7.1-n64",
        binary="cc",
        runtime="native",  # ido-static-recomp binaries run natively on Linux
        flags_style="posix",
        obj_ext=".o",  # ELF MIPS object
        description="IDO 7.1 reimplementation (MIPS-II BE, N64) — docker image (native Linux)",
    ),
    "watcom-2.0-win32": ToolchainSpec(
        name="watcom-2.0-win32",
        image="rebrew/watcom:2.0-win32",
        binary="wcc386",
        runtime="native",
        flags_style="posix",
        arg_style="watcom",
        obj_ext=".o",  # wcc386 emits OMF (8086 relocatable) — see OMF note
        host_path=_vendored("watcom/2.0-win32"),
        host_bin="binl",
        description="Open Watcom 2.0 (x86 32-bit) — docker image (native Linux wcc386)",
    ),
    "msvc-1.52": ToolchainSpec(
        name="msvc-1.52",
        image="rebrew/msvc:1.52-win16",
        binary="CL.EXE",
        runtime="dosbox",
        bits=16,  # 16-bit target (arch-alignment check)
        flags_style="msvc",
        arg_style="dos",
        obj_ext=".obj",  # 16-bit OMF — see docs/OMF_NOTES.md
        host_path=_vendored("msvc/1.52-win16"),
        description="MSVC 1.52 (16-bit, Windows 3.x, DOSBox)",
    ),
    **_msvc_win32_specs(
        (
            (
                "msvc-2.0",
                "rebrew/msvc:2.0-win32",
                "/opt/msvc2.0/bin",
                "msvc/2.0-win32",
                "bin",
                "MSVC 2.0 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-4.1",
                "rebrew/msvc:4.1-win32",
                "/opt/msvc4.1/bin",
                "msvc/4.1-win32",
                "bin",
                "MSVC 4.1 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-5.0-sp1",
                "rebrew/msvc:5.0-sp1-win32",
                "/opt/msvc5.0-sp1/bin",
                "msvc/5.0-sp1-win32",
                "bin",
                "MSVC 5.0 SP1 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-5.0-sp2",
                "rebrew/msvc:5.0-sp2-win32",
                "/opt/msvc5.0-sp2/bin",
                "msvc/5.0-sp2-win32",
                "bin",
                "MSVC 5.0 SP2 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-5.0-sp3",
                "rebrew/msvc:5.0-sp3-win32",
                "/opt/msvc5.0-sp3/bin",
                "msvc/5.0-sp3-win32",
                "bin",
                "MSVC 5.0 SP3 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-6.0-sp3",
                "rebrew/msvc:6.0-sp3-win32",
                "/opt/msvc6.0-sp3/VC98/Bin",
                "msvc/6.0-sp3-win32",
                "Bin",
                "MSVC 6.0 SP3 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-6.0-sp1",
                "rebrew/msvc:6.0-sp1-win32",
                "/opt/msvc6.0-sp1/VC98/bin",
                "msvc/6.0-sp1-win32",
                "Bin",
                "MSVC 6.0 SP1 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-6.0-sp2",
                "rebrew/msvc:6.0-sp2-win32",
                "/opt/msvc6.0-sp2/VC98/bin",
                "msvc/6.0-sp2-win32",
                "Bin",
                "MSVC 6.0 SP2 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-6.0-sp4",
                "rebrew/msvc:6.0-sp4-win32",
                "/opt/msvc6.0-sp4/VC98/bin",
                "msvc/6.0-sp4-win32",
                "Bin",
                "MSVC 6.0 SP4 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-6.0-sp5",
                "rebrew/msvc:6.0-sp5-win32",
                "/opt/msvc6.0-sp5/VC98/Bin",
                "msvc/6.0-sp5-win32",
                "Bin",
                "MSVC 6.0 SP5 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-6.0-win9x",
                "rebrew/msvc:6.0-win9x-win32",
                "/opt/msvc6.0-win9x/Bin",
                "msvc/6.0-win9x-win32",
                "Bin",
                "MSVC 6.0 win9x-hosted tree (32-bit PE, C89) -- docker image (wine inside). A NINTH distinct 6.0 code generator: C2.DLL md5 3c21de2c matches none of the other eight, CL 12.00.8168.  Registered so service-pack sweeps can reach it from the CLI instead of docker-by-hand.",
            ),
            (
                "msvc-6.0-sp5-pp",
                "rebrew/msvc:6.0-sp5-pp-win32",
                "/opt/msvc6.0-sp5-pp/VC98/Bin",
                "msvc/6.0-sp5-pp-win32",
                "Bin",
                "MSVC 6.0 SP5 + VC6 Processor Pack (32-bit PE, C89, SSE/SSE2 intrinsics) — docker image (wine inside)",
            ),
            (
                "msvc-6.0-sp6",
                "rebrew/msvc:6.0-sp6-win32",
                "/opt/msvc6.0-sp6/VC98/Bin",
                "msvc/6.0-sp6-win32",
                "Bin",
                "MSVC 6.0 SP6 (32-bit PE, C89) — docker image (wine inside)",
            ),
            (
                "msvc-7.0",
                "rebrew/msvc:7.0-win32",
                "/opt/msvc7.0/Vc7/bin",
                "msvc/7.0-win32",
                "Bin",
                "MSVC 7.0 RTM (32-bit PE, C89, 13.00.9466) — docker image (wine inside)",
            ),
            (
                "msvc-7.0-rtm",
                "rebrew/msvc:7.0-rtm-win32",
                "/opt/msvc7.0-rtm/Vc7/bin",
                "msvc/7.0-rtm-win32",
                "bin",
                "MSVC 7.0 RTM (32-bit PE, C89, 13.00.9466) — docker image (wine inside)",
            ),
            (
                "msvc-7.0-sp1",
                "rebrew/msvc:7.0-sp1-win32",
                "/opt/msvc7.0-sp1/Vc7/bin",
                "msvc/7.0-sp1-win32",
                "bin",
                "MSVC 7.0 SP1 (32-bit PE, C89, 13.00.9466) — docker image (wine inside)",
            ),
            (
                "msvc-7.1",
                "rebrew/msvc:7.1-win32",
                "/opt/msvc7.1/Vc7/bin",
                "msvc/7.1-win32",
                "bin",
                "MSVC 7.1 (32-bit PE, C89, 13.10.3077) — docker image (wine inside)",
            ),
            (
                "msvc-7.1-sp1",
                "rebrew/msvc:7.1-sp1-win32",
                "/opt/msvc7.1-sp1/Vc7/bin",
                "msvc/7.1-sp1-win32",
                "bin",
                "MSVC 7.1 SP1 (32-bit PE, C89, 13.10.6030) — docker image (wine inside)",
            ),
            (
                "msvc-8.0",
                "rebrew/msvc:8.0-win32",
                "/opt/msvc8.0/VC/bin",
                "msvc/8.0-win32",
                "bin",
                "MSVC 8.0 (32-bit PE, C89, 14.00.50727) — docker image (wine inside)",
            ),
            (
                "msvc-8.0-sp1",
                "rebrew/msvc:8.0-sp1-win32",
                "/opt/msvc8.0-sp1/VC/bin",
                "msvc/8.0-sp1-win32",
                "bin",
                "MSVC 8.0 SP1 (32-bit PE, C89, 14.00.50727.762) — docker image (wine inside)",
            ),
            (
                "msvc-9.0",
                "rebrew/msvc:9.0-win32",
                "/opt/msvc9.0/VC/bin",
                "msvc/9.0-win32",
                "bin",
                "MSVC 9.0 (32-bit PE, C89, 15.00.21022) — docker image (wine inside)",
            ),
        )
    ),
    "msvc-9.0-sp1": ToolchainSpec(
        name="msvc-9.0-sp1",
        image="rebrew/msvc:9.0-sp1-win32",
        binary="cl",
        runtime="wine",
        flags_style="msvc",
        obj_ext=".obj",
        tool_root="/opt/msvc9.0-sp1/VC/bin",
        host_path=_vendored("msvc/9.0-sp1-win32"),
        host_bin="bin",
        description="MSVC 9.0 SP1 (32-bit PE, C89, 15.00.30729) — docker image (wine inside)",
        # The manifest row's `withdrawn`, which tests/test_toolchain.py holds it to.
        withdrawn=(
            "its compiler targets Itanium, not x86: `VC/bin/cl.exe` reports "
            "15.00.30729.01 for Itanium and writes IA-64 objects (COFF machine "
            "0x0200), so the image is not built or offered as msvc-9.0-sp1 until "
            "the archive carries the x86 SP1 compiler"
        ),
    ),
    **_msvc_win32_specs(
        (
            (
                "msvc-11.0",
                "rebrew/msvc:11.0-win32",
                "/opt/msvc11.0/VC/bin",
                "msvc/11.0-win32",
                "bin",
                "MSVC 11.0 (32-bit PE, C++, 17.00.50522) — docker image (wine inside)",
            ),
            (
                "msvc-10.0",
                "rebrew/msvc:10.0-win32",
                "/opt/msvc10.0/VC/bin",
                "msvc/10.0-win32",
                "bin",
                "MSVC 10.0 (32-bit PE, C89, 16.00.30319) — docker image (wine inside)",
            ),
            (
                "msvc-10.0-sp1",
                "rebrew/msvc:10.0-sp1-win32",
                "/opt/msvc10.0-sp1/VC/bin",
                "msvc/10.0-sp1-win32",
                "bin",
                "MSVC 10.0 SP1 (32-bit PE, C89, 16.00.40219) — docker image (wine inside)",
            ),
        )
    ),
    "msvc-1.5": ToolchainSpec(
        name="msvc-1.5",
        image="rebrew/msvc:1.5-win16",
        binary="CL.EXE",
        runtime="dosbox",
        bits=16,  # 16-bit target (arch-alignment check)
        flags_style="msvc",
        arg_style="dos",
        obj_ext=".obj",  # 16-bit OMF — parses via rebrew.formats.omf16
        host_path=_vendored("msvc/1.5-win16"),
        host_bin="BIN",
        description="MSVC 1.5 (16-bit, Windows 3.x, DOSBox)",
    ),
    "msvc-1.0": ToolchainSpec(
        name="msvc-1.0",
        image="rebrew/msvc:1.0-win16",
        binary="CL.EXE",
        runtime="dosbox",
        bits=16,  # 16-bit target (arch-alignment check)
        flags_style="msvc",
        arg_style="dos",
        obj_ext=".obj",  # 16-bit OMF — parses via rebrew.formats.omf16
        host_path=_vendored("msvc/1.0-win16"),
        host_bin="BIN",
        description="MSVC 1.0 (16-bit, Windows 3.x, DOSBox)",
    ),
    "borland-2.0": ToolchainSpec(
        name="borland-2.0",
        image="rebrew/borland:2.0-win16",
        binary="TCC.EXE",
        runtime="dosbox",
        bits=16,  # 16-bit target (arch-alignment check)
        flags_style="posix",
        arg_style="dos",
        obj_ext=".obj",  # Borland 16-bit OMF — parses via rebrew.formats.omf16
        host_path=_vendored("borland/2.0-win16"),
        host_bin="BIN",
        description="Turbo C 2.0 (16-bit DOS, DOSBox)",
    ),
    "borland-3.1": ToolchainSpec(
        name="borland-3.1",
        image="rebrew/borland:3.1-win16",
        binary="TCC.EXE",
        runtime="dosbox",
        bits=16,  # 16-bit target (arch-alignment check)
        flags_style="posix",
        arg_style="dos",
        obj_ext=".obj",  # Borland 16-bit OMF — parses via rebrew.formats.omf16
        host_path=_vendored("borland/3.1-win16"),
        host_bin="BIN",
        description="Turbo C++ 3.1 (16-bit DOS, DOSBox)",
    ),
    "borland-5.5": ToolchainSpec(
        name="borland-5.5",
        image="rebrew/borland:5.5-win32",
        binary="bcc32.exe",
        runtime="wine",
        flags_style="posix",
        arg_style="borland",
        obj_ext=".obj",
        tool_root="/opt/bcc55/Bin",
        host_path=_vendored("borland/5.5-win32"),
        description="Borland C++ 5.5 (32-bit PE, C89) — docker image (wine inside) (free command-line tools)",
    ),
    "watcom-2.0-win16": ToolchainSpec(
        name="watcom-2.0-win16",
        image="rebrew/watcom:2.0-win16",
        binary="wcc",
        runtime="native",  # the compiler runs natively in the image
        bits=16,  # 16-bit target (arch-alignment check)
        flags_style="posix",
        arg_style="watcom",
        obj_ext=".obj",  # 16-bit OMF — parses via omf16/objconv
        description="Open Watcom 2.0 wcc (16-bit DOS, OMF) — docker image (native Linux)",
    ),
}
