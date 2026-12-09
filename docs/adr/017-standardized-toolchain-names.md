# ADR-017: Standardized toolchain profile names

- **Status**: Accepted. Amends [ADR-016](016-image-backed-native-profiles.md)
  (its profile names and the `rebrew/gcc-pe` image family).
- **Date**: 2026-09

> The current `msvc-7.0` and `msvc-7.0-rtm` images both build VC 7.0 RTM
> (CL 13.00.9466). The original mapping remains below.

## Context

Profile names mixed three conventions. MSVC used a compressed version with no separator (`msvc6`, `msvc600sp6`), Borland/Turbo C used the vendor's product code (`tc20`, `tc16`, `borlandc55`), and MinGW GCC images were named after the object format (`gcc-pe`, `gcc-pe14`) although PE is the target, not the compiler. Image tags already used a clean `<family>:<version>-<target>` form, so `profile = "msvc6"` and its image `rebrew/msvc:6.0-win32` spelled the same thing differently, and `msvc7` (the 7.1 compiler in the `7.0-win32` image) versus `msvc700` (7.0 RTM) could not be read off the name.

## Decision

Every toolchain profile is named `"<image-family>-<version>"`, lowercase, version dots kept: `msvc-6.0`, `gcc-14.2.0`, `borland-5.5`. A target suffix is appended only when one family and version exist for more than one target: Watcom 2.0 (`watcom-2.0-win32`, `watcom-2.0-win16`) and MSVC 6.0 (`msvc-6.0` on the `6.0-win32` image, `msvc-6.0-win9x` on the `6.0-win9x-win32` image). Service-pack and variant markers keep their words: `msvc-6.0-sp1`, `msvc-7.0-rtm`, `msvc-6.0-sp5-pp`.

The `gcc-pe` image family is renamed `mingw`, matching its content. The image repository becomes `rebrew/mingw:<version>-win32` and the build directory `recompile-toolchains/mingw/<version>-win32`. The bad name also leaves the image content: the tree installs to `/opt/mingw-<version>` and the entrypoint wrapper is `/usr/local/bin/mingw`, so both images are rebuilt, not retagged.

Old profile names are removed, not aliased: naming one fails like any unknown profile, with an error listing the registered profiles. No alias, no fallback.

## Consequences

- Profile, image and host directory read consistently: `msvc-6.0` -> `rebrew/msvc:6.0-win32` -> `msvc/6.0-win32`.
- At acceptance, the names distinguished the then-current `7.0-win32` image (`msvc-7.0`) from the RTM profile (`msvc-7.0-rtm`).
- **Breaking:** every `rebrew-project.toml` and toolchain override naming a profile must be updated. The CHANGELOG has the full mapping.
- Profile names appear in `rebrew-libraries.toml`, `TOOLCHAIN` metadata fields, entry-point registrations and `IMAGE_ENTRYPOINTS`; plugins and projects pinning them must move too. Where a profile name is a TOML table header (`REBREW_TOOLCHAIN_OVERLAY_DIR` files), a dotted name must be quoted: `["msvc-6.0"]`, not `[msvc-6.0]`.
- Both MinGW images are rebuilt (`docker build -t rebrew/mingw:16.2.0-win32 mingw/16.2.0-win32`); old `rebrew/gcc-pe:*` tags are removed, so no `gcc-pe` name survives in a tag, path or wrapper binary.
