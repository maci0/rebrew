# ADR-006: Standardized toolchain invocation (docker-first, host fallback)

- **Status**: Amended by [ADR-007](007-complete-containerization-reproducibility.md)
  (pinned-source unification), [ADR-008](008-docker-only-execution.md)
  (removed the Windows/DOS host fallback), [ADR-011](011-external-toolchains-checkout.md)
  (build specs moved to the sibling recompile-toolchains
  checkout), [ADR-016](016-image-backed-native-profiles.md)
  (remaining native-PATH profiles became image-backed). An image-less
  plugin can still exec a vendored or PATH binary.
- **Date**: 2026-08

> The toolchain registry and DOSBox helper now live in `rebrew.compiler.toolchain` and `rebrew.compiler.dosbox`.

## Context

Byte matching requires the compiler that built the target. Each
toolchain brought its own runner glue (wine for MSVC, a DOSBox sandbox
for DCC (Delphi 1.0), native PATH for MinGW) plus finicky installers (the
Open Watcom self-extractor SIGFPEs on modern glibc; MSVC 1.52's CL is a
Phar Lap TNT DOS-extender binary wine cannot run). Adding Watcom, MSVC
1.52, bcc32, and later compilers one glue-hack at a time does not scale,
and per-host installs are not reproducible.

## Decision

Follow the Godbolt/Compiler Explorer model: **one container image
per toolchain-version**, the compiler behind a wrapper *inside* the
image, so host invocation is uniform (`docker run <image> <compiler>
<args>`). The image encapsulates runtime quirks (wine, DOSBox, the
finicky installer); build once, share.

- `rebrew.compiler.toolchain` holds a `ToolchainSpec` registry (`name`, image tag,
  host binary, image entry shim, flag style, object extension, vendored
  host path). The original runner's backend order:
  **docker image present → vendored host path → PATH binary**.
- `rebrew toolchain list/status/pull/build/vendor/smoke` exposes the
  registry.
- `toolchain/<family>/<version>-<arch>/Dockerfile` are the canonical
  build specs; the top-level dir is the unversioned family (`msvc/`,
  `delphi/`, `watcom/`), so version and arch appear exactly once, in the
  subdir and image tag. *(Moved with the build source to the sibling
  recompile-toolchains checkout; ADR-011.)* All images inherit the shared
  `rebrew/base` (pinned debian digest) and download pinned, sha256-verified
  sources (or extract committed media tarballs), so a clean checkout plus
  docker reproduces every build.
- Both 16-bit compilers (delphi-1.0, msvc-1.52) reuse the shared
  `rebrew.compiler.dosbox` runner (mount a sandbox as `C:`, run autoexec,
  read FAT-uppercased outputs). *(Superseded: DOSBox now runs inside the
  images, so `rebrew.compiler.dosbox` is off the image-backed compile
  path; ADR-008. The module remains for 16-bit drivers that still invoke
  it inside the image sandbox.)*
- Toolchains through the abstraction (as of 2026-08): `watcom-2.0-win32` (native
  Open Watcom 2.0), `msvc-1.52` (DOSBox), `watcom-2.0-win16` (native wcc),
  `borland-3.1` (Turbo C++ 3.1, DOSBox), `borland-5.5` (bcc32, wine),
  `delphi-1.0`, plus the existing `msvc-6.0`/`mingw-16.2.0`; each with a
  vendored tree, docker image, and a slot in the byte-reproducibility
  smoke gate (6/6 images). Later completed: every registry toolchain has
  a pinned source shared by image and host tree, and every one (now the
  full MSVC 1.0–11.0 matrix plus the non-MSVC families) is smoke-gated
  ([ADR-007](007-complete-containerization-reproducibility.md)).

## Consequences

- A new compiler is a spec + a Dockerfile, not new runner glue.
- An image tag shares/pins a toolchain: reproducible matching across
  machines (the eventual goal for CI and the corpus).
- The original host fallback kept vendored toolchains working without
  Docker. Vendored trees remained build inputs after the fallback was
  retired.
- Watcom/32-bit OMF objects convert to COFF via the vendored
  **objconv** and parse with LIEF, enabling 32-bit OMF byte matching.
  The vendored objconv carries the objconv fork's 16-bit OMF fix
  (relocation methods + COMDAT→COFF sections; see the fork's
  PR-16BIT-OMF.md); 16-bit MSVC/Borland/Watcom objects parse via the
  custom `omf16` decoder (docs/OMF_NOTES.md has the mapped layout).
- Borland 16-bit (Turbo C++ 3.1) and 32-bit (bcc32) installs are both
  vendored *(Superseded: vendored trees and media live in the sibling
  recompile-toolchains checkout; ADR-011; archive.org `turboc3.1_202112` /
  `BorlandC55` items remain the pinned sources there).*
