# ADR-007: Complete containerization + unified byte-reproducibility gate

- **Status**: Amended by [ADR-011](011-external-toolchains-checkout.md)
  (the in-repo build source described here (Dockerfiles, media
  tarballs, vendored trees) moved to the sibling recompile-toolchains
  checkout; the pinned-source and smoke-gate invariants are
  unchanged), [ADR-016](016-image-backed-native-profiles.md)
  (the `mingw-16.2.0` PATH/no-image exception is gone;
  every shipped profile is image-backed). Amends
  [ADR-006](006-toolchain-standardization.md).
- **Date**: 2026-08

## Context

After ADR-006 standardized docker-first invocation, reproducing the toolchains still had gaps:

- **msvc-4.2 / msvc-5.0 / msvc-4.0 were host-only**: the OmniBlade decomp.me
  mirror has no 4.0/4.2/5.0 tarballs, so no images and no smoke gate.
  Their vendored trees had **no pinned source**: `rebrew toolchain vendor`
  answered "no pinned source" on a fresh clone, making them
  unreproducible by definition.
- **borland-3.1 / borland-2.0 images were built from UNTRACKED Dockerfiles** (the
  `tc*-run.sh` wrappers + `tc20.tar.xz`/`tc31.tar.xz` tarballs were
  never committed): the images existed locally, but a fresh clone could
  neither `toolchain build` nor `toolchain vendor` them.
- The smoke gate ran only the docker path, so host-only toolchains had
  **no byte-reproducibility coverage**.

## Decision

Complete the ADR-006 model; every registry toolchain satisfies three
invariants:

1. **Pinned source, shared by image and host tree.** Every vendored
   toolchain has a `ToolchainSource` (sha256-verified codeload/remote
   tarball, or a media tarball committed in the recompile-toolchains
   checkout). The docker image downloads the SAME pinned source
   (checksum verified in the Dockerfile) and `rebrew toolchain vendor`
   assembles the host tree from it, so images and host trees are
   byte-identical **by construction**. msvc-4.2/msvc-5.0 pin the
   archaic-msvc codeload snapshots (verified byte-identical to the
   previously committed trees); msvc-4.0 pins itsmattkc/MSVC400.
2. **A docker image (or a documented exception).** msvc-4.0/msvc-4.2/msvc-5.0
   gained `rebrew/msvc:<ver>-win32` Dockerfiles (same `rebrew/base`
   pattern as msvc-6.0: sha256-verified download, `cl` wrapper from
   `wrapper-common.sh`, OCI labels). *(At acceptance the only image-less
   registry toolchain was `mingw-16.2.0`, deliberately a PATH tool;
   ADR-016 closed that exception: every shipped profile is image-backed.)*
3. **A smoke-gate slot.** At acceptance the gate ran image-backed toolchains via
   docker AND host-only vendored trees via the uniform host runner (which
   wine-prefixes wine-runtime binaries, fixing a latent bug where it
   exec'd Windows PEs directly). COFF goldens are path-independent, so
   image and host runs hash identically; `toolchain smoke
   --print-goldens` regenerates the masked hashes when a pinned source
   changes. *(After ADR-008/016 every shipped profile is image-backed, so
   the default smoke run is docker-only; the host branch remains for
   image-less plugin specs.)*

Enforcement: a test asserts every image-backed spec's Dockerfile is
git-tracked in the recompile-toolchains checkout (`git ls-files` against the
external repo); an untracked Dockerfile fails the gate, closing the
borland-3.1/borland-2.0 regression class (the guard moved with the build
source per ADR-011 and is no longer xfail).

## Consequences

- A fresh clone can rebuild or vendor EVERY toolchain from pinned,
  checksum-verified sources; the smoke gate proves byte reproducibility
  for every registry toolchain (image and host paths alike at acceptance). *(Written
  for eleven toolchains; the MSVC matrix has since grown to the full
  1.0–11.0 set, all still smoke-gated via `_SMOKE_GOLDEN`.)*
- The msvc line (4.0/4.2/5.0/6.0-sp3/sp6/7.0) is a first-class,
  gated, roundtrip-tested set (compile → parse → compare → EXACT), with
  `match toolchains` covering the full range.
- The git-tracked Dockerfile guard is a hard, non-xfail test; the
  formerly uncommitted borland-3.1/borland-2.0 Dockerfiles and wrapper
  scripts are committed in the recompile-toolchains checkout (ADR-011).
  The 16-bit media tarballs stay untracked by design, user-supplied next
  to their Dockerfile.
- Cost: a larger image set (three new `rebrew/msvc` images), and the
  gate depends on codeload tarball stability; a repo rewrite changes the
  pinned sha256 and must be re-pinned deliberately (via `--print-goldens`).
