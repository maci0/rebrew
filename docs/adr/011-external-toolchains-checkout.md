# ADR-011: Toolchain build source moves to the sibling recompile-toolchains checkout

- **Status**: Accepted. Amends [ADR-006](006-toolchain-standardization.md) and
  [ADR-007](007-complete-containerization-reproducibility.md) (Dockerfiles and
  media move out of this repo).
- **Date**: 2026-08

> The path resolver and checkout requirement now live in `rebrew.compiler.toolchain_paths` and `rebrew.compiler.toolchain`, respectively.

## Context

ADR-006 made in-repo `toolchain/<family>/<version>-<arch>/Dockerfile` the canonical build specs, with 16-bit media tarballs and vendored host trees committed beside them. Problems:

1. **Repo weight**: the toolchain trees (MSVC 1.0–10.0, Borland, Watcom, Turbo C) and 16-bit media are megabytes of binaries pinned in Rebrew's Git history.
2. **Blurred ownership**: `rebrew toolchain build`/`vendor`/`update` consume the build files, but a Dockerfile fix waits on rebrew's review/release cycle, and rebrew CI cannot verify toolchain builds independently without coupling both histories.
3. **Distribution licensing**: proprietary compiler media in the MIT repo mixes redistribution-sensitive content into it; a separate, separately-licensed checkout keeps the boundary explicit.

## Decision

The docker-image build source (Dockerfiles, wrapper scripts, shared `base/`, 16-bit media tarballs) and vendored host trees (`<family>/<version>-<arch>/source`, assembled by `rebrew toolchain vendor`) live in the standalone **recompile-toolchains** checkout (`github.com/maci0/recompile-toolchains`), expected as a sibling directory, overridable via `REBREW_TOOLCHAINS_DIR`. See the [contributor bootstrap](../../CONTRIBUTING.md#bootstrap-clean-clone) for the pinned checkout.

- `rebrew.compiler.toolchain_paths.toolchains_repo()` resolves the checkout (a non-existent sentinel when absent, so registry assembly still works). Commands consuming the build source (`toolchain build`/`vendor`/`update`) call `rebrew.compiler.toolchain.require_toolchains_repo()`, which raises an actionable `ToolchainError` telling the user to clone it or set `REBREW_TOOLCHAINS_DIR`. Plain registry/status commands never require it.
- rebrew keeps the `ToolchainSpec` registry, the docker/native runner, the byte-reproducibility smoke gate, and tests pinning the external layout: every image-backed spec needs a **git-tracked** Dockerfile at `<family>/<ver>-<arch>/Dockerfile` in the checkout (ADR-007's untracked-Dockerfile guard), plus the Dockerfile-sanity checks.
- ADR-007's byte-reproducibility invariants are unchanged: images and vendored host trees build from the same pinned, sha256-verified source; the smoke gate hashes them identically.

## Consequences

- **Positive**: rebrew's history stops carrying compiler trees and media; the toolchains checkout versions, reviews, and licenses itself independently; a Dockerfile fix needs no rebrew PR.
- **Negative**: a rebrew clone alone cannot build images or vendor trees; the sibling checkout (or `REBREW_TOOLCHAINS_DIR`) is required, and `toolchain build`/`vendor`/`update` fail with the resolution error until it exists. Cross-repo drift is possible; the smoke gate and layout-pinning tests in `tests/test_toolchain.py` enforce the contract. Windows/DOS toolchains then used Docker only (ADR-008); [ADR-032](032-experimental-unshare.md) added explicit Podman and experimental unshare backends for eligible profiles.
