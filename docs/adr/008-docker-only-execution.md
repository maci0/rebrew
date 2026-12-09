# ADR-008: Docker-only toolchain execution (no host wine/dosbox)

- **Status**: Amended by [ADR-016](016-image-backed-native-profiles.md)
  (the native-Linux exceptions named below (`mingw-16.2.0`,
  `watcom-2.0-win16`) are now image-backed; every shipped profile runs
  through its docker image) and [ADR-032](032-experimental-unshare.md)
  (the `execution_backend` selector adds Podman and the experimental
  unshare backend beside Docker; the no-host-fallback decision stands).
  Amends [ADR-006](006-toolchain-standardization.md).
- **Date**: 2026-08

## Context

ADR-006 invoked toolchains as `docker run <image> <compiler> <args>` with
a **host-path fallback**: without docker or the image, rebrew exec'd the
vendored binary directly (`wine CL.EXE` for MSVC, `wibo` as a lighter
alternative, the DOSBox sandbox for the 16-bit compilers, plus host-side
Xvfb/xvfb-run headless glue). The fallback kept legacy paths alive:

- `compile_to_obj` had a direct-wine branch (`resolve_cl_command`
  + `msvc_env_from_config` + `maybe_headless_wine`) for the default MSVC
  profiles beside the toolchain-runner branch: two routes to the same
  compiler, with per-function toolchain overrides patching the wine env
  (`vendored_msvc_env`) so Wine loaded the right C1.DLL/C2.DLL.
- The GA/flag-sweep path duplicated that glue (`matcher/compiler.py` raw
  subprocess + `vendored_compiler_command`).
- Every environment quirk leaked host-side (wine prefixes, Xvfb, wibo
  downloads, DOSBox configs, uppercase FAT files), none of which matter
  once the runtime lives in the image.

With the complete MSVC 1.0–10.0 matrix shipping as sha256-pinned images
(ADR-007) that encapsulate wine and DOSBox byte-reproducibly, the
fallback buys nothing. The host paths are dead weight and a correctness
hazard (two codegen paths must agree; env-patching is fragile).

## Decision

Execution is **docker-only for every Windows/DOS toolchain**:

- `run_toolchain` invokes only the image for wine/dosbox runtime specs;
  a missing image is a hard `ToolchainError` telling the user to
  `rebrew toolchain build <name>`. *(The native-Linux exceptions at
  acceptance (`mingw-16.2.0`, `watcom-2.0-win16`) became image-backed in
  ADR-016; only a plugin toolchain registered without an `image` still
  execs a vendored/PATH binary.)*
- `compile_to_obj` routes every registered profile through the runner;
  the direct-wine branch is gone. Project include dirs are
  **same-path bind-mounted** (`-v <dir>:<dir>` at the absolute host
  path), so `/I` flags work unchanged AND relative
  `#include "../../x.h"` paths resolve as on the host (host wine relied
  on wine's Z: whole-filesystem mapping; a container-root mount would let
  `../..` escape to `/`). The toolchain's own include tree is not mounted
  (the image carries a byte-identical copy).
- A per-function toolchain override (metadata `TOOLCHAIN`) selects the
  override's image instead of patching a wine env.
- Removed host-side helpers: `vendored_msvc_env`,
  `vendored_compiler_command`; wine env/Xvfb/wibo plumbing is off the
  compile path (wine runs headless inside the image).
- `rebrew doctor` checks image presence for docker-backed profiles and
  skips their wine/wibo runner checks.

## Consequences

Positive:

- One execution path for every Windows/DOS compiler; codegen can never
  silently come from a compiler other than the configured one (no env
  patching).
- No host wine prefix / Xvfb / wibo setup; compiles are headless by
  construction.
- The original compile-cache key used the image tag;
  [ADR-015](015-compile-backends.md) records the switch to the inspected image ID.

Negative / accepted:

- Compiling requires docker and the image; a fresh clone must
  `rebrew toolchain build <name>` (or pull) before the first compile, and
  `doctor` reports the exact command.
- Docker adds per-invocation overhead vs warm host wine, amortized by
  the compile cache (hits skip the subprocess).
- Include trees are bind-mounted at host paths, so compiles see the
  project's full include structure (relative `../..` includes work);
  the smoke gate covers the toolchain's own includes.
- Vendored trees remain the image build source (and back
  `rebrew toolchain vendor` reproducibility), so disk usage is unchanged.
