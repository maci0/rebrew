# ADR-032: Explicit local execution and experimental rootless namespaces

- **Status**: Accepted (the `unshare` backend itself remains experimental per the Decision; the backend selector and the `edera`/`sbx` shims shipped under it later). Amends [ADR-008](008-docker-only-execution.md) (adds Podman/unshare backends beside Docker; no-host-fallback stands) and [ADR-015](015-compile-backends.md) (explicit local backend selection). See [compile backends](../TOOLCHAIN.md#compile-backends).
- **Date**: 2026-10

> [Warm sessions](../TOOLCHAIN.md#warm-wine-sessions-for-cmake-builds) let
> `rebrew build warm-sessions` reuse a persistent Wine server for eligible
> CMake compiles. See [compile backends](../TOOLCHAIN.md#compile-backends)
> for current backend selection.

## Context

Docker frontend/daemon startup slows small translation-unit builds. Local
experiments can reuse toolchain image filesystems while creating namespaces
directly. This changes execution and isolation assumptions, so selection must be
explicit and comparison evidence must identify the backend.

## Decision

Add `[compiler] execution_backend = "docker" | "podman" | "unshare" | "edera" | "sbx"`, inherited
by targets with ordinary compiler override precedence. An omitted setting keeps
`REBREW_CONTAINER_RUNTIME`, normally Docker. Keep `runner` for compiler loaders.
The remote recompile service remains a separate backend; `unshare`, `edera`, and
`sbx` conflict with it. `edera`/`sbx` run image-backed profiles through
`nerdctl` and their containerd shims with local image digests, `--pull=never`,
and no compiler networking; see the [toolchain guide](../TOOLCHAIN.md#experimental-edera-and-docker-sbx-backends).

Ship unshare as an experimental opt-in for unprivileged Linux x86_64 and pinned
32-bit MSVC/Wine images. Build the packaged C helper lazily using system json-c.
Export admitted local image IDs once and run each compiler in new user/PID and
private auxiliary namespaces with a disposable overlay. Retain no host Wine
fallback. Reject unsupported profiles and OCI requests. Include helper/profile
content in object and verification cache identity. Verify preflights before
writing comparison verdicts.

## Consequences

Normal runs, failures and interruptions remove private overlays; PID namespace
teardown kills detached descendants. Parent-death signals cover lost launchers.
Unrecoverable process/host kills can leave disk scratch for the existing stale
sweep. Exported image/helper caches persist intentionally.

This helper is not a full OCI runtime or a Docker security peer: it provides no
seccomp policy or cgroup resource limits. At acceptance, the helper supported
neither persistent Wine workers nor linked comparison. Linked comparison
remains unsupported. Image build/pull use the existing frontend knob.
