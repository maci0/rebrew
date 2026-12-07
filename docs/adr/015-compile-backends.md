# ADR-015: Compile backends: local docker images plus the recompile service

- **Status**: Amended by [ADR-016](016-image-backed-native-profiles.md)
  (the remaining packaged native profiles gained images) and
  [ADR-032](032-experimental-unshare.md) (explicit local backend selection).
- **Date**: 2026-09

## Context

Compilation used only the profile's local toolchain docker image. A second backend exists over HTTP, served by the sibling
`recompile` service with the same pinned images (`POST /api/v1/compile`
plus artifact download). At acceptance, a branch
(`fix/remote-compile-backend`) also made every toolchain image-backed and
deleted the host/native, wibo and headless paths, but that migration could
not land yet with the artifacts then at hand:

- `recompile-toolchains` had no build source for the replacement images
  (`rebrew/gcc:pe-win32`, `rebrew/gcc:linux-x64`, `rebrew/clang:linux-x64`,
  `rebrew/watcom:2.0-win16`), and `sources.json` pinned no compiler media for
  them;
- the one local MinGW image, `rebrew/mingw:2.0`, contained GCC 14-win32
  while the native `mingw-16.2.0` resolved GCC 16.2.0 on the host;
- byte-exact matching requires the author's exact compiler
  (`docs/TOOLCHAIN.md`, MinGW GCC caveat), so pointing `mingw-16.2.0` at that
  image would have silently changed every match result;
- `watcom-2.0-win16` needed the 16-bit media, which was user-supplied and
  absent.

## Decision

Keep the local docker image as the default backend, and add the recompile
service as a second, opt-in backend.

- `recompile_url(cfg)` in `rebrew.compiler.compile` selects it, from
  `REBREW_RECOMPILE_URL` (env wins) or `[compiler] recompile_url`.
- `rebrew.compiler.recompile_client` carries the transport: request caps mirrored
  from the service, artifact download, and a typed `RecompileError` for
  unreachable and non-2xx replies.
- The local compile cache keys an object on the inspected image id
  (`sha256:` plus 64 hex), and `docker run` uses that same id with
  `--pull=never`. A missing image is an error, not a daemon pull.
  `--network=none` stays, and toolchain build/pull are separate. The image
  tag is display metadata. A missing or malformed id compiles uncached.
  The recompile response carries no image id, so remote results are not
  cached and a local Docker id is not used as remote provenance.
- `recompile_emit_assembly` requests assembly output. The client does not
  request training consent or corpus retention.

The image-backed migration for `gcc-14.2.0`, `mingw-16.2.0`,
`clang-18.1.8`, and `watcom-2.0-win16` landed in
[ADR-016](016-image-backed-native-profiles.md). An image-less native branch
remains for toolchains registered without an `image`. See the
[toolchain guide](../TOOLCHAIN.md#compile-backends) for current backend options.

## Consequences

- A compile runs locally (docker images) or against a shared recompile
  service. Local cache entries are pinned to the image id that ran.
  Remote results are not entered in that cache, so a backend switch
  cannot serve the other's object.
- The image migration left `match --link/--lib/--no-compare-obj` as a
  separate product decision. The `rebrew.wibo` and
  `rebrew.compiler.headless` helpers remain for doctor, init and plugin
  host paths.
