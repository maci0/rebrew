# AGENTS.md: compiler/

Resolve the toolchain profile, run it through the configured backend, cache
eligible outputs, and compare the extracted bytes against the target.

## Modules

| Module | Role |
|--------|------|
| `compile.py` | `compile_to_obj`, `compile_and_compare`, batch precompile, and remote backend dispatch |
| `result.py` | `CompareResult` and verdict classification |
| `linked.py` | Single-function linked comparison through MSVC LINK.EXE |
| `cache.py` | Compile cache keys and storage (`CACHE_SCHEMA_VERSION`, diskcache backend, `rebrew.cache_backends` plugins) |
| `context.py` | `CompileContext`: the declarations document a compile is pinned to |
| `overrides.py` | Effective `TOOLCHAIN` / `CFLAGS` per source (function → `rebrew-libraries.toml` → project) |
| `xtensa.py` | Core-aware XCC relocation/relaxation linking and verified native disassembly |
| `toolchain.py` | Toolchain registry, image id admission, `run_toolchain` (image-backed for shipped profiles) |
| `toolchain_spec.py` / `toolchain_data.py` | `ToolchainSpec` value types, the packaged profile table, and the source pins (`pinned_sources`) read from the vendored `toolchains.json` |
| `toolchain_paths.py` | Location of the sibling recompile-toolchains checkout (`REBREW_TOOLCHAINS_DIR`) |
| `unshare.py` / `unshare_runner.c` | Experimental rootless OCI-profile execution, immutable image export and disposable overlay cleanup |
| `recompile_client.py` | HTTP client for the remote recompile service |
| `msvc_env.py` / `headless.py` | Compiler environment and headless X for wine invocations |
| `temp_dirs.py` | Compile sandbox placement that survives a hard-killed run |
| `dosbox.py`, `msvc16.py`, `tc16.py`, `delphi16.py` | 16-bit DOSBox compile drivers |
| `image_headers.py` | Fresh image-bound MSVC header trees for read-only include reviews |

Externals (the only allowed imports from other Rebrew packages): `compare.coff_reloc`, `config`, `errors`, `formats.binary_loader`, `formats.binary_model`, `formats.ne_loader`, `formats.xtensa`, `matcher.parsers`, `metadata.functions`, `registry`, `source.discovery`, `telemetry`, `utils`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- **Commands live outside.** `rebrew cache` (`cache_cli.py`) and `rebrew toolchain` (`toolchain_cli/`) live outside this package; nothing here builds a Typer app.
- **One admitted image id.** A local compile's cache key, `docker run`, and publish share one full `sha256:` + 64 hex image id (`toolchain.image_content_id`). Independent compile boundaries refresh the tag's id so an external retag is visible; a batch admits once and reuses that id. A missing or malformed id still compiles against the tag but the cache is neither read nor written. Remote results are never cached: the service response carries no image id.
- **Compile runs never pull.** `run_toolchain` passes `--pull=never` and `--network=none`; a missing image is a local error, not a fetch. Build and pull stay explicit (`rebrew toolchain build` / `pull`). Every `docker run` goes through `docker_hardening_args()` (`--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit=256`, `--memory=2g`, `--cpus=2`); `--read-only` stays off because images write a wineprefix under `/opt/wineprefix` and `$HOME` on every compile.
- **Remote compiles are counted per op call.** Before sending a compile request,
  `_compile_via_recompile` records the call in the op's `RemoteCompiles` ledger
  and sends its `Attribution`. The ledger uses a context variable in-process
  and `REBREW_REMOTE_COMPILES` in child commands. It records the outcome and
  wait when the call ends, with a verdict only after the object is written.
  The op reports disjoint counts in `remote_compile`: `count` for billed calls
  with a verdict, `billed_undelivered` for billed calls without one, and
  `unsettled` for calls that might be billed and lack a settling answer.
  Compiles outside an op do not enter the ledger.
- **One table reads recompile's answers.** `recompile_client._ANSWERS` classifies every status and code of the compile and artifact routes by recompile's client rules (what the key cost, the next step); `compile_source` follows it and nothing else, and `tests/test_recompile_client.py::TestClientRulesTable` iterates it. A new recompile code is a row there.
- **Only offered compilers run.** `compile_to_obj` refuses before running a
  compiler (`CompilerNotOffered`, `compiler_not_offered`) when the registry
  sets `ToolchainSpec.withdrawn` or the service lists the profile as not
  installed. `run_toolchain` also refuses withdrawn profiles. Toolchain sweeps
  exclude unavailable profiles from the search and its count
  (`matching.sweep._installed_toolchains`).
- **Remote compiler listing.** `remote_installed_compilers` reads
  `GET /api/v1/compilers` through the service gate within the call's deadline
  (`LISTING_TIMEOUT_SECONDS`) and caches the result for 30 s. For a job, the
  owner's mediator forwards the listing restricted to the job's compilers.
  No `admitted` row (recompile before 13), a 404, or an unreadable listing
  imposes no restriction. An unreadable result is cached for the same window.
- **Bump `CACHE_SCHEMA_VERSION` in `cache.py`** when what a compile result depends on changes, so an upgrade reads a cold cache instead of a wrong hit.
- **In-place compiles are source snapshots.** When the compiler reads the live source path, a content change before or after the run refuses the object and skips cache publication.
- **One include search order.** `local_include_order` gives every local compile, single-file (`compile_to_obj`) and batch (`precompile_batch`), the source's directory first, then the flags' include directories in order, then `[compiler] includes` (MSVC's `INCLUDE` position); `remote_include_bundle` ships the headers that order reaches and spells the directories relative to the source, and the compile cache key (`_cache_key_for`) and the verification fingerprint (`verify.hash.entry_headers_fp`) resolve headers in the same order. A change to one changes all of them, or they compile, hash or ship different headers.
- **Service pacing state is bounded.** Compiles and compiler-listing reads lease the same gate for each `(URL, concurrency)`. The registry evicts least-recently-used idle gates but never an active gate, so one service keeps its concurrency and `Retry-After` hold-off without a long-lived process retaining every URL it has visited.
- **Execution selection stays explicit.** `cfg.execution_backend` selects Docker,
  Podman or experimental unshare. Image admission, compile and timeout cleanup
  use the same frontend. Unshare requires a pinned image ID and supported
  MSVC/Wine profile; never fall back after setup failure. Every invocation owns
  its private overlay; PID-namespace teardown kills detached Wine descendants.
  The exception is a run given a `session` under `rebrew build warm-sessions`
  (`unshare.serve_sessions`): it reuses a sandbox only with runs whose image,
  session, project root, mounts and environment are all equal (`_SessionKey`);
  a sandbox runs one tool at a time, is killed when a run passes its timeout,
  and dies with its channel. A run whose server does not answer falls back to a
  fresh sandbox, never to Docker.
  Helper and profile content participate in object and verification cache keys.
- **Source pins are recompile-toolchains'.** `toolchains.json` is that repository's release manifest, vendored byte for byte and pinned by `TOOLCHAINS_MANIFEST_SHA256`; never edit it or keep a second copy of a pin here. Re-pin in recompile-toolchains, then re-vendor the release (docs/TOOLCHAIN.md). Nothing here edits a file in the recompile-toolchains checkout except the host trees `rebrew toolchain vendor` assembles.
