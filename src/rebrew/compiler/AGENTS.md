# AGENTS.md: compiler/

Resolve the toolchain profile, run it through the configured backend, cache
eligible outputs, and compare the extracted bytes against the target.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `cache_scope`, `compare.coff_reloc`, `config`, `errors`, `fact_cache`, `formats.binary_loader`, `formats.binary_model`, `formats.ne_loader`, `formats.ne_relocations`, `formats.xtensa`, `matcher.parsers`, `metadata.functions`, `registry`, `source.discovery`, `telemetry`, `utils`, `workspace`. Enforced in `tools/check_layering.py`.

## Contracts

- **Commands live outside.** `rebrew cache` (`rebrew.cache_cli`) and `rebrew toolchain` (`rebrew.toolchain_cli`) live elsewhere; nothing here builds a Typer app.
- **One admitted image id.** A local compile's cache key, `docker run`, and publish share one full `sha256:` + 64 hex image id (`toolchain.image_content_id`). Independent compile boundaries refresh the tag's id so external retags show; a batch admits once and reuses it. A missing or malformed id compiles against the tag, bypassing the cache. Remote results are never cached (the response carries no image id).
- **Compile runs never pull.** `run_toolchain` passes `--pull=never` and `--network=none`; a missing image is a local error, not a fetch. Build and pull stay explicit (`rebrew toolchain build` / `pull`). Every `docker run` uses `docker_hardening_args()` (`--pull=never`, `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit=256`, `--memory=2g`, `--cpus=2`); `--read-only` stays off because every compile writes a wineprefix under `/opt/wineprefix` and `$HOME`.
- **Remote compiles are counted per op call.** Before sending,
  `_compile_via_recompile` records the call in the op's `RemoteCompiles` ledger
  and sends its `Attribution`. The ledger is a context variable in-process
  and `REBREW_REMOTE_COMPILES` in child commands; it records outcome and
  wait at call end, with a verdict only after the object is written.
  `remote_compile` reports disjoint counts: `count` (billed, with verdict),
  `billed_undelivered` (billed, no verdict), and
  `unsettled` (possibly billed, no settling answer).
  Compiles outside an op skip the ledger.
- **One table reads recompile's answers.** `recompile_client._ANSWERS` classifies every compile- and artifact-route status and code by recompile's client rules (key cost, next step); `compile_source` follows only it, and `tests/test_recompile_client.py::TestClientRulesTable` iterates it. A new recompile code is a row there.
- **Only offered compilers run.** `compile_to_obj` refuses before running a
  compiler (`CompilerNotOffered`, `compiler_not_offered`) when the registry
  sets `ToolchainSpec.withdrawn` or the service lists the profile as not
  installed; `run_toolchain` also refuses withdrawn profiles. Toolchain sweeps
  exclude unavailable profiles from search and count.
- **Remote compiler listing.** `remote_installed_compilers` reads
  `GET /api/v1/compilers` through the service gate within the call's deadline
  (`LISTING_TIMEOUT_SECONDS`), caching 30 s. For a job, the
  owner's mediator forwards the listing restricted to the job's compilers.
  No `admitted` row (recompile before 13), a 404, or an unreadable listing
  restricts nothing; unreadable results cache for the same window.
- **Bump `CACHE_SCHEMA_VERSION` in `cache.py`** when a compile result's inputs change, so upgrades read a cold cache, not a wrong hit.
- **In-place compiles are source snapshots.** When the compiler reads the live source path, a content change before or after the run refuses the object and skips cache publication.
- **One include search order.** `local_include_order` gives every local compile (single-file `compile_to_obj`, batch `precompile_batch`) the source's directory, then the flags' include directories in order, then `[compiler] includes` (MSVC's `INCLUDE` position). `remote_include_bundle` ships the headers that order reaches, directories spelled relative to the source; the compile cache key (`_cache_key_for`) and verification fingerprint (`verify.hash.entry_headers_fp`) resolve headers in the same order. Change all together, or they compile, hash or ship different headers.
- **Service pacing state is bounded.** Compiles and compiler-listing reads lease one gate per `(URL, concurrency)`. The registry evicts least-recently-used idle gates, never active ones, so a service keeps its concurrency and `Retry-After` hold-off without long-lived processes retaining every visited URL.
- **Execution selection stays explicit.** `cfg.execution_backend` selects Docker,
  Podman, experimental unshare, or the containerd shims `edera`/`sbx`; image admission, compile and timeout cleanup
  share that frontend. Unshare requires a pinned image ID and a supported
  MSVC or Borland Wine profile; never fall back after setup failure. Each invocation owns
  a private overlay; PID-namespace teardown kills detached Wine descendants.
  Exception: a run given a `session` under `rebrew build warm-sessions`
  (`unshare.serve_sessions`) reuses a sandbox only with runs of equal image,
  session, project root, mounts and environment (`_SessionKey`);
  a sandbox runs one tool at a time, is killed when a run exceeds its timeout,
  and dies with its channel. A run whose server does not answer falls back to a
  fresh sandbox, never Docker.
  Helper and profile content enter object and verification cache keys.
- **Offers never replace the native run's errors.** `action.offer_compile` hands an eligible unshare compile
  to the launcher named by `REBREW_ACTION_SOCKET` and uses only a complete exit-0 result; anything else returns
  `None` and runs natively. Admit a flag only if it cannot read or write an undeclared file. `docs/COMPILE_ACTIONS.md`
  is the wire contract: change both together and raise the version on an incompatible change.
- `action_worker.execute` runs one such action on a worker. It declines a request this host's Rebrew would not have
  produced and never fetches an image; new request fields need a bound and a policy check.
- **Source pins are recompile-toolchains'.** `toolchains.json` is that repository's release manifest, vendored byte for byte and pinned by `TOOLCHAINS_MANIFEST_SHA256`; never edit it or duplicate a pin here. Re-pin in recompile-toolchains, then re-vendor the release (docs/TOOLCHAIN.md). Nothing here edits files in the recompile-toolchains checkout except the host trees `rebrew toolchain vendor` assembles.
