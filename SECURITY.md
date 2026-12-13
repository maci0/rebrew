# Security Policy

## Supported versions

Rebrew is **Beta** (`Development Status :: 4 - Beta` in
[`pyproject.toml`](pyproject.toml)) and **MIT**-licensed
(`License-Expression: MIT` in [`pyproject.toml`](pyproject.toml);
[`LICENSE`](LICENSE)). Security fixes land on `main` and its
next release; no LTS track or backports to older tags.

## Reporting a vulnerability

Email the package author listed in [`pyproject.toml`](pyproject.toml):

**Marcel W. Wysocki**: `maci.stgn@gmail.com`

Include the affected command or module path, Rebrew version or commit, and
any required local project or dependency. Never report unfixed
vulnerabilities in public GitHub issues.

No SLA, bug bounty, or encrypted-reporting channel; acknowledgement and fix
timing depend on maintainer availability.

## Security model (summary)

Rebrew runs locally on project code, native binaries, and compiler and
decompiler inputs. Its CLI has two HTTP listeners plus a Unix-socket control
listener for opt-in warm sessions (`rebrew build warm-sessions`, unshare
backend only). Socket reachability is that listener's only gate (no token or
peer check); `chmod(0o600)` at bind in `serve_sessions` keeps other local
users out even if its directory is widened (see the
[warm-sessions boundary](docs/THREAT_MODEL.md#2-trust-boundaries-and-data-flow)).
`rebrew ops serve` gates operations, health, and metrics with a bearer token
of ≥32 bytes, ≥8 distinct characters, and no control/bidi characters. The
single owner `check_env_ops_token` in [`config/env.py`](src/rebrew/config/env.py)
refuses a weak token at startup; `rebrew cfg effective` reports it before
bind (commit 863e56b6a). After 5 failures inside 60 s from one peer it
answers 429 `auth-throttled` ([`ops/http.py`](src/rebrew/ops/http.py)
`_auth_throttled`, [`ops/__init__.py`](src/rebrew/ops/__init__.py) `serve`).
The bearer check precedes any 404/405 routing answer, so unauthenticated
requests learn no paths. The coverage dashboard defaults to loopback and
serves reachable clients that pass the Host check. The experimental
`rebrew-jobs` service binds loopback only; job routes need a bearer token,
liveness routes are public within that boundary. See the
[threat model](docs/THREAT_MODEL.md#1-attack-surface-inventory) for
listeners, trusted inputs, and mitigations.

Use trusted backup and restore paths. A TOML restore replaces the live
project configuration, changing metadata and service settings for later
runs. Restore checks file digests against the bundle manifest, installs
only verified files, and keeps the old store as `.before-restore`; since
commit bc5f2dc07 every later bundle includes those displaced database
copies (`_BEFORE_RESTORE_GLOB` in `src/rebrew/metadata/sqlite.py`), so a
backup no longer excludes the only copy of restore-replaced rows. The
restore drill additionally refuses a durable bundle file absent from its
manifest (never hashed at publish) by name, and `rebrew doctor`
verifies the bundle the backup receipt records, so a fresh receipt over
a since-damaged bundle reads stale instead of ready (commit 1bca11126,
`verify_backup_bundle` / `backup_receipt_bundle` in
`src/rebrew/metadata/sqlite.py`); an in-place restore also invalidates
the in-tree receipt (`_invalidate_backup_receipt`, displaced receipt
preserved beside it, commit 6b801ddb4), because the receipt proves the
pre-restore bytes were backed up while the live tree afterwards holds
older bundle bytes no backup covers — the next backup re-earns it. On a PostgreSQL-backed project
`rebrew metadata backup` refuses instead of exiting 0 over a TOML/SQLite
tree-scan guess (commit b7d28ec8c), and a drill of such a bundle refuses
instead of passing. The recovery guide lists what the bundle covers and
what to back up separately; for PostgreSQL use the database's backup tools.
See [backup and restore](docs/METADATA.md#backup-and-restore).

The ops `rebrew.import_archive` operation unpacks an uploaded tar/zip
project archive member by member under entry, byte, header, and name
bounds. It writes only regular files and directories; refuses links,
devices, FIFOs, absolute or `..` names, damaged zip directories, and
truncated/forged tar/zip records; skips `.rebrew` engine-state members; and
refuses an imported config setting compiler
`command`/`runner`/`execution_backend`/`recompile_url`, a non-TOML metadata
backend, or `raw_link`. Nothing from the archive runs. See
[the threat model](docs/THREAT_MODEL.md#backend-to-ops-worker-project-archive-rebrewimport_archive).

Operators control these trust boundaries.

- **Inputs and tools.** Rebrew trusts project source, configured HTTP
  services, release and toolchain-media downloads, container images, Wine
  prefix and compiler profile settings, skill overlays, and installed Python
  entry-point plugins. `KUNA_SPECS` selects the language definitions native
  `kuna` parses.
- **Imports.** `rebrew binsync pull` may fetch and import state.
  `validate_remote` in `binsync/git.py` rejects spaces, control characters,
  `..`, a leading `-` or `+`, and command transports such as `ext::` and
  `fd::`; `peer_refs` in `binsync/repo.py` validates its `remote` the same
  way before building `refs/remotes/<remote>/…` patterns.
  `rebrew source import-splat` previews the foreign config and symbols by
  default; `--apply` writes metadata, source markers, and library headers.
  Rebrew's commits in a BinSync state repo use
  `rebrew <rebrew@binsync.local>` (`_COMMIT_IDENTITY_OVERRIDES` in
  `binsync/git.py`), and `binsync init` always writes that repo-local
  identity, so the operator's global Git name/email never reaches peers.
  Historical authors in `log` output are unchanged.
- **Scratch directories.** `sweep_stale_temp_dirs` removes directories
  matching registered scratch prefixes under the `XDG_CACHE_HOME` cache base,
  at most once per hour per base in a long-lived process
  (`_TEMP_SWEEP_INTERVAL_S` in `src/rebrew/compiler/temp_dirs.py`, commit
  a6e4c1c85); DOSBox sandboxes registered live in-process
  (`tracked_sandbox_paths` in `src/rebrew/compiler/dosbox.py`) are held out
  as live and untracked on release, while a hard-killed process's sandboxes
  leave no registry entry and revert to the mtime rule; a sweep failure is
  logged at WARNING, not DEBUG. Since commit c3d207509 a broken live-sandbox
  registry aborts the sweep with `OSError` and leaves the base unclaimed for
  a retry instead of sweeping with an empty held-out set, and DOSBox sandbox
  deletes (`remove_sandbox_tree` in `src/rebrew/compiler/dosbox.py`, also
  `compiler/delphi16.py`) warn at WARNING when a tree survives deletion.
  Delphi NE sandboxes additionally register each just-returned result in a
  process-local capped registry (`_RETURNED_SANDBOXES`, max 64,
  `_register_returned_sandbox` under `_SANDBOX_LOCK` in
  `src/rebrew/compiler/delphi16.py`, commit c50c99aee), so a concurrent
  peer sweep in the same process cannot delete files a caller is still
  reading; aged-out registrations revert to the newest-`_SANDBOX_KEEP`
  sweep rule.
  Project sweeps in `.rebrew/climb` and `.rebrew/qualsweep` derive a confined
  prefix from the function's symbol. Eligibility uses the newest subtree
  mtime, a 24-hour age threshold (`STALE_TEMP_DIR_AGE_S` in
  `src/rebrew/compiler/temp_dirs.py`), and a clock-step tolerance of half the
  threshold (floored at 1 hour, capped at 12, so 36 hours at the default,
  commit cb56c9ec3); since commit 0ef3c75f1, stamps past
  `now` plus that tolerance are ignored as corrupt evidence
  (`_newest_mtime(..., not_after=now + _CLOCK_STEP_TOLERANCE_S)`
  in `src/rebrew/compiler/temp_dirs.py`), so one far-future stamp
  cannot pin an abandoned sandbox forever, while a tree whose
  every stamp is implausible reads as unknown age and is kept.
- **Headless X displays.** Rebrew starts Xvfb with a private
  MIT-MAGIC-COOKIE-1 file (0600, owned by this user) and scrubs
  secret-bearing variables (names ending `_API_KEY`/`_SECRET`/`_TOKEN`, plus
  `GH_TOKEN`/`GITHUB_TOKEN`) from its environment. It discovers candidate
  servers through `/proc/*/cmdline`, refuses to adopt one without `-auth`,
  and requires an adopted cookie to be that server's own `-auth` file
  (owner-private, mode 0600 on POSIX). It never opens an X connection to
  verify access, so treat an adopted display as unauthenticated on a
  multi-user host.

CI workflows run fork PR checks on `pull_request` with
`permissions: contents: read` (and, since commit 15391fd79, an explicit
per-job `permissions:` block on every job in `.github/workflows/ci.yml` and
`toolchain-sync.yml` naming only the scopes it needs, so the workflow-level
grant is never relied on alone) and `persist-credentials: false`, and pin
third-party Actions by commit SHA. In `ci.yml`, `secrets.GITHUB_TOKEN` is
never workflow-wide: it reaches only the Resembl clone steps (composite
action `github-token` input), the test job's previous-run lookup (`GH_TOKEN`
env on that step), and its first-party `actions/download-artifact` restore
(`github-token` input, per-job `actions: read` grant in `test:`); pytest,
ruff and ty never see it (commit 155c17890, `.github/workflows/ci.yml`). No
workflow interpolates an attacker-controlled `${{ }}` value (such as a fork
branch name) in a `run:` script: the timings lookup passes
branch/run-id/repo/workflow via `env:` (`HEAD_BRANCH`/`CURRENT_RUN_ID`/
`GH_REPO`/`WORKFLOW_NAME`) and binds the run id with `gh api --argjson`; the
coverage-skip echo passes matrix Python the same way
(`MATRIX_PYTHON_VERSION`); the lookup installs its own `jq`
(`tools/ci_apt_install.sh jq`; commit d956f86fb) instead of using the runner
image's. In `toolchain-sync.yml` the token also reaches the nightly
`check-updates` step, which reports pin drift without applying it; a
versionless (digit-free) release tag counts as a moving source to
re-download and re-hash (`is_moving_release_url` in
`src/rebrew/toolchain_cli/updates.py`, commit 2cf560f83).

Only the `package` job adds `attestations: write` and `id-token: write`. Its
`actions/attest-build-provenance` steps record SLSA build provenance for the
wheel, sdist, SBOM (`dist/rebrew.cdx.json`), and buildinfo
(`dist/rebrew.buildinfo`) under the workflow's Sigstore identity, **before**
the `actions/upload-artifact` step publishes `rebrew-dist-<sha>` (commit
339b8a010, asserted by `tests/test_ci_pins.py`
`test_package_job_attests_before_upload`), so a failed attestation leaves no
unsigned artifact for a later step. Every artifact-path uv call (`Makefile`
`build` / `sdist-check` / `smoke-wheel`: `uv build`, `uv run --no-project`,
`uv venv`, `uv python find`) passes `--managed-python --offline`, and
buildinfo records `python-managed=true` (commit ab45c2fbd), so a system
CPython with the same version string but a different zlib cannot change the
attested bytes; a direct `uv build` outside `make` is unpinned. The
comparator itself and the `verify-dist` zlib probe carry the full ambient
scrub (commit 031593945) so an exported `PYTHONPATH` cannot shadow
`zipfile`/`hashlib` in `tools/check_sdist_wheel.py` or flip the
sdist==wheel verdict, and the sdist prunes the dev trees (`assets/`,
`brand/`, `promo/`, `cmake/`, `.impeccable/`, commit 22ecdcd1b in
[`MANIFEST.in`](MANIFEST.in)) so no dev-only tree ships in the attested
sdist. The build
backend is pinned to the `.python-version` interpreter (`[build-system]
requires-python`, commit 09b53b5a6). The job runs only after the lint, test,
platforms, pre-commit, and cli-contract jobs pass (`needs:` in `ci.yml`). A
maintainer attaches the verified files to a GitHub release (the distribution
channel) by hand; the attestation identifies what CI built. See the
[release procedure](CONTRIBUTING.md#cut-a-release).

## Claims this policy does **not** make

- `rebrew coverage serve` defaults to loopback. Its read-only HTTP routes
  accept any client that reaches them and passes the Host allow-list; the
  64-connection cap applies before `Host` is read, and there is no rate
  limit. `GET /api/health` counts readable targets, reports `degraded` with
  `failures` when some live targets fail, and includes a `per_route`
  latency/error block. `GET /api/metrics` exposes the same totals as
  Prometheus `rebrew_dashboard_*` text, unauthenticated behind the same Host
  gate (commit 54bec8500, `_metrics_text` in
  `src/rebrew/coverage/dashboard.py`). The response includes the absolute
  `coverage_source` path when `is_loopback_bind_host` classifies the
  `--host` value as loopback (ASCII-folded `localhost` incl. case/
  trailing-dot spellings, or any loopback IP literal; subdomain and
  non-ASCII/confusable spellings are refused fail-closed, commit
  da6508391, `is_loopback_bind_host` in `src/rebrew/utils.py`); a folded
  `localhost` still exposes the path even if it resolves off-box.
- Treat local container toolchain images and CMake project inputs as
  trusted. `docker_hardening_args()` sets `--network=none`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges`, `--pids-limit=256`, `--memory=2g` and
  `--cpus=2`. Compile, compile-only (`pull` keyword dropped), and CMake
  bridge runs and the containerd shims always add `--pull=never`;
  `rebrew toolchain build` passes `--pull=false` on every build in the local
  chain (commit 84d16e2ff, `docker_build(..., pull=False)` in
  `src/rebrew/toolchain_cli/__init__.py` / `smoke.py`; `docker_build`'s
  `pull=` is now keyword-required with no default, commit 42eb9f8a0, so a
  new caller cannot inherit pull-on-missing by omission), so a missing local
  `rebrew/` base (and the target itself) fails the build instead of being
  fetched under the tag and a stale local base is not silently reused — the
  digest-pinned distribution base at the bottom of the chain is still pulled
  by its Dockerfile `FROM`; `rebrew toolchain pull` stays explicit. A profile
  requesting KVM passes `--device /dev/kvm` when
  `/dev/kvm` probes as a readable character device (`stat.S_ISCHR` +
  `os.access(..., R_OK)`, commit 6c55900c7, `docker_hardening_args` in
  `src/rebrew/compiler/toolchain.py`); a regular file at that path does
  not pass. Experimental `edera` and `sbx` select their shim with
  `--runtime` and use `offline-vm-seccomp.json`; `sbx` also sets
  `--snapshotter=erofs`. Other container backends can select a registered
  `REBREW_OCI_RUNTIME`. `--read-only` stays unset so Wine can write under
  `/opt/wineprefix` and `$HOME`. Ordinary compiles omit `--user`, run as the
  image's default user, and can read the whole project root through a
  read-only mount; the CMake bridge mounts the project root and Wine prefix
  read-write. Since commit 41d38337a the named container is killed on
  timeout, `KeyboardInterrupt`, and `SystemExit` (the `SIGTERM`/`SIGHUP`
  path via `exit_for_signal`) in the compile, cmake and smoke paths
  (`kill_container` in `src/rebrew/compiler/toolchain.py`,
  `src/rebrew/buildsys/cmake_tc.py`,
  `src/rebrew/toolchain_cli/smoke.py`), so killing only the docker CLI
  cannot leave the container running under dockerd. See [container controls](docs/THREAT_MODEL.md#5-mitigations-mapping).
- No claim that "docker-only" covers toolchains registered by an entry point
  or a `REBREW_TOOLCHAIN_OVERLAY_DIR` TOML file: a spec without `image` runs
  its `binary` on the host with only `PATH`, `HOME`, `TMPDIR`, `TEMP`, and
  `TMP`, plus on Windows only the host-binary essentials (`SystemRoot`,
  `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `ComSpec`, `PATHEXT`, `WINDIR`,
  `ProgramFiles` and kin, iterated case-insensitively,
  `_WINDOWS_COMPILER_ENV` in `src/rebrew/compiler/toolchain.py`, commit
  ff255863d), from the environment, always-pinned `LC_ALL=C` and `TZ=UTC0`, and
  `SOURCE_DATE_EPOCH` when a build epoch is configured
  (`native_compiler_env` in `src/rebrew/compiler/toolchain.py`). On a
  Windows host (`os.name == "nt"`) it also keeps the case-folded host set
  `SystemRoot` (either spelling), `USERPROFILE`, `LOCALAPPDATA`, `APPDATA`,
  `ComSpec` and `PATHEXT` (`_WINDOWS_COMPILER_ENV`, commit ff255863d);
  `INCLUDE` and secrets stay dropped on every host. A supervised ops child
  likewise keeps `USERPROFILE`/`LOCALAPPDATA`/`APPDATA`/`SystemRoot` (both
  spellings) alongside `HOME` (`CHILD_ENVIRONMENT` in
  `src/rebrew/ops/supervise.py`).
- No claim that optional wibo / toolchain-media downloads are attested
  beyond the in-code host allow-list and hash checks in
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). Wibo asset bytes are
  allow-listed, redirect-checked per hop, and checked against the release
  `digest`, whose metadata GET is pinned to `api.github.com` per hop
  (`wibo.py` `_trusted_wibo_metadata_url` / `_read_release_metadata`, with
  `follow_redirects=False`). That is not content attestation: the digest is
  whatever the current GitHub release publishes. Wibo never consumes
  `GH_TOKEN`/`GITHUB_TOKEN`; only toolchain pin-check/update HTTP to GitHub
  uses them.
- No claim that dependency CVEs are absent; pin rationale lives in
  `pyproject.toml` comments and the changelog. diskcache's open pickle
  advisory is mitigated for packaged backends by `NoPickleDisk`, not fixed
  upstream.
- PDB reads on the shipped path use host `llvm-pdbutil`
  (`rebrew.binary.pdb_info` / `rebrew.toolchain_detect`).
- No claim that every shipped CLI command stays inside a container. On the
  host, `rebrew build calibrate-bss` runs the link command from the
  project's `build/CMakeFiles/*/link.txt` and its `--compile-cmd`;
  `rebrew build sweep-link-flags` runs that `link.txt` command;
  `rebrew build symbol-stubs --build-cmd` runs an operator-supplied build
  command; `rebrew build check --objects` runs `make -q -f <build.make>` in
  the build directory; analysis helpers run rizin/r2, kuna, objconv,
  llvm-pdbutil, diec, objdump, and nasm against target binaries. Linked-exe
  GA (`matching/ga.py` `compile_source` / `matcher/compiler.py`
  `build_candidate`) runs the host compiler only for a profile without a
  docker image; a profile with an image raises instead of starting host
  wine. `rebrew doctor` smoke-runs host wine or wibo plus `CL.EXE` only on
  that image-less path (`check_compiler`); a docker-backed profile returns
  first. An untrusted project tree can run host code through these paths.
  Query mode still evaluates makefiles; the preflight rejects recognized
  executing forms and computed include names. Use `--objects` only with
  trusted build files. See the
  [host build boundary](docs/THREAT_MODEL.md#project-tree--host-process).
- No claim that reading a project's build files stays inside the project
  directory, except the cmake bridge's `@rsp` rewrite. It reads response
  files on the host and stages copies in a temporary directory inside the
  read-write project root, refusing before copying any `@` path that is not
  a regular file inside the project (`rebrew-project.toml` root): an
  absolute or `..` path outside it, a symlink (even to an in-project
  target), a directory, device or fifo, or a file over 8 MiB
  (`_MAX_RESPONSE_BYTES`) (`src/rebrew/buildsys/cmake_tc.py`
  `_response_source` / `_rewrite_response_files`, called from `_docker_run`
  and `_unshare_run`); its host-path rewrite case-folds the extension when
  recognizing globbed spellings (`_is_globbed_host_path`, commit f72c6514b),
  so an uppercase `.OBJ`/`.C` glob cannot escape the rewrite. The bound is the project root, not the build
  directory, so any regular file in the tree can be read and rewritten into
  staging.
- No claim that the warm-sessions control socket is authenticated.
  `rebrew build warm-sessions` (`serve_sessions` in
  `src/rebrew/compiler/unshare.py`) binds an `AF_UNIX` socket in a per-run
  temp directory and exports its path to the wrapped command as
  `REBREW_UNSHARE_SESSIONS`, first scrubbing every `REBREW_OPS_*` name from
  that command's environment so a server started inside the ops worker
  never hands the operator bearer token to a command compiling untrusted
  source. Any local process reaching the socket can submit runs (admitted
  image, mounts, env, argv, timeout) that the server executes as its own
  user in namespace-confined warm sandboxes. `_decode_request` bounds the
  request shape, `_accept` caps answer threads at 64
  (`_SESSION_MAX_CONNECTIONS`), the receive times out after 30 s
  (`_SESSION_RECEIVE_TIMEOUT_S` in `compiler/unshare.py`), and the socket is
  owner-only (`chmod(0o600)` at bind). The wrapped command runs in its own
  session (`start_new_session`, commit 3445e451b), so interrupt/timeout
  teardown and, since commit 67c6b6625, a successful exit (15 s grace, then
  SIGKILL of the live group before pool teardown) kill its whole process
  group instead of orphaning grandchildren that pin the pool's pipes;
  since commit d11cfb4de the session channel is also closed when an
  interrupt lands inside `interrupt()` teardown itself (single close on
  the success path), so it cannot strand the channel or skip bundle
  removal. There
  is no token, peer-credential check, or per-request audit log; `_answer`
  logs only a non-`UnshareError` fault as `warm session request failed`
  with traceback, without peer/image/argv attribution. Safe on a
  single-user host; on a multi-user host socket reachability is compile
  authority. See the
  [warm-sessions threats](docs/THREAT_MODEL.md#4-threats-per-boundary-stride-concrete).
- Metadata `file` checks depend on the consumer. `validate_identity_file`
  rejects absolute paths, drive spellings, and `..` components on write and
  in both compiled-source binders; `rebrew lint` W034 reports them. It does
  not check invisibles, but portable-path writes of retained identity paths
  refuse invisible format characters and lone surrogates
  (`portable_path_parts` in `src/rebrew/utils.py`, commit 25c3bbeb5), as do
  target names (`validate_target_name` in `src/rebrew/config/schema.py`),
  and coverage-input target identities refuse NFD spellings and lone
  surrogates (`canonical_coverage_input` in
  `src/rebrew/coverage/input_contract.py`), both in the same commit.
  `contained_path` resolves selected sources under `source_roots` with the
  project root as outer boundary, allowing project-internal paths and
  shared source paths recorded relative to `reversed_dir`; verify-cache
  refresh separately checks the resolved path against `reversed_dir`. See
  the [metadata path inventory](docs/THREAT_MODEL.md#project-tree--host-process)
  for checked consumers and each check's limits.
- No claim that an imported project archive is trusted beyond the unpack
  and config refusals above: its installed `rebrew-project.toml` (minus the
  forbidden compiler keys) and in-tree paths govern later ops on that
  project. It arrives by filestore key or presigned URL like any other ops
  binary input, under the same bearer token and workspace confinement.
- `REBREW_RUNNER` accepts only the bare names `wine`, `wibo`, and `zine`
  (`PE_RUNNERS` in `src/rebrew/config/env.py`; `_check_pe_runner` refuses
  any value carrying `/` or `\`, e.g. `tools/wine`/`tools\wibo`, and any
  bare spelling naming no runner, e.g. `wien`, at `cfg effective`; a
  `/`- or `\`-spelled path is refused rather than basename-extracted,
  because this knob names a loader choice, never a host executable, commit
  5495a2e33). Bare spellings still normalize (`WINE`, `Wine`, `wine.exe`,
  surrounding whitespace; case/`.exe` spellings such as `WINE`/`wine.exe`
  normalize to the bare name) via `pe_runner_name`/`pe_runner_override`
  there, so they stay recognised as PE loaders; paths do not pass this knob
  — it names a loader choice, never a host executable. Separately,
  `pe_runner_name` recognition elsewhere still normalizes separators, case
  and a trailing `.exe`, so vendored spellings stay recognised as PE
  loaders at those sites. For an image-backed toolchain the value goes
  into the container and cache identity, never executed on the host. The
  separate `[compiler] runner` project setting names the host runner for
  image-less compiles, as above; a bare value naming no PE loader and no
  path (a typo such as `wien`) is refused at config load instead of at
  compile launch (commit a71ec338b, `split_compiler_runner` in
  `src/rebrew/config/schema.py` via `pe_runner_name` in
  `src/rebrew/config/env.py`; a `/`- or `\`-spelled path still passes).
- Neither the dashboard nor the ops worker retains a client/peer address in
  its logs (commit 220a03009): the dashboard access line (`log_message` in
  `src/rebrew/coverage/dashboard.py`) and ops refusal/error lines
  (`_refuse_connection`, `handle_error`, `_check_host` in
  `src/rebrew/ops/http.py`) carry the request id, the escaped refused
  `Host`, and a traceback. Neither retains the request query or an unknown
  path: the dashboard stores `METHOD` + a known route (else `/unknown`) at
  `_stamp_request`, and ops logs the bounded `_route()` label (known
  op/`/health`/`/metrics`, else `/unknown`, commits f03416986/7071f636b), so
  no `?q=` search name, caller-supplied or unknown path segment, or query
  value is kept. The dashboard's Host-refusal, over-capacity, and
  unhandled-error lines follow the same rule.
- BinSync overlay checks source, signature, and comment targets. Prototype
  imports update the signature through the AST and apply the importer's
  source-tree check. `load_artifact` and `load_many` in `binsync/serial.py`
  raise `ValueError` for unreadable or unparseable state; a missing file
  returns `None` or `[]`.
- `container_backend` in `src/rebrew/utils.py` validates
  `REBREW_CONTAINER_RUNTIME` with `_CONTAINER_RUNTIME_RE`
  (`^[a-zA-Z0-9_\-\./\\:]+$`), and `load_config` in
  `src/rebrew/config/project.py` calls it for any non-empty value except
  the `unshare` spelling (commit 2debf249c), so a bad runtime or typo fails
  at config load / `rebrew cfg effective` with `ConfigError`, not as a
  traceback at first spawn. Accepted bare names are `docker`, `podman`,
  `nerdctl`, `edera` and `sbx`; `container_runtime` maps the last two to
  `nerdctl`. Executable paths must be absolute (POSIX or Windows syntax)
  and name the program spawned, so pick a trusted location. The separate
  `REBREW_OCI_RUNTIME` names a runtime registered with the frontend. A
  present-but-empty `REBREW_LLM_ENDPOINT` disables the LLM for one run
  instead of falling back to the project TOML endpoint.
- No claim that the project tree cannot redirect outbound traffic. A
  project's `[compiler] recompile_url` applies unless `REBREW_RECOMPILE_URL`
  is set, and (when no env endpoint overrides it) its `[llm] endpoint`
  chooses where function **source** goes (`recompile_url` in
  `src/rebrew/compiler/compile.py`, `llm_config` in
  `src/rebrew/matching/llm_seed.py`). One operator override: a
  a present `REBREW_LLM_ENDPOINT` wins over the TOML (empty disables
  seeding for the run; commit 3b8d1311f, `src/rebrew/config/project.py`
  `load_config`, `src/rebrew/matching/llm_seed.py` `llm_config`), and the
  `cfg effective` validator accepts a blank (`_llm_endpoint` in
  `src/rebrew/config/env.py`). A present `REBREW_LLM_MODEL` likewise wins
  over `[llm] model`, empty clearing the TOML pin to the built-in default
  (same commit). An env-named endpoint is the operator's own, so
  `llm_endpoint_from_project` stays `False` there and the env key needs no
  project-endpoint opt-in for that host. The project
  cannot take the operator's **environment** key: `llm_config` refuses to
  send `REBREW_LLM_API_KEY` to a non-loopback `[llm].endpoint` unless
  `REBREW_LLM_ALLOW_PROJECT_ENDPOINT=1` (`_project_endpoint_allowed` in
  `src/rebrew/matching/llm_seed.py`). The gate reads key provenance, so a
  key committed in the project TOML still goes to that project's endpoint.
  Likewise `_check_recompile_key_destination` in
  `src/rebrew/compiler/compile.py` refuses to send env
  `REBREW_RECOMPILE_API_KEY` to a project-supplied `[compiler]
  recompile_url` unless the host is loopback or the in-cluster host, or
  `REBREW_RECOMPILE_ALLOW_PROJECT_ENDPOINT=1` (strictly parsed; job-socket
  compiles are exempt and never forward the key). Without an env key,
  source still follows the project URL. The key goes only to the configured
  service and its same-origin artifact endpoint, over HTTPS or the
  explicitly configured in-cluster HTTP host. Direct compile calls generate
  a fresh idempotency key, reused by eligible in-call retries after an
  ambiguous outcome; managed jobs persist their own attempt keys for
  recovery. See [remote compile](docs/TOOLCHAIN.md#compile-backends) and the
  [Relumea jobs service](https://github.com/relumea/rebrew-jobs/blob/main/README.md).
- No claim that a recompile endpoint only receives the source. Its returned
  object is written to the compile workdir and parsed for that run (LIEF's
  COFF parser, or host `objconv` on an OMF profile), but never published to
  the compile cache: the response has no image id, so a later run compiles
  again (`_cache_key_for` in `src/rebrew/compiler/compile.py`). Replies are
  capped while streaming (`_read_capped` in
  `src/rebrew/compiler/recompile_client.py`, over `read_capped_body` in
  `src/rebrew/utils.py`): compile reply 16 MiB
  (`_MAX_COMPILE_REPLY_BYTES`), artifact 32 MiB (`_MAX_ARTIFACT_BYTES`),
  features/compilers discovery replies smaller, so an oversized body is
  refused without being held whole. A client without a streaming `stream`
  method has already buffered its body; only its length is checked.
  `read_capped_body` closes the response on every exit, including
  over-limit, returning the connection. A date-form `Retry-After` is
  anchored to the same response's `Date` header rather than the local
  wall clock (commit 09598f009, `_retry_after` in
  `src/rebrew/compiler/recompile_client.py`), so host clock skew cannot
  shrink a throttle holdoff to zero or stretch it to the cap; delta-seconds
  stay bounded before conversion, and a missing/unparseable `Date` falls
  back to local time. The compile cache `size_limit`
  bounds only locally compiled objects, and the project sets it:
  `[cache] size_limit_mib` in `rebrew-project.toml` replaces the 500 MiB
  default (`_DEFAULT_SIZE_LIMIT` in `src/rebrew/compiler/cache.py`) with no
  upper clamp (`cache_size_limit` in `src/rebrew/config/project.py`).
- `rebrew export decompme` uploads only with explicit consent: `--publish`
  confirms non-interactively, otherwise `confirm_abort` requires a terminal
  (or refuses) before any byte leaves for the public service (`--publish` /
  `confirm_abort` in `src/rebrew/decompme.py`). `--dry-run` makes no
  network call.
- No claim that a decomp.me upload is revocable or sent over TLS.
  `POST /api/scratch` has no idempotency key and mints a public scratch
  whose slug and `claim_token` exist only in the reply. A read timeout or
  dropped connection can hide a committed create, leaving the function
  source, ASM, and context in a public scratch neither the analyst nor
  `rebrew` can claim or delete. `rebrew export decompme` never re-POSTs
  after a post-send transport failure (classifier `never_sent` in
  `src/rebrew/utils.py`, applied in `src/rebrew/decompme.py`), so one run
  mints at most one orphan, but a hand-run retry mints another, and the CLI
  cannot discover the existing one. `validate_http_url` admits plain `http`
  to any host, so a non-TLS `--api` sends the function source, its object,
  and the returned `claim_token` in cleartext. The client refuses any 3xx on
  the create and status/poll paths (`decomp.me redirected the scratch (HTTP
  …)` in `src/rebrew/decompme.py`) instead of following it off-host.
- No claim that a decomp.me or other outbound URL is pinned in transport.
  The wibo asset and metadata fetches, the toolchain media download, the
  `GH_TOKEN`-bearing GitHub commit lookup, and the recompile, decomp.me,
  MCP, LLM and OTLP clients pass `trust_env=False`, ignoring `HTTPS_PROXY`,
  `SSL_CERT_FILE`, and `REQUESTS_CA_BUNDLE`. The OTLP exporter calls
  `httpx.post` in `src/rebrew/telemetry.py`. See the
  [HTTP client inventory](docs/THREAT_MODEL.md#1-attack-surface-inventory)
  for implementations. Ops `download_file` also follows the worker's
  IP-pinning policy below.

  `REBREW_OTLP_ENDPOINT` is operator environment configuration.
  `telemetry.configure` **refuses** plain `http://` to any non-loopback
  host with `ValueError` (commit 066b0f54c, `src/rebrew/telemetry.py`;
  loopback is the shared `is_loopback_host` classification, commit
  da6508391: ASCII-only, case/trailing-dot-folded `localhost` exact match
  — subdomain and non-ASCII/confusable spellings fail closed — or any
  loopback IP literal incl. bracketed IPv6) unless the operator sets
  `REBREW_OTLP_ALLOW_HTTP=1` (commit b0f454066), which admits a plain-http
  cluster collector with a one-time warning; `configure_from_env` calls it
  on the CLI, ops
  serve, and dashboard serve paths, which refuse at startup. Loopback `http`
  stays allowed for a local dev collector. The `cfg effective` knob check
  (`_otlp_endpoint` in `src/rebrew/config/env.py`) only shape-checks the URL
  (`validate_http_url`), so a plaintext remote endpoint is refused at use,
  not at config time. Spans over `https` still carry trace and span IDs,
  operation names and status codes, never source or credentials.

  Limits: the wibo asset 64 MiB (`_MAX_WIBO_DOWNLOAD_BYTES`); its release
  digest must be 64 hex digits, lowercased before the asset GET; release
  metadata JSON 1 MiB (`_MAX_WIBO_METADATA_BYTES`). GitHub commit lookups
  request `application/vnd.github.sha`, cap replies at 1 MiB
  (`MAX_LIVE_SHA_BYTES`), and require 40 lowercase hex digits. Wibo asset
  and metadata downloads and commit lookups use `read_capped_body` to check
  the declared length and enforce the limit while streaming.
  `download_pinned_url` counts bytes while writing toolchain media to disk
  under the 2 GiB `MAX_PINNED_DOWNLOAD_BYTES`. MCP (Ghidra) tool replies are
  capped at 1 MiB (`MAX_MCP_RESPONSE_BYTES` in
  `src/rebrew/ghidra/client.py`): the tool-call path streams
  (`_post_mcp_tool_streamed` / `_read_body_capped`, refusing an oversized
  declared length before reading, commit e9ea99b38) and echoes a
  server-supplied `Mcp-Session-Id` only when it is printable ASCII
  (`_valid_session_id`, same commit), so a compromised endpoint cannot pin
  memory with an oversized body or inject headers via CR/LF. The shared
  `run_process_group` helper refuses `shell=True` / `executable=` popen
  kwargs (same commit, `src/rebrew/utils.py`), keeping tool subprocesses
  argv-only.
- The ops worker's `download_file` requires HTTPS and a host and rejects
  nonempty userinfo. By default `check_download_host` requires every
  resolved address to be public unicast (`_is_public_unicast`: `is_global`,
  not multicast/unspecified), including via `_embedded_ipv4_is_global`
  (`src/rebrew/ops/staging.py`) the IPv4 embedded in IPv4-mapped, NAT64
  (`64:ff9b::/96`) and IPv4-compatible (`::/96`) addresses and in 6to4
  (`2002::/16`) and Teredo (`2001:0000::/32`) literals. Redirects are
  followed hop by hop, re-resolving and re-checking each `Location` host
  before the next fetch. Resolution errors are refused; the validated IP is
  pinned for the fetch, keeping the original `Host` header and TLS server
  name. Resolution waits up to 10 seconds (`DNS_TIMEOUT_SECONDS`); a
  timed-out resolver may continue in the background. Outstanding resolvers
  are capped: 32 on the staging path (`DNS_RESOLUTION_LIMIT`), 4 each
  (`_DNS_SLOTS`) for the wildcard-bind Host allow-list resolvers in
  `ops/http.py` (`allowed_hosts_for`) and `coverage/dashboard.py`
  (`_local_interface_ips`); past a cap, resolutions are skipped and fall
  back to loopback aliases with a logged warning, so a hung `getaddrinfo`
  cannot pile up daemon threads. Only the worker's environment can allow
  private downloads, via `REBREW_OPS_ALLOW_PRIVATE_DOWNLOAD` (e.g. `=1`).
  `parse_env_bool` accepts `1`/`true`/`yes`/`on` and `0`/`false`/`no`/`off`;
  startup validation rejects typos with `ConfigError`. The HTTP client uses
  `trust_env=False` and applies operator-provided `SSL_CERT_FILE` or
  `SSL_CERT_DIR` explicitly through `verify=`; startup/`cfg effective`
  require them to name an existing file / directory
  (`check_env_ssl_cert_file` / `check_env_ssl_cert_dir` in
  `src/rebrew/config/env.py`), refusing a dangling CA path early instead of
  as an opaque TLS failure.

## Hardened behavior

These are checked behaviors, not guarantees beyond their stated scope.

- **Config dump credential redaction.** `rebrew cfg show`/`cfg set` print `***` for credential-named keys incl. `[metadata.pgsql] dsn` (`_SECRET_KEY_SUFFIXES`/`_is_secret_key`/`_redact_secrets` in `src/rebrew/binary/cfg.py`, commit b00a4f6b1), so a DB password in the DSN authority never reaches terminal/CI logs via a config dump.
- **PostgreSQL schema validation.** `PgsqlStore._present` requires the
  columns (in order), `revision`/`schema_version` defaults, `(project,
  path)` primary key and validated CHECKs (`_PATH_CHECK` on `path`,
  nonempty `content`, `revision > 0 AND revision < 9223372036854775807`
  (capped below signed-64 max; the pre-cap form is replaced in place
  under the DDL lock, commit 89ed00adc), `schema_version = 1`) to equal
  what PostgreSQL reports for
  a copy built from the same DDL in `pg_temp` and dropped in the same
  transaction (`_reference` in `src/rebrew/metadata/pgsql.py`, once per
  process, DSN and server version), so no expected text depends on a server
  version's expression deparsing. Successful checks are cached per
  connection and revalidated on a fresh one. An advisory lock serializes
  DDL. An upgrade restores missing `SET DEFAULT 1` values, replaces the v4
  path CHECK under the same name, adds any missing CHECK `NOT VALID` and
  validates it in the same transaction (a violating row rolls back the
  upgrade), and refuses a same-name CHECK with another expression. Queries
  have a 30-second `statement_timeout` and `idle_in_transaction_session_timeout`
  (commit f9703602d); diagnostics are redacted. The prefix,
  root-partial and `(project, (right(path, N)))` path-tail indexes
  (`_INDEXES`) are compared with the reference copy's (validity, access
  method, each key's definition and operator class, predicate); a differing
  one is dropped and recreated rather than trusting `IF NOT EXISTS`
  (`_ensure_prefix_index`), taking the global DDL lock only then. They back
  `provisioned_documents_named` / `named_documents_token`, so pgsql-backed
  library lookups memoize instead of re-walking the tree. Parsed documents
  are cached per connection only as a deep copy (`_PGSQL_PARSED_DOCS`/
  `clone_plain`, commit aa3fff096) verified against the freshly fetched row
  text before serving: a same-revision in-place content edit since the
  parse raises `MetadataStorageError` instead of serving the stale parse,
  and a copy whose stored text no longer parses is dropped and re-parsed.
- **Config load fails on stringy booleans and typo enums (8bb6dba2b).** `as_bool` (`src/rebrew/config/schema.py`), the `link.tsaware` check and `lint_enum` (`src/rebrew/config/project.py`) raise `ConfigError` at load instead of warning and running with the flag/rule silently off; an unquoted numeric `linker_version` also fails instead of warn-and-drop.
- **Config load fails fast on malformed values (c4c08d250).** `parse_defines`/`parse_str_list`/`parse_str_dict`/`parse_source_ext`/`as_str`/`safe_int`/`_bounded_int`/`parse_optional_int` (`src/rebrew/config/schema.py`) raise `ConfigError` on a present-but-malformed value instead of warning and falling back to a default or dropping the entry. Absent keys keep their defaults; an over-ceiling bounded int still clamps with a warning. `rebrew cfg effective` likewise reports a relative `XDG_CACHE_HOME`/`LOCALAPPDATA` (`check_env_cache_home`), a non-local `DISPLAY` (`check_env_display_name`), and a `REBREW_TOOLCHAINS_DIR` naming no directory (`check_env_toolchains_dir`) in `src/rebrew/config/env.py`; runtime `xdg_cache_home` resolution is unchanged, but since commit
  82af7695f `toolchains_repo` (`src/rebrew/compiler/toolchain_paths.py`) also
  raises `ConfigError` on a relative `REBREW_TOOLCHAINS_DIR` at use time and
  a relative `KUNA_SPECS` is dropped with a one-time warning
  (`_kuna_specs_override` in `src/rebrew/decompiler.py`), so a relative
  override no longer resolves Dockerfiles or kuna specs against the cwd.
- **Truncating casts on stored sizes refused (7e89ee975).** Bare `int()` truncated a float `size` and raised `OverflowError` on `inf` past the `TypeError`/`ValueError` catches; `try_parse_int` now backs the BinSync importer, symbolize and catalog-grid size reads. The metadata writer refuses a negative (or bool) `blocker_delta` instead of persisting a `-5B diff` quick-win (commit 993cdc58a, `src/rebrew/metadata/functions.py`).
- **SQLite schema type guards.** The SQLite metadata schema carries
  `typeof(path) = 'text'` (plus embedded-NUL and backslash refusals) and
  `_PATH_CHECK`, `typeof(revision) = 'integer'` with
  `revision > 0 AND revision < 9223372036854775807`, and
  `typeof(content) = 'text' AND content <> ''` CHECKs (`_SCHEMA_VERSION` 15
  in `src/rebrew/metadata/sqlite.py`; v7 adds the root-level partial index
  `metadata_documents_path_root`, v13 the backslash guard, v14 the
  empty-content refusal, v15 the revision cap — commit 89ed00adc: at the cap
  `revision + 1` overflowed to REAL and the next write failed the `typeof`
  CHECK opaquely). Without them SQLite affinity could store a
  BLOB/`'abc'`/`42` in TEXT/INTEGER columns, surfacing later as a bogus
  `b'...'` body, a bare `ValueError` from `int()`, or a `TypeError` crashing
  `documents()`. The rebuild chain enforces the guards on the copy `INSERT`,
  so a mistyped legacy row aborts and rolls back the upgrade (reject, never
  silently drop; an at-cap revision likewise rolls back untouched). The
  rebuild's `backup_table` name (interpolated into SQL) is allowlisted to
  `_BACKUP_TABLES` (`metadata_documents_v3/v4/v5/v7/v8/v12/v13/v14`) by a
  real check in `_rebuild_metadata_schema`, not `assert`, which an optimized
  interpreter would strip (commit b00a4f6b1). Every connection also carries
  a 30-second per-statement budget (`apply_statement_budget` in
  `src/rebrew/metadata/sqlite.py`, commits fcd70c434/
  681db3a9b): a progress handler interrupts a runaway statement instead of
  hanging unbounded.
- **Host header folding.** Both sides of the Host allow-list comparison go
  through `fold_host` (`src/rebrew/utils.py`): NFC, then
  `strip_bidi_format`, then casefold/IDNA, so spelling variants cannot
  bypass it. Ops error/reply text is bidi-stripped the same way
  (`error_body` and `bounded` in `src/rebrew/ops/core.py`); since commit
  2eba2f1ad both also apply `redact_log_personal_data` (emails, URL
  query/fragment/userinfo, home paths) to refusal detail, so an exception
  naming the analyst or a credentialed URL never rides the reply verbatim.
  The ghidra MCP span copy truncates through the same redaction (commit
  301fe54ae, `src/rebrew/ghidra/client.py`).
- **OTLP endpoint validation at startup.** `OTLP_ENDPOINT_ENV` in
  `src/rebrew/config/constants.py` is `validate_http_url`-checked in
  `env_knob_parsers` / `env_knob_errors` (reported by `rebrew cfg
  effective`), and `src/rebrew/telemetry.py` `ENDPOINT_ENV` aliases that
  single source. That knob check is shape-only and admits plain `http`;
  `telemetry.configure` (commit 066b0f54c, above) refuses `http://` to a
  non-loopback host (loopback `http` allowed, else `https`) unless
  `REBREW_OTLP_ALLOW_HTTP=1` (commit b0f454066). The same knob
  table in `src/rebrew/config/env.py` validates `REBREW_RUNNER`;
  `TRACEPARENT` (version-00 W3C, non-zero ids; blank valid);
  `SSL_CERT_FILE`/`SSL_CERT_DIR` (existing absolute file/directory; blank
  valid); `REBREW_XVFB_AUTH` (absolute path; blank valid);
  `SOURCE_DATE_EPOCH` (ASCII decimal seconds, at most 12 significant
  digits, in `0..253402300799`; the `Makefile` additionally hard-fails a non-decimal / multi-word / out-of-range value with `$(error)` before any target runs, commit db3c073d9); `REBREW_PROGRESS_FD` and its dispatch twin `RELUMEA_DISPATCH_PROGRESS_FD` (`DISPATCH_PROGRESS_FD_ENV` in `src/rebrew/ops/core.py`; same open-FD `check_env_progress_fd` parser in `src/rebrew/config/env.py`, commit 81c3c6af7);
  `REBREW_CALL_DEADLINE` and `REBREW_CALL_REMAINING` (the monotonic
  remaining-seconds companion, which wins when both are set so a wall-clock
  step cannot shift a child's deadline; `check_env_unix_time` refuses a
  negative value for either as malformed, not an expired budget, commit
  ce10f3bb4, and since commit a0397440d a remaining budget past one year
  (31536000 s) or an absolute deadline past now+1yr, re-refused at use by
  `call_deadline` in `src/rebrew/compiler/compile.py`);
  `REBREW_OPS_MAX_DOWNLOAD` (≤16 GiB) / `REBREW_OPS_CONCURRENCY` /
  `REBREW_OPS_MAX_JOBS` (≤1024) via `check_env_ops_positive_int`, with the
  `serve_command` Typer bounds and `WorkerConfig.__post_init__` in
  `src/rebrew/ops/core.py` re-refusing programmatic values; and
  `REBREW_JOB_COMPILE_SOCKET`. `cfg effective` thus reports a mistyped value
  instead of silently discarding trace context, failing the first presigned
  download, or orphaning a spawned Xvfb.
- **Ops bearer throttling and supervised parsers.** `rebrew ops serve`
  refuses a token under 32 bytes, under 8 distinct characters, or carrying
  a control/bidi character (`check_env_ops_token` in
  `src/rebrew/config/env.py`, the single owner, called from `serve` and
  reported by `rebrew cfg effective` via `env_knob_parsers` at config time,
  commit 863e56b6a). `REBREW_JOB_TOKEN` gets the same analyst-side rule via
  `check_env_job_token`, but the external Go jobs owner enforces only its
  own ≥32-byte floor: config parity, not owner parity. The HTTP layer
  (`src/rebrew/ops/http.py` `_auth_throttled`) answers 429 `auth-throttled`
  with `Retry-After: 60` after 5 bearer failures from one peer inside 60 s
  (1 s delay, no compare run; table capped at 4096 peers; a successful
  bearer does not clear the count, failures expire by window only, commit
  514336f90; each 401/429 increments the lifetime `auth_failures`/
  `auth_throttled` counters exported on the bearer-gated `/health` and
  `/metrics` routes as `rebrew_ops_auth_failures_total`/
  `rebrew_ops_auth_throttled_total`, commit 2d535436e — counters only, no
  peer or token data retained). Tenant-parsing ops run in supervised forkserver children with
  per-op CPU/address-space ceilings and an allow-listed environment (no
  `REBREW_OPS_TOKEN`/API/job keys; on Windows only the host-binary
  essentials — `SystemRoot`, `ComSpec`, `PATHEXT`, `WINDIR`,
  `NUMBER_OF_PROCESSORS`, `ProgramFiles` and kin, case-insensitive,
  `CHILD_ENVIRONMENT` in `src/rebrew/ops/supervise.py`, commit ff255863d);
  a host that cannot supervise answers 501
  instead of running the op in-process (`src/rebrew/ops/supervise.py`,
  ADR-036). The dispatch schema digest is `DISPATCH_SCHEMA_SHA256` in
  `src/rebrew/ops/core.py` (refreshed with the schema in commit 1dc8954df, which also declares the emitted `data_list` envelope and the `link-map+archive` ownership-evidence value in `src/rebrew/ops/replies.py`; the schema also declares the CRT candidate `source_ref`, commits b2fda82db/830daf9b8, digest restamped commit ae2498b14).
- **Analyst-side git exec pins and BinSync peer confinement.** Checked
  `git -C` reads (`git_text` in `src/rebrew/utils.py`, used by checkpoint,
  symbol-rewrite and readability scans) pin `_GIT_EXEC_PINS` on the argv
  (`core.fsmonitor=`, `core.hooksPath=<devnull>`, `credential.helper=`,
  pagers to `cat`, and the BinSync set), so a received tree's `.git/config`
  cannot execute a program through them. A tree whose local (or
  tree-internally included) config defines a filter/diff/merge driver
  (`filter.<name>.{clean,smudge,process}`, `diff.<name>.{textconv,command}`,
  `merge.<name>.driver`: sender-chosen names no `-c` pin can cover) is
  refused before the command runs (`_git_driver_refusal` in
  `src/rebrew/utils.py`, listing config with the same pinned argv, commit
  c44a6d85f). The state-repo guard probes themselves fail closed
  (commit 53667e96b, `_program_settings` in `src/rebrew/binsync/git.py`):
  a `git config` listing or `rev-parse` that never ran (timeout kill,
  spawn failure) refuses the command instead of reading as no program
  settings; only the exit-1-with-no-output no-repository case passes. A BinSync peer name must be one plain path component under
  the peers root (`_peer_dir` in `src/rebrew/binsync/repo.py`).
- **Target names, identity paths and flag splitting.** `validate_target_name` in
  `src/rebrew/config/schema.py` refuses DOS-device stems, trailing dots,
  Windows-forbidden characters and invisible (bidi-format/zero-width/tag)
  characters in target names (NFC-normalized, collisions refused, commit
  25c3bbeb5); `portable_path_parts` in `src/rebrew/utils.py` refuses any
  metadata identity path part with such a character, so
  `validate_identity_file` refuses it at every binder sink. That validator
  also refuses, per path component, a Windows DOS-device stem
  (`CON`/`PRN`/`AUX`/`NUL`/`COM1`-`9`/`LPT1`-`9`, case-insensitive with
  extension stripped), a component ending in a dot or space, and any
  `<>:"|?*` character (`_WIN_RESERVED_STEMS` in
  `src/rebrew/metadata/source_schema.py`, commit 52dd4f957), so an
  identity that passes names the same file on every claimed host;
  `console.c` still passes.
  `safe_shlex_split` in `src/rebrew/utils.py` keeps backslashes in
  Windows-spelled flag paths instead of rewriting the argv. `argv_operand`
  in `src/rebrew/utils.py` `./`-prefixes a dash-leading relative path
  reaching a host tool (rizin, kuna, objconv, llvm-pdbutil, 7z, diec,
  `patch`, and since commit 583430851 the clang source operand in
  `src/rebrew/source/dead_casts.py` `_clang_ast`) (commit 7237d6bde);
  binary-derived label/comment/bookmark/C-definition text reaching the
  ghidra-cli subprocess is refused outright when dash-led rather than
  `./`-prefixed (`_op_to_args` in `src/rebrew/ghidra/cli_backend.py`,
  commit 583430851; since commit e1e1170b8 the refusal covers every
  `_op_to_args` operand, operator-set `--comment-type` value and
  `define_symbol` address/name slots included, via `_dash_led_operand`);
  container callers pass `--` before the image/target, `make -q` gets `--` before its objects, and `ToolchainSpec`
  in `src/rebrew/compiler/toolchain_spec.py` refuses a dash-leading
  toolchain image.
  `pe_runner_name` in `src/rebrew/config/env.py` recognizes `wine.exe` /
  backslash-spelled runner names at every recognition site. Dash-leading
  binary text is refused at the ghidra-cli translator (`_op_to_args` in
  `src/rebrew/ghidra/cli_backend.py` returns `None`, counted as an op
  error, for a dash-led create-label label, set-comment comment,
  set-bookmark text, or parse-c-structure definition; commit 583430851;
  since commit e1e1170b8 every `_op_to_args` operand is refused when
  dash-led, the operator-set `--comment-type` value and the
  `define_symbol` address/name slots included),
  and a dash-led relative source name reaches clang via `argv_operand`
  in `_clang_ast` (`src/rebrew/source/dead_casts.py`), so a crafted
  symbol/comment cannot be parsed as a ghidra-cli option.
- **Tracked-resource cleanup registered before publish.** Compile-cache
  backends (`src/rebrew/compiler/cache.py`), DOSBox sandboxes
  (`src/rebrew/compiler/dosbox.py`), rizin project dirs
  (`src/rebrew/decompiler.py`) and batch-compiled-object dirs
  (`src/rebrew/compiler/compile.py`) arm their `atexit` cleanup before
  publishing into the in-process registry (commit 7072749f9), so a failed
  registration during interpreter shutdown unwinds the candidate instead
  of stranding it with no reaper; the batch site logs a warning, leaves
  its flag clear to retry, and relies on its capped overflow drain.
- **Splat path containment.** `_rel` in `buildsys/splat_config.py` resolves
  paths against the operator's base and refuses inputs outside it,
  including symlink escapes. `--apply` enables writes to the project.
- **`rebrew build check --objects` include probe.** The preflight
  refuses recognized make function expansions, recursive recipe forms and
  computed include names before starting the host query. It recognizes
  `include`, `-include` and `sinclude`, tracks cycles, and caps include
  traversal at depth 32. Use the probe only with trusted build files.
  See the [host build boundary](docs/THREAT_MODEL.md#project-tree--host-process).
- **No `PATH` lookup for native toolchain binaries.** Image-less
  (plugin/overlay) toolchains resolve vendored-only: `compiler/toolchain.py`
  `_resolve_binary` has no `shutil.which` fallback and rejects a binary name
  containing a path separator or NUL, so a hostile project cannot hijack the
  lookup by planting `cl` on `PATH`. The matcher ignores an ambient
  `REBREW_COMPILER_RUNNER` (`_compiler_cmd_parts` in
  `src/rebrew/matcher/compiler.py`, commit 111254918): the runner comes only
  from `[compiler] runner` via `msvc_env_from_config`, never from a forwarded
  process environment or its copy.
- **Strict JSON and integer parsing.** `json_print` (`src/rebrew/cli.py`)
  scrubs non-finite floats to `null` and lone surrogates to U+FFFD before encoding (`_json_safe` in `src/rebrew/cli.py`, commit 15ee3ffca) and passes `allow_nan=False` on tty and pipe paths as the backstop, so `NaN`/`Infinity` can neither emit non-strict JSON nor fail the whole report on one overflowed percent. `utils.parse_int_literal` reads `010` as decimal ten
  by default; `utils.parse_c_integer_literal` follows C and reads octal
  eight. Env decimal knobs use `parse_decimal_int` (refuses `0x`, underscore
  and non-ASCII spellings; commits e5166144d/0b593bf73). Float knobs use
  `parse_finite_float` (commit d0b96d4f4), which refuses `inf`/`nan`/
  underscore spellings and float spellings for integer knobs. Ops wire
  counts past float-exact 2**53 refuse rather than rounding
  (`_finite_count` in `src/rebrew/ops/http.py`, commit 905579f7b); the
  dashboard twin (`_finite_count` in `src/rebrew/coverage/dashboard.py`,
  commit 310e54c84) reads a corrupt per-route counter as 0 in
  `served_totals` instead of truncating `2.9` to an invented count or
  raising on `inf` mid-snapshot, and the client percent floor
  (`coverageText` in `src/rebrew/coverage/dashboard_app.mjs`) floors the
  raw double with a 1e-10 nudge so a hair-below-a-tenth share
  (`28.99999999996`) no longer reads as a false `29.0%`/`100.0%`.
  Operator numeric cuts refuse the same class at the CLI surface:
  `--min-score` (`src/rebrew/compare/similar.py`), `--min-confidence`
  (`src/rebrew/recommend.py`), and `--min-table-len`/`--max-pointer-stride`
  in dispatch mode (`src/rebrew/data/cli.py`, `src/rebrew/depgraph.py`)
  answer a non-finite or below-minimum value as a `kind="usage"` error in
  every mode instead of silently widening the result (commit cd3882de2);
  the library helpers stay total for corrupt in-memory values.
- **CSV formula cells neutralized.** Every cell of the CSV exports
  (`rebrew diff --format csv`, `rebrew export symbols --csv`) passes
  `csv_safe_cell` in `src/rebrew/utils.py` (commit 86871c118; moved there
  commit a906a2fef, callers in `src/rebrew/compare/diff.py` and
  `src/rebrew/symbol_addrs.py`): a leading `=`/`+`/`-`/`@` after any Unicode
  whitespace or format character (NBSP, BOM, zero-width space included,
  commit 5ce46391e; the skip set is now the explicit `_CSV_LEADING_SKIP`
  in `src/rebrew/utils.py`, commit 01ab01a64, whose `_csv_skips` test
  round-trips symbol names verbatim) is single-quote-prefixed, so a
  binary-derived name cannot open a spreadsheet formula when the analyst
  opens the export.
- **Character limits counted in NFC.** `within_char_limit` in
  `src/rebrew/utils.py` (commit 80289e681) counts the NFC form, so the NFC
  and NFD spellings of one text pass/fail a character limit (ops
  file/cflags/address-comment caps, metadata evidence/reason caps)
  identically; `fold_ident` applies the same discipline to identifiers.
  The catalog 4,096-character function-name cap counts the same way
  (commit 502048793, `function_name_problem` in
  `src/rebrew/catalog/models.py`), where a raw `len()` let the NFD
  spelling of a just-at-limit name read over-long. The two address-comment
  limit sites (`metadata/anchors.py`) take an ASCII `len` fast path and fall
  back to that NFC count for non-ASCII, so an NFD body at the NFC limit is
  not wrongly refused (commit ffcd4e1da).
- **Boundary casts and pointer width validated.** `_hash_str` in
  `src/rebrew/binary/fingerprints.py` (commit 96c45fb26) declines a backend
  hash that is not text or ASCII bytes instead of cast-manufacturing a
  `str`, and `find_dispatch_tables` in `src/rebrew/data/scan.py` resolves an
  explicit pointer width outside `_PTR_FMT` through the target rather than
  dividing/unpacking at that stride. Negative `--min-len` refuses at
  `require_non_negative` in `src/rebrew/binary/strings.py` /
  `src/rebrew/binary/analyze.py` (commit e2e7e73d7).
- **Data symbol extent sizes pointers by arch.** `data_symbol_size` in
  `src/rebrew/data/layout.py` (commit c1524ccfa) sizes pointer elements
  through `arch_pointer_size` (`src/rebrew/config/constants.py`, preset
  `x86_16`=2 / 32-bit arches=4 / 64-bit arches=8, unknown arch falls back to
  the x86_32 width) instead of a hard-coded 4-byte pointer, and refuses
  scalar widths on a non-32-bit ABI, so a mislabelled `x86_64` reference
  cannot invent a 4-byte pointer extent. The initializer writers still emit
  pointer initializers only for `x86_32` (`_POINTER_WIDTHS`).
- **Toolchain enum fields fail at construction.** `ToolchainSpec` /
  `ToolchainSource` `__post_init__` in `src/rebrew/compiler/toolchain_spec.py`
  rejects a typo'd `runtime`/`flags_style`/`arg_style`/`layout` or a `bits`
  outside 8/16/32/64 on every construction path, rather than silently taking
  the wrong flag axes or extractor (commit 66428e1b1).
- **Unpinned-epoch time-varying macros never hit the compile store.** With
  no pinned epoch, a unit source naming `__DATE__`/`__TIME__`/`__TIMESTAMP__`
  (expanded from the build clock/zone) gets a per-call key salt in
  `src/rebrew/compiler/cache.py` (`os.urandom(32)`, `_TIME_VARYING_RE`,
  commit 8dcf721a6), so later bytes never reuse first-compile bytes. Since
  commit 8bbf53312 the trigger also scans the reached-header closure (exact
  bytes parsed; a fallback or inconsistent closure counts as carrying) and
  forced includes (`_closure_carries_time_macros`), so a header-defined
  macro salts too.
- **Persisted STATUS is canonical.** Writers in
  `src/rebrew/metadata/functions.py` alias-fold/upper-case the value and
  require it in `KNOWN_STATUSES` (empty allowed) (commit 30aacd242), so none
  persists a spelling readers reject. `TrustedCoverage.bind`
  (`src/rebrew/workspace/status.py`, commit cdcf2dd99) canonicalizes worker
  verdicts the same way (`exact`/`NEAR_MATCH` bind as
  `EXACT`/`NEAR_MATCHING`), refuses bool `va`/`size`/`match_count`, and
  refuses a partial `STUB`/`NEAR_MATCHING` verdict claiming every byte.
- **Content-digest cache keys.** The verify-cache sidecar/memo and metadata
  document/member caches key on a SHA-256 content digest on every read, so an
  equal-size rewrite (even with a restored mtime on an aged file, which stat
  cannot detect) never serves pre-rewrite bytes/verdicts (`_content_hash` in
  `src/rebrew/verify/cache.py`, `_parsed_member` in
  `src/rebrew/metadata/files.py`, `store.digest()` beside the fingerprint in
  `src/rebrew/metadata/document.py` `cache_key`; a file changed mid-read is
  not memoized). Within 2 s of mtime, where coarse-timestamp filesystems let
  an equal-size rewrite share one stat tick, source/headers fingerprints
  revalidate by SHA-256 (`_is_racy`/`is_racy_stat` in
  `src/rebrew/verify/hash.py`/`utils.py`). Stat-keyed in-process memos
  without a content-hash fallback (`_obj_table` in
  `src/rebrew/data/layout.py`, `image_sha256` in
  `src/rebrew/buildsys/linked_exact.py`, `_source_sha` in
  `src/rebrew/matcher/solutions.py`) skip lookup and publish inside that
  window, so a same-tick rewrite is re-read. Exception since commit
  e85dec66f: `_source_body` in `src/rebrew/verify/hash.py` re-reads and
  checks the digest before serving a racy-window hit, replaces a changed
  body under the same key, and publishes nothing under a shareable stat
  identity; older files keep the stat fast path for fingerprint memos. Since
  commit 66c2a59e5 a SHA-256 digest joins the stat key inside the racy
  window for the coverage ETag (`_stat_key` in
  `src/rebrew/coverage/toml.py`), the verify sidecar key (`verify/cli.py`),
  and the import-table / catalog-loader / metadata-binding memos
  (`formats/import_table.py`, `catalog/loaders.py`, `metadata/bindings.py`),
  so a same-tick same-size rewrite misses instead of hitting wrongly. The
  reference-binary id (`binary_id` in `src/rebrew/verify/cache.py`) always
  carries the binary's SHA-256, re-hashed inside the racy window and
  stat-memoized after, so an unchanged reference keeps one id as it ages and
  a verify baseline saved right after checkout still gates `--compare`.
  The fast-dispatch cache (`_cache_doc_if_fresh` in `src/rebrew/app/main.py`,
  commit e7958cb27) judges freshness with the monotonic-anchored
  `is_racy_stat` in `src/rebrew/utils.py` rather than wall-clock age alone,
  so a forward NTP/manual step cannot age a fresh same-tick stamp past the
  window and certify it; a broken clock or a failing freshness check misses
  (fails closed). The compile cache is at schema 21
  (`CACHE_SCHEMA_VERSION` in `src/rebrew/compiler/cache.py`, commits
  5438365d9/5d147d921): entries written under the old keys, which did not
  separate cache keys by invocation dialect (`arg_style`), are retired and
  recompile on first use after upgrade.
- **Ops download client lifetime.** `download_file` closes its `httpx.Client`
  via a context manager.
- **Ops project-archive import.** `rebrew.import_archive` fetches through the
  hash-bounded, host-checked ops download path, then unpacks member by
  member under bounds (entry, unpacked-byte, tar-header and name caps; zip
  central-directory records counted before parsing; links/devices/FIFOs and
  absolute/`..`/duplicate members refused; `.rebrew` members skipped). Before
  replacing a workspace project it refuses configs that would run or reach
  something or keep metadata off TOML, requires exactly one in-archive
  target binary hashing to the request `sha256`, confines every target,
  applies the same settings/`raw_link` refusal to every nested
  `rebrew-project.toml` below the unpack root (commit 8e1603671), and
  captures the readset. See
  [`project_archive.py`](src/rebrew/project_archive.py) and
  `src/rebrew/ops/handlers_analysis.py`.
- **Toolchain 7z extraction.** `validate_7z_listing` in
  `src/rebrew/toolchain_cli/vendor.py` refuses absolute, `..`-escaping and
  symlink members from the listing before extraction.
- **MCP streaming cap, session echo, argv helper.** Streamed MCP tool replies
  (`src/rebrew/ghidra/client.py` `_read_body_capped` /
  `_post_mcp_tool_streamed`, commit e9ea99b38) stop at
  `MAX_MCP_RESPONSE_BYTES` plus one chunk (every `tools/call` streams; no
  buffered path exists). A server-supplied `Mcp-Session-Id` is echoed only if
  printable-ASCII `_valid_session_id` accepts it, else dropped
  (sessionless). `run_process_group` (`src/rebrew/utils.py`) refuses
  `shell=True`/`executable=` kwargs before spawning. Tar unpacking
  (`toolchain_cli/vendor.py` `safe_extract_tar`, `compiler/unshare.py`
  `_unpack`) refuses absolute/drive members and maps unreadable archives to
  `ToolchainError`/`UnshareError`. The manual tar extractors also refuse to
  write through a symlink an earlier member planted
  (`compiler/image_headers.py` `_extract_header_members`,
  `compiler/unshare.py` `_unpack` with its parent-resolves-inside check,
  commit ad969c34f). Coverage-guided harnesses for these
  parsers: `tests/fuzz_toolchain_tar.py`, `tests/fuzz_unshare_tar.py`,
  `tests/fuzz_image_headers.py` (compiler image-header extractor over
  arbitrary tar bytes, commit 3d44c9ae0),
  `tests/fuzz_vendor_manifest.py` (vendored-tree manifest loader
  `load_manifest` in `src/rebrew/library/vendor.py` over arbitrary
  `vendor.toml` bytes: `VendorError` only, accepted paths stay under the
  root with a duplicate-free NFC file inventory; seed corpus
  `tests/fixtures/vendor_manifest/`, commit 062e38acf),
  `tests/fuzz_recompile_discovery.py` (recompile discovery readers over
  remote features/compilers JSON: `RecompileError` only, closed feature
  set, admitted-only compiler ids; seed corpus
  `tests/fixtures/recompile/`, commit 062e38acf),
  `tests/fuzz_include_specs.py` (preprocessor `#include` scanner, commit
  a31cc6f41), `tests/fuzz_pdb_export.py` (PDB CodeView identity reader and C
  type mapper, commit 576b501c0), `tests/fuzz_c_ast.py`,
  `tests/fuzz_rich_header.py` (Rich-header decoder over the DOS stub),
  `tests/fuzz_pe_image.py`, `tests/fuzz_http_body.py` (HTTP reply charset
  decoder `decode_http_body`, commit a6317a076; seed corpus
  `tests/fixtures/http_body/`), `tests/fuzz_reply_schema.py` (ops
  reply-schema validator `reply_schema_error` in
  `src/rebrew/ops/replies.py`: malformed JSON, an unknown op name and
  too-deep nesting answer as a violation string, never an exception past
  the refusal path, commit 5e61876a8),
  `tests/fuzz_ne_segment_loader.py` (NE segment loader `load_ne_segment`
  in `src/rebrew/formats/ne_relocations.py`: documented `NeParseError`
  only; seed corpus `tests/fixtures/ne_segment_loader/`, commit 9d98c9ea7),
  `tests/fuzz_ne_binary_loader.py` (NE binary loader `load_ne_binary`
  + capstone sweep `enumerate_ne_functions` in
  `src/rebrew/formats/ne_loader.py`: documented `NeParseError` only;
  loader/sweep geometry re-checked on a second load; seed corpus
  `tests/fixtures/mini_ne.exe`, `tests/fixtures/ne_segment_loader/`),
  `tests/fuzz_source_encoding.py` (`detect_source_encoding` in
  `src/rebrew/utils.py`: returned name strict-decodes the exact input,
  BOM+legacy payload included; seed corpus
  `tests/fixtures/source_encoding/`, commit 9d98c9ea7),
  `tests/fuzz_binary_loader.py` (unified `load_binary` sniff-and-dispatch,
  commit c68c18757), `tests/fuzz_object_evidence.py` (COFF object-evidence
  selection `object_function` in `src/rebrew/object_evidence.py`: arbitrary
  `.obj` bytes raise only the documented `ValueError`; out-of-range
  function/literal section indices are refused as incomplete evidence,
  commit 683f4d348; seed corpus `tests/fixtures/object_evidence/`), `tests/fuzz_flirt_sig.py` (FLIRT `.sig`/`.pat`
  parser, commit dd4bd4b31), `tests/fuzz_metadata_sqlite.py` (isolated
  metadata SQLite reader, commit d8b7aa527),
  `tests/fuzz_pascal_syntax.py` (Delphi scanner + anchor binder, commit
  a0905a563), `tests/fuzz_resource.py` / `tests/fuzz_skills_frontmatter.py`
  (PE `.rsrc` extraction; SKILL.md frontmatter, commit dbade27a4), and
  `tests/fuzz_review_fixes.py` (review-fix tidy/patch proposals, commit
  d2f0ded1d), `tests/fuzz_checkpoint.py` (checkpoint child/evidence
  parsers in `src/rebrew/verify/checkpoint.py`: deeply-nested JSON/TOML
  fails `ValueError` only, never `RecursionError`; seed corpus
  `tests/fixtures/checkpoint/`, commit 890cc0a5a), and
  `tests/fuzz_llm_seed.py` (LLM provider response / seed extraction in
  `src/rebrew/matching/llm_seed.py`: hostile envelopes and streamed
  chunks yield the empty seed list, never an unhandled exception; seed
  corpus `tests/fixtures/llm_seed/`, commit 29c803046).
  `tests/fuzz_toolchain_detect.py`
  (whole-file toolchain detection `detect_toolchain` in
  `src/rebrew/toolchain_detect/__init__.py`: crafted headers keep the documented
  never-raises verdict and answer identically on re-detection, commit
  b0490d91b), and
  `tests/fuzz_checked_cflags.py` (caller-supplied cflags gate
  `checked_cflags` in `src/rebrew/ops/core.py`: only `OpsError` escapes,
  accepted output re-checks to itself within the NFC bound with plain
  tokens only; seed corpus `tests/fixtures/checked_cflags/`).
- **Ops idempotency reclaim.** An `Idempotency-Key` claim still held when the
  handler produces no reply is freed (`_abandon_idempotency` in
  `src/rebrew/ops/http.py`, commit 00f4048fa), so retries do not get
  `idempotency-key-in-progress` forever, and in-flight gate churn is
  bounded by the request's own monotonic deadline (commit 27faafc3e).
- **CI installer pins and stalls.** `tools/ci_apt_install.sh` resolves bare
  apt names through the `APT_PINS` noble pins (commit 10553b16d);
  `tools/ci_install_biome.sh`/`ci_install_bun.sh` refuse a dest not ending
  `/biome` resp. `/bun` before `rm -rf` and pass curl `--speed-time 30
  --speed-limit 10240` so a stalled mirror fails fast (commit ca4e673fd).
  Their per-dest install lock (and rust's) is `flock` where present, else the
  atomic `mkdir` directory lock with a 120 s wait, released through the
  `trap cleanup EXIT` path, so stock macOS/Git Bash hosts without `flock`
  serialize instead of refusing to install (commit e263b6d50).
- **Ops caller cflags gate.** `checked_cflags` in `src/rebrew/ops/core.py`
  refuses a bearer-supplied flag string that names a file, path or output,
  passes through to another program, or uses long `--` spellings,
  file-writing/inspection forms, plugin-arg forms or a bare `-`/`--`; only a
  normalized plain-token string is written. The MSVC arm is matched
  case-insensitively (`_CFLAGS_REFUSED` compiles `re.IGNORECASE`, commit
  e7f478494), so a case-variant such as `/fobuild.obj` is refused exactly
  as `/Fo` is (CL option names are case-insensitive; the POSIX arm
  (`_CFLAGS_REFUSED_POSIX`) stays case-sensitive). Since commit c9090638d
  the POSIX arm also refuses glued comma pass-through tails
  (`-Wa,`/`-Wp,`/`-Wl,` — gcc splits `-Wp,-MD,foo.d` on the comma inside
  one token; a tail without the comma, e.g. `-Wall`, stays allowed) and
  file-writing coverage/profile/dump/module options that name output in
  the token or its tail (`-ftest-coverage`/`--coverage`, `-fprofile-*`,
  `-fdump-*`, `-serialize-diagnostics<file>`, `-fmodule-file=`/
  `-fmodules-cache-path=`, `-fstack-usage`, `-cc1`/`-cc1as`).
- **Parser load failures are logged, not swallowed.** These warn instead of
  silently reporting a negative: `find_import_stub_slots`
  (`src/rebrew/formats/import_table.py`) when `load_binary` fails;
  `matching/round_trip.py` (via `_log()`) when a compiled `.obj` is
  unreadable or its COFF/ELF parse fails. Switch dispatch (`find_switches`
  in `src/rebrew/binary/switch.py`), VA source-resolution skips
  (`resolve_source_arg` in `src/rebrew/cli.py`), CRT linkage detection
  (`_detect_crt_linkage` in `src/rebrew/library/flirt.py`), and lint W016
  section-lookup disablement (`src/rebrew/lint/__init__.py`) warn rather than
  log at DEBUG (dropped by default), so a failed read no longer masquerades
  as an exhaustive negative (commit 593c3b38c). Unreadable binsync local
  defines (`_local_type_names` in `src/rebrew/binsync/importer.py`) and splat
  bindings (`_file_annotated_vas` in `src/rebrew/buildsys/splat_config.py`)
  warn and skip the file instead of reading as empty (commit 1457db455). The
  fallback COFF `parse is None` in `_extract_string_symbols` and
  `_extract_local_labels` still returns `{}` silently.
- **Ops rejection correlation.** `rebrew ops serve` parse errors
  (400/414/431/505) run under a server span (`_send_error_parsed` in
  `src/rebrew/ops/http.py`, commit fe073454f), so rejection lines carry a
  trace id instead of `trace_id=-` (mirroring the dashboard); a
  supervised-child 5xx refusal fails its span, and supervised cleanup/fault
  lines carry request and trace ids (`src/rebrew/ops/supervise.py`). The same
  surfacing covers BinSync local type-name collection and splat binding reads
  (unreadable files warn instead of vanishing) and layout generation:
  `layout_fingerprint` in `src/rebrew/binary/gate.py` raises `ValueError`
  naming the binary instead of returning an empty sentinel, so
  `check_layout_freshness` reports `match=False`/`unreadable`, never
  `unknown`, when a stored fingerprint exists but the reference binary cannot
  be fingerprinted.
- **Retained-log personal-data redaction.** `escape_log_text` in
  `src/rebrew/utils.py` runs `redact_log_personal_data` before bidi/control
  escaping: emails (and bare `user@host`) become `[redacted-email]` while
  decorated x86 symbols (`_WndProc@16`, `@f@8`, `?f@@YAHH@Z`) stay; URLs drop
  query, fragment and userinfo (scheme/host/path kept — incl. non-http(s)
  schemes, whose userinfo authority drops whole since commit 65f366dd8:
  `_redact_home_in_url` in `src/rebrew/utils.py` cuts `user[:pass]@` from
  any `scheme://…` token, URLs first so the email pass cannot split it;
  schemes are
  case-insensitive since commit d84700d8f — `_LOG_URL_RE` compiles
  `re.IGNORECASE`, so `HTTP://…`/`hTtPs://user:pass@…` strip the same);
  POSIX (`/home/<user>/…`, `/Users/…`, `~`) and Windows
  (`C:\Users\<user>\…`, UNC `\\server\share\home\<user>\…`) home
  paths lose the user-name component; the home segment matches
  case-insensitively (`C:\users\<user>\…`, `/HOME/<user>/…`), a prefixed
  absolute home (`/var/home/<user>/…`) loses its user segment too, and a
  `~/home/<user>/…` form takes the home arm — while a bare relative
  `home/<word>` (`docs/home/guide.md`) names a directory, not a person,
  and stays (commit 23e39d64b, `re.IGNORECASE` in `_LOG_HOME_PATH_RE`);
  a chained `a@b@evil` tail and a
  `user@[ipv6]` literal are replaced with the email, and `/users/<name>/`
  plus `/~<name>/` segments (with query/fragment) drop from any URL token,
  including non-http(s) ones (commit cb1f0e3c7). `retry_log_detail` and the LLM
  `sanitize_log_value` redact before cutting. Dashboard error responses
  redact at the envelope (`redact_log_personal_data` in `Dashboard._error`
  and `_Handler.send_error` in `src/rebrew/coverage/dashboard.py`, commit
  3f4395ccd), so a caller-supplied `target`/`status`/query name or a raw
  request-line quote carrying an email or home path is no longer reflected
  verbatim into a retained response body (`code` and unknown-target wording
  unchanged). Ops refusal text for remote
  callers is redacted too (`error_body`, `bounded`, `bounded_lines`,
  `without_host_paths` in `src/rebrew/ops/core.py`, commit 2eba2f1ad), so an
  exception naming the operator cannot pass through verbatim; Ghidra MCP span
  errors redact before export (`redact_log_personal_data` in
  `src/rebrew/ghidra/client.py`, commit 301fe54ae). Remote recompile reply
  text — answered detail, failed/successful compile `log` and
  `compiler_version`, artifact-refusal detail, and re-raised exception
  text — redacts the same way whether or not an API key is configured,
  before the key/Bearer replacement (`src/rebrew/compiler/recompile_client.py`,
  commit cb1f0e3c7).
- **Verdicts refused against unpersisted metadata.** `rebrew test` refuses to
  record a verdict when persisting the promoted `SIZE`, `CFLAGS`, or
  `TOOLCHAIN` fails (`error_exit` in `src/rebrew/verify/test.py`, commit
  9172996b5) instead of warning and promoting: a verdict measured under
  values the store never accepted would read `EXACT` while other tools
  resolve the unpersisted value. Batch-object cleanup failure logs at
  warning, not debug (`src/rebrew/verify/cli.py`, same commit), so leaked
  directories are visible before disk fills.
- **False PostgreSQL backups refused.** `backup_metadata_toml`,
  `backup_metadata_database`, and `verify_backup_bundle` (library backup and
  restore drill) refuse a project whose config selects PostgreSQL, naming
  `pg_dump` (`_refuse_pgsql_config` in `src/rebrew/metadata/sqlite.py`,
  commit b7d28ec8c): its documents live in the database, so a TOML bundle
  would never hold them and a green drill would restore files the restored
  config never reads.
- **Untrusted terminal names.** One-line table cells/verdicts render
  symbol/module/file/status names through `untrusted_ident` in
  `src/rebrew/utils.py` (markup escaped, invisible/control characters as
  `\xNN`, line breaks escaped so a name cannot fake an extra line; since
  commit 0d6e6683e also the binary-derived `cDefinition` on the MCP
  permanent-fail lines in `src/rebrew/ghidra/client.py` and the
  object-path/symbol detail in `src/rebrew/library/presence.py`); block
  text uses `untrusted_text`/`untrusted_literal`; the CLI logging root handler escapes every record the same way (`_RedactingFormatter` runs `escape_log_text` in `src/rebrew/cli.py`, commit 86871c118), including on the fast-dispatch path, where `_fast_write_error` in `src/rebrew/app/main.py` redacts message/hint via `redact_log_personal_data` before writing (commit b8f79ef41) rather than falling back to logging's bare `lastResort` handler (commit d612b39bc, `_fast_prepare_run`), so a warning interpolating a binary- or remote-derived name cannot forge a log line or drive the terminal. The `PERMANENT FAIL` definition/error lines in `src/rebrew/ghidra/client.py` and the library-presence header/detail lines in `src/rebrew/library/presence.py` also render binary-derived names through `untrusted_ident`/`untrusted_text` (commit 0d6e6683e); a new print site interpolating such a name raw is the recur shape to refuse in review.
- **Job-compile socket spelling at consumers.** `REBREW_JOB_COMPILE_SOCKET`
  must be exactly `/run/rebrew-job/owner.sock`, checked in `cfg effective`
  (`check_env_job_compile_socket` in `src/rebrew/config/env.py`) and by the
  compile consumers in `src/rebrew/compiler/compile.py`, so a misspelling
  cannot silently disable the recompile-key gate and fall back to TCP.
- **Ops non-UTF-8 disk names.** `dispatch` refuses as 500 a successful ops
  answer carrying a lone surrogate (a non-UTF-8 filename decoded
  `surrogateescape`; `_has_lone_surrogate` in `src/rebrew/ops/__init__.py`);
  `error_body` details replace each surrogate with U+FFFD before encoding
  (`src/rebrew/ops/core.py`); compiling-op refusals, including the transport
  engine-failure 500, keep their `remote_compile` totals
  (`_request_error_body` in `src/rebrew/ops/http.py`).
- **Dashboard unknown query parameters refused.** `/api/summary` and
  `/api/sections` declare only `target`
  (`_SUMMARY_QUERY_PARAMS`/`_SECTION_QUERY_PARAMS` in
  `src/rebrew/coverage/dashboard.py`, commit 20dbef74a): any other query
  name (including `limit`/`offset` on sections) answers 400
  `invalid_status`, like the paged list routes, instead of being silently
  ignored and answering the unfiltered page. On summary the 404 for an
  unknown target still wins. Non-target-scoped routes still ignore
  undeclared parameters.
- **Damaged BinSync sync baseline refused.** `load_sync_baseline` in
  `src/rebrew/binsync/state.py` (commit 4b2e4f111) raises `ValueError` on
  a sidecar with the wrong `format`, non-dict `records`/record values, an
  invalid definition extent, or deep nesting, instead of manufacturing a
  trusted baseline mid-sync; a missing sidecar or a foreign `binary_hash`
  still yields `{}` (discard). Fuzzed by `tests/fuzz_sync_baseline.py`
  (mirror `tests/test_property_sync_baseline.py`).
- **NFC source identity; surrogatepass name hashing.**
  `TrustedVerification.__post_init__` in `src/rebrew/workspace/status.py`
  NFC-folds `source` at ingestion (commit e01a727ef), and the
  status/report/bind consumers NFC-fold the on-disk relative name, so an
  NFD spelling from a decomposing volume still binds its NFC record
  instead of silently dropping the verdict; `sync_baseline_path` in
  `src/rebrew/binsync/state.py` and the fingerprint hashing in
  `src/rebrew/binary/fingerprints.py` encode with `surrogatepass`
  (commits e01a727ef/df68e7134), so a non-UTF-8 (surrogateescape) name
  hashes instead of crashing and valid text hashes identically;
  `fold_suffix`/`_str_folded_suffix` in `src/rebrew/source/discovery.py`
  NFC-then-casefold non-ASCII suffixes so extension matching holds across
  volumes.
- **Lone-surrogate JSON output.** `--json` stdout sanitizes lone surrogates
  to U+FFFD before encoding (`_json_safe` in `src/rebrew/cli.py`, commit
  60d7293c2): a non-UTF-8 filename decoded `surrogateescape` would otherwise
  emit `\udcXX` escapes that strict JSON consumers (`msgspec`, jq-class
  parsers) reject, breaking every consumer of that document. The same
  replacement guards verify-cache writes (`_json_safe_cache_text` in
  `src/rebrew/verify/cache.py`) and CMake `build check` JSON
  (`src/rebrew/buildsys/check.py`).
- **Append ledgers fsynced before the billed call.** The remote-compile
  ledger (`RemoteCompiles` in `src/rebrew/compiler/compile.py`, commit
  90d1bc9f5) terminates a torn tail, fsyncs each begin/record line before
  returning (so a power loss after the send cannot drop a billed call), and
  logs a refused fsync instead of failing a call already sent; the GA
  solutions log (`_append_durable` in `src/rebrew/matcher/solutions.py`)
  opens `O_NOFOLLOW` so a planted symlink cannot redirect the append outside
  the project, fsyncs the file, and fsyncs the parent directory on create;
  a replayed solution stamps `solved_at`/`ts` from the injected run `now`
  (`save_solution`/`save_solutions` `now=` in
  `src/rebrew/matcher/solutions.py`, threaded via `_now_instant` in
  `src/rebrew/matching/run.py`, commit 7b06f03e6) rather than a fresh
  wall-clock read, so the same seed writes byte-identical stamps.
- **DFM AnsiString charset and BOM-tolerant text reads.** Delphi 1 DFM
  `AnsiString` values decode as cp1252 with the five undefined bytes kept as
  their latin1 code points (lossless; `_decode_ansi`/`_encode_ansi` in
  `src/rebrew/formats/dfm.py`, commit 17fae066a) — only the `ansi=True`
  string arms use it, identifiers stay latin1. `read_toml_text` /
  `read_json_text` in `src/rebrew/utils.py` decode `utf-8-sig`, so a
  BOM-carrying source hashes identically to its BOM-less twin
  (`_read_disk_logic_hash` in `src/rebrew/verify/hash.py`).
- **HTTP reply charset decoding.** `decode_http_body` in
  `src/rebrew/utils.py` (commit a6317a076) decodes capped recompile/Ghidra-MCP
  reply bytes with BOM precedence over the declared `charset`, honours a
  charset only when it is ASCII-printable and a text encoding
  (`codecs.lookup(...)._is_text_encoding`), and falls back to UTF-8 with
  replacement for unknown, surrogate/control-bearing, bytes-to-bytes
  (`base64_codec`/`rot13`) or replacement-refusing (`idna`) names — a hostile
  `Content-Type` can neither transform the body nor raise past the caller.
- **Latency exemplars carry correlation ids only.** Dashboard `/api/health`
  + `/api/metrics` and ops `/health` + `/metrics` report the slowest measured
  request's `[trace_id, span_id]` (`latency_exemplar`, commit d423e330d;
  `served_totals`/`_metrics_text` in `src/rebrew/coverage/dashboard.py`,
  `metrics_snapshot` in `src/rebrew/ops/http.py`): the trace id is the
  caller's continued inbound `traceparent` when valid (version-00 hex,
  non-zero ids; `telemetry.py`), the span id is server-minted — no source,
  token or body crosses. Outbound recompile/ops-staging GETs and supervised
  children propagate the open span's `traceparent` the same way (commit
  d423e330d); the Ghidra MCP endpoint receives none. Dashboard `/api/health` also degrades (HTTP 503, body retained) while telemetry is currently losing spans (`telemetry.export_losing()` in `src/rebrew/telemetry.py`, commit 704b14ba2): spans dropped/failed since the collector last accepted a batch degrade the probe, lifetime totals alone do not; a loss is logged
  once per loss episode, not once per exporter lifetime, and a recovery
  logs the reconnect (commit 64e45ff5c, `_mark_losing`/`_mark_recovered`
  in `src/rebrew/telemetry.py`, `_losing_since` in `src/rebrew/cli.py`).
- **Backup carry for the include-closure sidecar.** Metadata bundles carry
  `.rebrew/include-closures.json`, validated by its self-check
  (`stamp\nchecksum\nbody`) at `_validate_extra` and restored `0600`
  (`_INCLUDE_CLOSURES_MODE`, commit 6cbb16418), plus in-tree
  `coverage-*.toml` exports and TOML-backend `.before-transfer` snapshots
  beside each store (`extra_durable_sources` in
  `src/rebrew/metadata/sqlite.py`); since commit 97d023db4 a pure-SQLite
  nested `metadata_dir` with no TOML tree is adopted by the same walk —
  any dir holding a carried `.rebrew` extra rides the bundle instead of
  being missed. Uncarried durable sources are named
  (`uncarried_backup_references`), not silently dropped; since commit
  15a81bac4 that includes an absolute/`..` `[project].output_dir` whose GA
  `ga_runs/` tree a bundle cannot carry (`_warn_uncarried_backup_references`
  at backup time; `rebrew doctor` labels it distinctly). Intake's stale-stub
  prune snapshots the functions store first (`_snapshot_functions_store` in
  `src/rebrew/intake.py`, commit bcb96cf28); non-SQLite snapshots go under
  `.rebrew/prune-snapshots/<store path>.before-prune` via
  `preserve_prune_snapshot` (commit 5ae761532) and ride bundles like SQLite
  `.before-prune` snapshots, so a prune mistake is restorable as under
  `orphans prune`; a retried prune against an unchanged store converges
  (`preserve_sqlite_before_prune` snapshots aside before comparing, commit
  53c832026), and the SQLite `.before-restore` sidecar is fsynced (file,
  then parent directory) before the live database is displaced (commit
  8480f9be5, `restore_metadata_database` in
  `src/rebrew/metadata/sqlite.py`). `--collect-pairs` corpora (.rebrew/*.jsonl) ride beside a nested `metadata_dir` as well as at the root (commit 88463a289, `extra_durable_sources` in `src/rebrew/metadata/sqlite.py`), and a backup/restore listing error propagates instead of reading as empty (commits d5570de25/f1f90c28b). An absolute `--output` outside the tree remains the
  operator's separate copy — but its naming record
  (`.rebrew/coverage-exports.json`) now rides in every bundle, so the
  uncarried warning survives restore (commit 12cb2b233,
  `extra_durable_sources`/`_validate_extra` in
  `src/rebrew/metadata/sqlite.py`; a malformed record is carried opaque
  with a warning, never refusing the backup). A SQLite bundle likewise
  carries stray on-disk managed TOML stores beside the database
  (`_stray_toml_stores`, commit 113bb884d) — ignored while SQLite is
  selected, they are the bytes a later TOML switch would read. Bundle staging fsyncs before rename;
  preserved-copy rotation is bounded at 1024 slots (commit 57f66e065).
- **Latency, coverage-percent, and token-estimate guards.** Ops and dashboard
  latency aggregation turns a non-finite/negative clock step into 0.0
  (`OpsServer.record_request` in `src/rebrew/ops/http.py`, `log_request` in
  `src/rebrew/coverage/dashboard.py`); catalog `coveragePercent` is floored,
  not rounded (`floor_pct` in `src/rebrew/catalog/grid.py` /
  `src/rebrew/utils.py`); the LLM prompt token estimate ceils
  (`_request_token_ceiling` in `src/rebrew/matching/llm_seed.py`), reserving
  a partial token.
- **Coverage identity is lossless and NFC-pinned.** The portable-snapshot
  ETag (`_coverage_etag` in `src/rebrew/coverage/dashboard.py`, commit
  4f99d400d) hashes sorted snapshot names and stat tuples
  (`mtime_ns`/`size`/`ino`/`ctime_ns`), NFC-normalized and encoded with
  `surrogateescape`, so an undecodable filename byte hashes instead of
  crashing and NFC/NFD spellings of one name share a tag. A listing failure other than a missing directory, or a matched file that cannot be stat'ed, raises `CoverageTomlError` instead of hashing as empty / vanishing from the tag (commit f1f90c28b), so a conditional request cannot revalidate 304 against a stale body. A retained-coverage
  `verification_id` (`canonical_verification_records` in
  `src/rebrew/coverage/input_contract.py`, same commit) must be NFC, so an
  NFD spelling cannot mint a second digest.
- **Batch objects collected by declared extension.** Batch and precompile
  collection (`compile_batch_objs`/`precompile_batch` in
  `src/rebrew/compiler/compile.py`, commit 4c2072c4d) uses the spec's
  declared `obj_ext` (mingw `.obj`, sdcc `.rel`) instead of guessing `.o` for
  every posix-style spec, which silently dropped all those batches' objects.
  A spec without the field keeps the arg-style default used by test doubles.
- **Layout fingerprint fails closed.** `layout_fingerprint` in
  `src/rebrew/binary/gate.py` raises `ValueError` when the reference binary
  or its PE layout cannot be read (no empty sentinel); `check_layout_freshness`
  reports a present-but-unreadable stored fingerprint, or one whose reference
  binary can no longer be fingerprinted, as `unreadable`/`match=False`. Only
  an absent fingerprint file is `unknown` (fresh) (commit 1457db455). The
  layout-package writer (`gen_layout.py`) catches that `ValueError`, warns,
  and omits the fingerprint file rather than aborting or silently losing
  freshness.
- **Restored GA log stays appendable.** A restored `ga_runs.jsonl` is written
  `0644` (`restore_ga_runs` in `src/rebrew/matcher/solutions.py`; bundle
  restore via `_extra_mode`/`_GA_RUNS_MODE` in
  `src/rebrew/metadata/sqlite.py`, commit 79cf2898c) because recording
  appends in place; a `0444` restore made every later run fail with
  `PermissionError`.
- **Dir-index cache read under its lock.** `_folded_children` in
  `src/rebrew/compiler/cache.py` reads `_DIR_INDEX` under `_DIR_INDEX_LOCK`
  (commit 0002ff1e4), the lock writers pop/insert/evict under; an unlocked
  read racing a dict resize on a free-threaded interpreter crashed the
  include walk.
- **Pinned locale and prefix map on remaining build targets.** The
  `cli-contract`, `platforms`, `sbom`, and `sdist-check` Makefile targets and
  the CI `platforms` job pin `TZ=UTC LC_ALL=C PYTHONHASHSEED=0
  BUILD_PATH_PREFIX_MAP=$(CURDIR)=.` and unset ambient `PYTHONPATH`/`GIT_*`
  (commit bda662835), so help/clispec/SBOM bytes do not depend on the
  caller's locale or checkout path.
- **Ops knob ceilings at cfg, CLI and object construction.**
  `REBREW_OPS_CONCURRENCY` / `REBREW_OPS_MAX_JOBS` /
  `REBREW_WORKER_MAX_JOBS` refuse above 1024 (`MAX_OPS_CONCURRENCY` in
  `src/rebrew/config/constants.py`); `REBREW_OPS_MAX_DOWNLOAD` refuses above
  16 GiB (`MAX_OPS_DOWNLOAD_BYTES`). Enforced by `check_env_ops_positive_int`
  in `src/rebrew/config/env.py` (reported by `rebrew cfg effective`), Typer
  `max=` on `--concurrency`/`--max-jobs`/`--max-download` in
  `src/rebrew/ops/__init__.py`, `worker_jobs_limit` in
  `src/rebrew/config/project.py`, and the worker config post-init check in
  `src/rebrew/ops/core.py` (non-int/bool/out-of-range refused as
  `OpsError`), so a mistyped huge value cannot become a semaphore count,
  thread-pool size or disk-fill budget past the cap (commit a0397440d).
- **GA score saturation.** `Score.total` (`src/rebrew/matcher/core.py`)
  saturates huge-int overflow to plus/minus `sys.float_info.max`;
  `GACheckpoint.from_dict` saturates a hand-edited NaN/inf/huge `best_score`
  (a NaN best reads as unbeatable, so `best.c` never updates);
  `_compute_fitness` (`src/rebrew/matching/ga.py`) saturates a corrupt cached
  fitness and the `total + excess` sum. Memo/checkpoint fitness stays
  finite, so strict JSON (`json_print` `allow_nan=False`) still emits (commit
  c1aed8e08). Similarity scoring follows suit (commit 6de2289d7):
  `_weighted_score` (`src/rebrew/compare/similar.py`) reads a fractional
  `size` as unknown instead of truncating and clamps a non-finite cosine to
  `0.0` (else `[0,1]`); `_similarity_mean` (`src/rebrew/status/collect.py`)
  reads a huge-int entry as unmeasured instead of raising.
- **`python-flirt` wheel partition.** The FLIRT binding has no PyPI release.
  Its one direct-URL logical pin in `pyproject.toml` is spelled once per
  artifact with a `#sha256=` fragment matching `uv.lock` (prebuilt cp315
  wheels for linux x86_64/aarch64, macOS arm64, win_amd64, plus the sdist as
  fallback) under mutually exclusive, exhaustive environment markers, so
  exactly one artifact is active per environment and a qualified host never
  builds the Rust sdist (commit 5f423b3ac; gate
  `test_flirt_direct_urls_cover_each_environment_exactly_once` in
  `tests/test_packaging.py`). A zero-hit partition would drop the binding
  with only a warning from `src/rebrew/library/flirt.py`, so the partition is
  asserted, not assumed.
- **Windows host env anchors, case-folded generated names, grapheme-safe
  tails, declared-charset JSON.** `native_compiler_env` also keeps the
  case-folded `SystemRoot`/`USERPROFILE`/`LOCALAPPDATA`/`APPDATA`/`ComSpec`/
  `PATHEXT` set on a Windows host only (commit ff255863d; `INCLUDE` and
  secrets stay dropped everywhere), and a supervised ops child keeps the
  Windows home/cache anchors alongside `HOME`. `filename_component`
  suffixes a short digest to mixed-case names so `Foo`/`FOO` no longer
  collide as one file on a case-insensitive volume. `tail_text`
  (`src/rebrew/utils.py`) drops a partial grapheme cluster at a diagnostic
  tail's head, and HTTP JSON replies honour the declared charset through
  `decode_http_body` (`_CappedReply.parsed_json`, decomp.me replies) instead
  of raw-UTF sniffing (commit 35d984368). Environ rewrites are serialized
  by `process_env_locked` so a clear+repopulate scrub cannot tear a
  peer's snapshot (commit 0322c6315); per-key lock registries are
  refcount-bounded (commit 44062cb30). The dist comparator and `verify-dist`
  zlib probe drop ambient steering (commit 031593945); the sdist prunes the
  dev trees (commit 22ecdcd1b).

- **Post-sync hardening (2026-12-13, commits since bc2022e45).**
  `REBREW_RUNNER` now refuses path spellings (`tools/wine`, `tools\wibo`)
  and bare typos (`wien`) at check time (`_check_pe_runner` in
  `src/rebrew/config/env.py`, commit 5495a2e33) instead of extracting a
  basename; bare spellings still normalize (`WINE`, `wine.exe`).
  `rebrew toolchain build` passes `--pull=false` on every local-chain build
  (commit 84d16e2ff), so a missing/stale local `rebrew/` base fails rather
  than being fetched under the tag. Discovered `link.txt` templates refuse
  brace fields other than `{out}`/`{options}` before `str.format`
  (`link_command_template` in `src/rebrew/utils.py`, commit 5ab306566).
  BinSync git guard probes fail closed when the config listing or
  attributes resolution never ran (`_program_settings` in
  `src/rebrew/binsync/git.py`, commit 53667e96b); replica listing failures
  mark the replica pending and log (`_mark_pending` in
  `src/rebrew/metadata/replication.py`). Delphi targets align to
  `delphi-1.0` with whole-program verdicts (commit bb14091e3). Shared lazy
  state is lock-guarded under free-threading (commit 972875b83); eager
  `--version`/`-V` keeps priority over a bare `--target` swallow (commit
  199d8d1af). `metadata backup` warns when retention would accumulate
  without bound, and `coverage export --output` off-tree warns of an
  uncarried export (commit 5d0959803). Dashboard page dead-ends
  (`/index.html`, `/favicon.ico`) serve the shell with a way back instead of
  the raw-JSON `not_found` envelope (`_PAGE_ALIASES` in
  `src/rebrew/coverage/dashboard.py`, commit 427139295).
- **Post-sync hardening (2026-12-13, commits since 93e5ab784).**
  Over-capacity refusal writes on both HTTP servers are time-bounded
  (`_send_over_capacity` in `src/rebrew/coverage/dashboard.py` and
  `_refuse_connection` in `src/rebrew/ops/http.py` set a socket timeout
  before `sendall`, commit 496f6acf6), so a peer that never reads cannot
  freeze the accept thread. A present `REBREW_LLM_MODEL` wins over the
  TOML pin and a present-but-empty `REBREW_LLM_ENDPOINT` disables a stale
  config in `llm_config`/`_resolve_model` (`src/rebrew/matching/llm_seed.py`,
  commit 2f6e8c1d0). Scratch-cleanup failures warn at WARNING instead of
  vanishing (`remove_sandbox_tree` in `src/rebrew/compiler/dosbox.py`,
  commit 27e7f8449), and an eager `--version` answers without importing
  Typer (`_render_version_fast` in `src/rebrew/app/main.py`, commit
  7af8c42e5). CI's gated step count rises to thirteen with dispatch-schema
  freshness (`make gen-dispatch-schema-check`, commit 33b05ae32).
  `tests/fuzz_checked_cflags.py` (commit 4c8ccba49) fuzzes the caller-supplied
  cflags gate described above; see
  [the threat model](docs/THREAT_MODEL.md#9-review-ledger).
- **Post-sync hardening (2026-12-13, commits since 8dd4aff7e).**
  A present `REBREW_LLM_ENDPOINT`/`REBREW_LLM_MODEL` wins over `[llm]` TOML
  (empty disables/clears; commit 3b8d1311f, `load_config` in
  `src/rebrew/config/project.py`, `llm_config` in
  `src/rebrew/matching/llm_seed.py`); `NO_COLOR=0`/`false`/`no`/`off` is
  reported by `rebrew cfg effective` (`check_env_no_color` in
  `src/rebrew/config/env.py`, same commit) because presence alone disables
  color, and `cfg effective` now names every configured knob present, not
  only `REBREW_*` (`env_vars_present` in `src/rebrew/binary/cfg.py`).
  Dashboard `/api/summary` and `/api/sections` refuse unknown query names
  with 400 `invalid_status` (`_SUMMARY_QUERY_PARAMS`/`_SECTION_QUERY_PARAMS`
  in `src/rebrew/coverage/dashboard.py`, commit 20dbef74a). A damaged sync
  baseline (deep nesting, bool/negative struct sizes) is refused on load
  (`load_sync_baseline` in `src/rebrew/binsync/state.py`, commit 4b2e4f111;
  `tests/fuzz_sync_baseline.py`). Source identities are NFC-normalized at
  binding so an NFD on-disk spelling still binds the NFC record (commit
  e01a727ef), and non-UTF-8 names hash via `surrogatepass` instead of
  crashing (commits df68e7134/e01a727ef). Post-sync CI uv runs pass
  `--offline` (commit d9da9e35a); see
  [the threat model](docs/THREAT_MODEL.md#9-review-ledger).
- **Post-sync hardening (2026-12-12).** Toolchain pin lookup
  (`live_commit_sha` in `src/rebrew/toolchain_cli/updates.py`, commit
  767f07673) segment-validates and quotes owner/repo/branch (branch keeps
  its slashes) so a manifest-sourced ref cannot carry `GH_TOKEN` to another
  `api.github.com` endpoint. Dashboard wire encodings add `deflate` last
  behind zstd/br/gzip and still raise on an unknown encoding
  (`precompress` in `src/rebrew/compression.py`, commit 78777697f); the
  static shell/app/views/favicon/OG assets now carry precompressed
  `deflate` blobs too, so a deflate-only client gets compressed bytes
  instead of the raw shell (commit da1216e0e). The vendored-tree manifest
  loader answers `VendorError` on unparseable/undecodable TOML and stores
  its `files` inventory NFC-normalized like its other paths, so an NFD
  spelling cannot stay distinct from the name walked off disk
  (`load_manifest` in `src/rebrew/library/vendor.py`, commit 062e38acf).
  A failed
  `parse-c-structure` push is retried only when `_struct_retry_safe` in
  `src/rebrew/ghidra/client.py` proves it may not have landed; ambiguous
  transport loss stays failed for the operator (commit 0336ed12d). Doctor
  names a source tree no backup carries even with a fresh receipt (commit
  c6c8d760e). Cased device stems stay distinct (`con.foo`/`CON`/`com1.txt`
  gain a trailing `_`, commit 606e46d28), and the trusted-coverage snapshot
  reloads its config from disk (commit e16b65861). Lifecycle cleanup no
  longer skips on early return at four sites (commit a7e36b7e7), and
  non-ASCII/surrogate paths round-trip instead of crashing (commit
  e8286b366). See the dated ledger in
  [`THREAT_MODEL.md`](docs/THREAT_MODEL.md) §9.
- **Post-sync hardening (2026-12-13, commits since a229a4095).**
  Unknown query parameters on `/api/summary` and `/api/sections` answer
  400 `invalid_status` (`_SUMMARY_QUERY_PARAMS`/`_SECTION_QUERY_PARAMS`
  in `src/rebrew/coverage/dashboard.py`, commit 20dbef74a). Damaged
  BinSync sync baselines are refused on load (`load_sync_baseline` in
  `src/rebrew/binsync/state.py`, commit 4b2e4f111). Source identities
  NFC-fold at ingestion and non-UTF-8 names hash via `surrogatepass`
  (commits e01a727ef/df68e7134). Binary-derived names are escaped at the
  Ghidra `PERMANENT FAIL` and library-presence sinks (commit 0d6e6683e).
  Fast-dispatch freshness uses the monotonic-anchored `is_racy_stat`
  so a wall-clock step cannot certify a fresh stamp (commit e7958cb27);
  sweep candidate compiles honour the replay clock without forwarding
  it (commit 99572b96e). The dispatch schema digest is refreshed and
  declares the `data_list` envelope and `link-map+archive` evidence
  (commit 1dc8954df); the compile cache is at schema 21, retiring
  pre-`arg_style` entries (commits 5438365d9/5d147d921); post-sync CI
  `uv run` steps pass `--offline` (commit d9da9e35a). See the dated
  ledger in [`THREAT_MODEL.md`](docs/THREAT_MODEL.md) §9.
- **Post-sync hardening (2026-12-13, commits since 42e4e5d90).**
  Loopback classification is one shared pair (`is_loopback_host` in
  `src/rebrew/config/env.py`, `is_loopback_bind_host` in
  `src/rebrew/utils.py`, commit da6508391): ASCII-only, case/trailing-dot
  folded, subdomain and non-ASCII/confusable spellings refused
  fail-closed, any loopback IP literal accepted — the gates for LLM and
  recompile key transport, project-endpoint trust, plain-http OTLP,
  `REBREW_JOBS_ADDR`, PostgreSQL DSN locality and dashboard
  `coverage_source` disclosure can no longer drift apart on spelling.
  `validate_7z_listing` refuses ambiguous listings (control-char names,
  a second `Attributes` line, bare continuation lines) in the same
  commit. Dash-led argv values are guarded at their sinks (commit
  f4e68b34c): the rizin `-c` join admits only `aaa`/`aa`/`aap`
  (`_RIZIN_CMDS` in `src/rebrew/binary/discover.py`), BinSync
  branch/ref operands ride `--end-of-options`, and ghidra-cli
  `--program`/`--project` ride the `--opt=value` form.
  `docker_build`'s `pull=` policy is keyword-required (commit
  42eb9f8a0). Linker symbol tokens are quote-bounded and fuzzed
  (`tests/fuzz_gen_stubs.py`, `tests/fuzz_symbol_addrs.py`, commit
  d23336547). Dated evidence in
  [`THREAT_MODEL.md`](docs/THREAT_MODEL.md) §9.
- **Post-sync hardening (2026-12-13, commits since ddc4aaeed).**
  Non-http(s) URL userinfo is dropped whole from retained logs
  (`ssh://alice@host/…`, `ftp://user:pass@host/…` no longer keep the
  user/password verbatim; URLs redact before the email pass, and
  OTLP resource attributes redact via `redact_log_personal_data`,
  commit 65f366dd8, `src/rebrew/utils.py`/`src/rebrew/telemetry.py`).
  The KVM probe requires a readable character device, so a regular
  file at `/dev/kvm` never reaches `--device` (commit 6c55900c7).
  Routing precedes the encoding refusal on both HTTP servers
  (commit 6d639b3bd): an unknown path still answers 404 and page
  aliases / metrics-without-totals keep their routed outcome instead
  of a 406. Library-archive inspection is fuzzed
  (`tests/fuzz_lib_inspect.py`, commit 8b7109a4d). Metadata backups
  now carry stray TOML stores beside a SQLite database, and the
  off-tree coverage-export record rides bundles so `doctor` keeps
  naming uncarried exports after restore (commits
  113bb884d/12cb2b233). Text boundaries tolerate non-UTF-8 and BOMs
  (commit b8bce6ee4: `surrogateescape` link.txt reads,
  `errors="replace"` compile ledgers, `utf-8-sig` checkpoint
  exceptions). Metadata names fold by the path parser's case rules
  (`_is_src_dir`/`_is_functions_store`, commit 6c55900c7).
  See the dated ledger in [`THREAT_MODEL.md`](docs/THREAT_MODEL.md) §9.
- **Post-sync hardening (2026-12-13, commits since 6d639b3bd).**
  Restored junit records are capped and DTD-refused before parse
  (commit 3b8e747e8: `_parse_junit` in `tools/coverage_shards.py`
  reads at most 64 MiB + 1 and refuses a DTD/entity declaration;
  the inline twin in .github/workflows/ci.yml does the same, so a
  huge or entity-bearing artifact record cannot balloon the
  coverage gate DOM to gigabytes). Ops per-op metrics series are
  bound at the recording choke point (commit d256bd4e0,
  record_request in src/rebrew/ops/http.py folds any label
  outside the served ops plus probes to /unknown, so direct callers
  cannot mint unbounded Prometheus series). Wibo release metadata
  is fuzzed (commit 96830fefd, tests/fuzz_wibo_metadata.py:
  arbitrary api.github.com bytes surface only as WiboError,
  tag/asset/digest shape-checked before any fetch). Link-map
  parses are memoized by stat fingerprint with racy-window reparse
  (commit 02b5a931b, cached_parse_link_map in
  src/rebrew/data/ownership.py); library match probes bucket by
  head bytes (commit 0758098f2, src/rebrew/library/match.py).
  A broken racy-stat clock now fails closed on the fast-dispatch
  CMake path (commit 3c0c6a041, _cmake_stat_tuple in
  src/rebrew/app/main.py), and failed extern parses warn at
  WARNING instead of vanishing at DEBUG (src/rebrew/data/annotate.py).
- **Post-sync hardening (2026-12-13, commits since 1161968d1).**
  Stale-scratch sweep ignores implausibly-future mtimes as corrupt
  evidence instead of letting one far-future stamp pin a sandbox
  forever (commit 0ef3c75f1, `_newest_mtime` in
  `src/rebrew/compiler/temp_dirs.py`). A relative
  `REBREW_TOOLCHAINS_DIR` raises `ConfigError` at use time and a
  relative `KUNA_SPECS` is dropped with a one-time warning
  (commit 82af7695f). Telemetry export loss logs once per loss
  episode, not once per exporter lifetime, and recovers loudly
  (commit 64e45ff5c). A supervised ops call with no caller deadline
  is bounded at 3720 s (commit 01e2623e8, `CHILD_CALL_CEILING_SECONDS`
  in `src/rebrew/ops/supervise.py`). Dash-led source names are
  refused at the rewrite gate and `./`-prefixed at self-invocation
  (commit f55c6c9dc). Globbed CMake host paths case-fold the
  extension (commit f72c6514b). The SQLite `.before-restore`
  sidecar is fsynced before the live database is displaced
  (commit 8480f9be5), repeated prune snapshots converge
  (commit 53c832026), trimmed-side benchmark verdicts read
  inconclusive (commit 6714b1c95, `compare_verdict` in
  `tools/bench_hotpaths.py`), and the shipped-asset gate plus
  `promo/encode.sh` refuse decoder-skipped shapes (commit
  8062ab6a8). Since that sync: supervised-child log records redact
  personal data at capture before pickling to the worker, not only at
  the worker formatter (commit e7ac4d846, `_Records.emit` in
  `src/rebrew/ops/supervise.py`); the shared library-match bucket memo
  publishes under a lock so concurrent ops probes cannot receive a
  peer's buckets (commit f93958c53, `_LAST_BUCKETS_LOCK` in
  `src/rebrew/library/match.py`); and the config fingerprint is routed
  through metadata storage (commit b65aae542,
  `metadata_fingerprint` re-exported by
  `src/rebrew/metadata/storage.py`).
- **Post-sync hardening (2026-12-13, commits since afe59ae7e).**
  Pasted-command hints force-quote cmd metacharacters on Windows
  (commit 9f6b343a7, `shell_quote` in `src/rebrew/utils.py`):
  a value carrying `& | < > ^` is force-quoted after `list2cmdline`,
  so a binary- or config-derived path copied into cmd cannot split
  into a second command; `%VAR%` expansion inside double quotes
  stays unquotable. The include-closure walk shares header reads
  only behind a before/after stat pair and re-reads on any change,
  never memoizing a failed read (commit b6cb7ab22, `read_cache` in
  `src/rebrew/compiler/cache.py` `scan_include_closure`);
  backup-bundle verification streams digests with a size pre-check
  instead of loading members whole (commit b6cb7ab22, `_file_digests`
  in `src/rebrew/metadata/sqlite.py`). The status/todo/cross-import
  CLIs moved from `__init__.py` into `cli.py` modules (commit
  0b6c04828); the `contained_path` writes they drive now live in
  `src/rebrew/cross_import/importer.py`. A non-Linux CI leg now
  names the pinned-Rust cache/report/install skips instead of
  reading green as installed (commit 5fc6bdbed, `SKIPPED-rust` in
  `.github/workflows/ci.yml`), and the benchmark harness refuses
  int stand-ins for bool labels (commit e56d7df33,
  `tools/bench_hotpaths.py`). See `docs/THREAT_MODEL.md` section 9.
- **Post-sync hardening (2026-12-13, commits since f18d9520f).** Ops
  auth refusals are counted on the bearer-gated routes (commit 2d535436e,
  `auth_failures`/`auth_throttled` in `src/rebrew/ops/http.py`); a
  just-returned Delphi sandbox is held against peer sweeps in-process
  (commit c50c99aee, `_RETURNED_SANDBOXES` in
  `src/rebrew/compiler/delphi16.py`); digest joins over non-UTF-8 names
  encode safely instead of raising (commit fd9b28009, `_utf8_len` refuse
  in `src/rebrew/binary/pdb_export.py`, encoding-safe joins in
  `src/rebrew/coverage/project.py`); a metadata rehome rerun converges
  via the `moved_from` stamp instead of double-moving (commit 2c859469b,
  `src/rebrew/source/rehome.py`); the dispatch schema declares the CRT
  candidate `source_ref` (commits b2fda82db/830daf9b8, digest restamped
  commit ae2498b14, `DISPATCH_SCHEMA_SHA256` in `src/rebrew/ops/core.py`).
  See `docs/THREAT_MODEL.md` section 9.
- **Post-sync hardening (2026-12-13, commits since 7e1823a63).** The
  dispatch schema digest is restamped for the `angr`/`m2c` decompiler
  backends (commit c0f74167f, `DISPATCH_SCHEMA_SHA256` in
  `src/rebrew/ops/core.py`; `DECOMPILER_BACKENDS` derives from
  `PACKAGED_BACKEND_MAP` in `src/rebrew/decompiler.py`, availability
  still answers `not-installed`); glued comma pass-through and
  file-writing coverage/profile/dump/module cflags are refused
  (commit c9090638d, `_CFLAGS_REFUSED_POSIX` in
  `src/rebrew/ops/core.py`); named containers are killed on
  `SIGTERM`/`SIGHUP` as well as `SIGINT`/timeout (commit 41d38337a,
  `kill_container` in `src/rebrew/compiler/toolchain.py`,
  `src/rebrew/buildsys/cmake_tc.py`,
  `src/rebrew/toolchain_cli/smoke.py`); dashboard counters read corrupt
  values as 0 and percents floor the raw double (commit 310e54c84,
  `_finite_count` in `src/rebrew/coverage/dashboard.py`,
  `coverageText` in `src/rebrew/coverage/dashboard_app.mjs`), and
  dashboard error responses redact personal data at the envelope
  (commit 3f4395ccd, `redact_log_personal_data` in `Dashboard._error` /
  `_Handler.send_error`); publishing a fresh include closure no longer
  re-probes it with a second full listing per TU (commit d59c9683f,
  `_CALL_DIR_WATCH`/`_dir_watch_changed` in
  `src/rebrew/compiler/cache.py` — memo/disk hits still fully validated
  by `_include_closure_valid` before reuse); a pure-SQLite nested
  `metadata_dir` with no TOML tree rides backups (commit 97d023db4,
  `extra_durable_sources` in `src/rebrew/metadata/sqlite.py`); and the
  warm-session channel closes on an interrupt inside teardown
  (commit d11cfb4de, `src/rebrew/compiler/unshare.py`). See
  `docs/THREAT_MODEL.md` section 9.
