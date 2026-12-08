# Security Policy

## Supported versions

Rebrew is **Beta** (`Development Status :: 4 - Beta` in
[`pyproject.toml`](pyproject.toml)). Security fixes land on the default
branch (`main`) and its next release. The repository has no LTS track or
backport guarantee for older tags.

## Reporting a vulnerability

Email the package author listed in [`pyproject.toml`](pyproject.toml):

**Marcel W. Wysocki**: `maci.stgn@gmail.com`

Include reproduction details: affected command or module path, Rebrew version
or commit, and any required local project or dependency. Do not report unfixed
vulnerabilities in public GitHub issues.

This repository does not define an SLA, bug bounty, or encrypted-reporting
channel. Acknowledgement and fix timing depend on maintainer availability.

## Security model (summary)

Rebrew runs locally and processes project code, native binaries, and compiler
and decompiler inputs. Its Python CLI provides two HTTP listeners, plus a
local Unix-socket control listener for the opt-in warm-sessions build path
(`rebrew build warm-sessions`, unshare backend only): any process that can
reach that socket can request runs in pooled warm sandboxes — socket
reachability is the only gate, with no token or peer check (the socket is
pinned owner-only at bind, `chmod(0o600)` in `serve_sessions`, so other
local users cannot reach it even if its directory is widened) (see the
[warm-sessions boundary](docs/THREAT_MODEL.md#2-trust-boundaries-and-data-flow)).
`rebrew ops serve` gates operations, health, and metrics with a bearer token (≥32 bytes, ≥8 distinct characters and no control/bidi characters — a repeated low-variety value is refused at startup by the single owner `check_env_ops_token` in [`config/env.py`](src/rebrew/config/env.py), also reported by `rebrew cfg effective` before bind, commit 863e56b6a; per-peer throttling answers 429 `auth-throttled` after 5 failures inside 60 s from one peer ([`ops/http.py`](src/rebrew/ops/http.py) `_auth_throttled`, [`ops/__init__.py`](src/rebrew/ops/__init__.py) `serve`). The bearer check runs before any 404/405 routing answer, so an unauthenticated request learns nothing about which paths exist.
The coverage dashboard defaults to loopback and serves coverage to reachable
clients that pass the Host check. The separate experimental `rebrew-jobs`
service binds only to loopback. Its job routes require a bearer token and
its liveness routes are public within that boundary.
See the [threat model](docs/THREAT_MODEL.md#1-attack-surface-inventory)
for listeners, trusted inputs, and mitigations.

Use trusted backup and restore paths. A TOML restore replaces the live project
configuration and can change metadata and service settings for later runs.
Restore checks file digests against the bundle's manifest and preserves the
old store as `.before-restore`; since commit bc5f2dc07 those displaced
database copies ride every later bundle (`_BEFORE_RESTORE_GLOB` in
`src/rebrew/metadata/sqlite.py`), so the only copy of restore-replaced rows
is not the one file a backup used to exclude. `rebrew metadata backup` on a
PostgreSQL-backed project refuses rather than exiting 0 over a TOML/SQLite
tree-scan guess (commit b7d28ec8c), and a drill of such a bundle refuses
instead of passing. The recovery guide lists which files the bundle
covers and what to back up separately. For PostgreSQL, use the database's
backup tools. See [backup and restore](docs/METADATA.md#backup-and-restore).

The ops `rebrew.import_archive` operation unpacks an uploaded tar/zip
project archive member-by-member under entry, byte, header, and name
bounds, writes regular files and directories only, refuses links,
devices, FIFOs, absolute or `..` names, and damaged zip directories or truncated/forged tar/zip records,
does not write `.rebrew` engine-state members, and refuses an imported
config that sets compiler `command`/`runner`/`execution_backend`/
`recompile_url`, a non-TOML metadata backend, or `raw_link`. Nothing
from the archive runs. See [the threat model](docs/THREAT_MODEL.md#backend-to-ops-worker-project-archive-rebrewimport_archive).

Operators control these trust boundaries.

- **Inputs and tools.** Rebrew trusts project source, configured HTTP services, release
  and toolchain-media downloads, container images, Wine prefix and compiler
  profile settings, skill overlays, and installed Python entry-point plugins.
  `KUNA_SPECS` selects the language definitions parsed by native `kuna`.
- **Imports.** `rebrew binsync pull` may fetch and import state. `validate_remote`
  in `binsync/git.py` rejects spaces, control characters, `..`, a leading `-` or
  `+`, and command transports such as `ext::` and `fd::`. `peer_refs` in
  `binsync/repo.py` validates its `remote` the same way before building
  `refs/remotes/<remote>/…` patterns.
  `rebrew source import-splat` previews the foreign config and symbols by default.
  `--apply` writes metadata, source markers, and library headers.
  Commits rebrew makes in a BinSync state repo are pinned to
  `rebrew <rebrew@binsync.local>` (`_COMMIT_IDENTITY_OVERRIDES` in
  `binsync/git.py`), so the operator's global Git name/email is not
  published to peers; `binsync init` likewise always writes that
  repo-local identity. Historical authors in `log` output are unchanged.
- **Scratch directories.** `sweep_stale_temp_dirs` removes directories whose
  names match registered scratch prefixes under the cache base selected by
  `XDG_CACHE_HOME`. Project sweeps in `.rebrew/climb` and `.rebrew/qualsweep`
  derive a confined prefix from the function's symbol. Eligibility uses
  the newest subtree mtime, a 24-hour age threshold (`STALE_TEMP_DIR_AGE_S` in
  `src/rebrew/compiler/temp_dirs.py`), and a clock-step tolerance of half the
  threshold (floored at 1 hour, capped at 12 hours — 36 hours at the default,
  commit cb56c9ec3); a future newest mtime is never swept.
- **Headless X displays.** Rebrew starts Xvfb with a private
  MIT-MAGIC-COOKIE-1 file (0600, owned by this user), scrubbing
  secret-bearing variables (names ending `_API_KEY`/`_SECRET`/`_TOKEN`,
  plus `GH_TOKEN`/`GITHUB_TOKEN`) from the spawned server's environment.
  It discovers candidate servers through `/proc/*/cmdline`. It refuses to
  adopt a server whose cmdline carries no `-auth`, requires any adopted
  cookie to be that server's own `-auth` file (owner-private, mode 0600 on
  POSIX), and does not verify access by opening an X connection, so treat
  an adopted display as unauthenticated on a multi-user host.

The CI workflows run fork PR checks on `pull_request`, set
`permissions: contents: read`, use `persist-credentials: false`, and pin
third-party Actions by commit SHA. In `ci.yml`, `secrets.GITHUB_TOKEN`
is never workflow-wide: it reaches the Resembl clone steps through
the composite action's `github-token` input, the test job's
previous-run lookup (`GH_TOKEN` env on that step only) and its
first-party `actions/download-artifact` restore (`github-token`
input, with a per-job `actions: read` grant in `test:`); pytest,
ruff and mypy never see it (commit 155c17890, `.github/workflows/ci.yml`).
No workflow interpolates an attacker-controlled `${{ }}` value (such as a
fork branch name) inside a `run:` script: the timings lookup passes
branch/run-id/repo/workflow via `env:` (`HEAD_BRANCH`/`CURRENT_RUN_ID`/
`GH_REPO`/`WORKFLOW_NAME`) and binds the run id with `gh api --argjson`,
the coverage-skip echo passes matrix Python the same way
(`MATRIX_PYTHON_VERSION`), and the lookup installs its `jq` explicitly
(`tools/ci_apt_install.sh jq`; commit d956f86fb) rather than taken from
the runner image. In `toolchain-sync.yml`, it also reaches the nightly
`check-updates` step, which reports pin drift without applying changes;
a versionless (digit-free) release tag is classified as a moving source
to re-download and re-hash, not static (`is_moving_release_url` in
`src/rebrew/toolchain_cli/updates.py`, commit 2cf560f83).

The `package` job alone adds `attestations: write` and `id-token: write`.
Its `actions/attest-build-provenance` steps record SLSA build provenance
for the wheel, sdist, the SBOM (`dist/rebrew.cdx.json`), and the
buildinfo (`dist/rebrew.buildinfo`) under the workflow's
Sigstore identity, and they run **before** the `actions/upload-artifact`
step that publishes `rebrew-dist-<sha>` (commit 339b8a010, asserted in
`tests/test_ci_pins.py` `test_package_job_attests_before_upload`), so a
failed attestation cannot leave an unsigned artifact behind for a later
step to fetch. Every artifact-path uv call (`Makefile` `build` /
`sdist-check` / `smoke-wheel`: `uv build`, `uv run --no-project`,
`uv venv`, `uv python find`) passes `--managed-python --offline` and
buildinfo records `python-managed=true` (commit ab45c2fbd), so a system
CPython reporting the same version string with a different zlib cannot
silently change the attested bytes; a direct `uv build` outside `make`
is outside that pin. The build backend itself is pinned to the
`.python-version` interpreter (`[build-system] requires-python`,
commit 09b53b5a6), so a build never silently resolves a different
interpreter than the package declares. The job runs only when the lint, test,
platforms, pre-commit, and cli-contract jobs pass (`needs:` in
`ci.yml`). A maintainer attaches the verified files to a GitHub
release by hand. The attestation identifies what CI built. Distribution
uses GitHub Releases. See the [release procedure](CONTRIBUTING.md#cut-a-release).

## Claims this policy does **not** make

- `rebrew coverage serve` defaults to loopback. The read-only HTTP routes
  accept any client that reaches them and passes the Host allow-list.
  The 64-connection cap applies before the server reads `Host`. The
  dashboard has no rate limit. `GET /api/health` counts readable targets,
  reports `degraded` with `failures` when some live targets fail, and
  includes a per-route `per_route` latency/error block. `GET /api/metrics`
  exposes the same totals as Prometheus `rebrew_dashboard_*` text,
  unauthenticated on the same Host gate (commit 54bec8500, `_metrics_text`
  in `src/rebrew/coverage/dashboard.py`).
  The response includes the absolute `coverage_source` path for the
  literal `--host` values `127.0.0.1`, `localhost` and `::1`. This is a
  string check in `expose_paths`, so `localhost` still exposes the path
  if it resolves off-box.
- Treat local container toolchain images and CMake project inputs as
  trusted. `docker_hardening_args()` sets `--network=none`,
  `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit=256`,
  `--memory=2g` and `--cpus=2`. Compile and CMake bridge runs add
  `--pull=never`. Compile-only runs always add `--pull=never` (`pull` keyword dropped); build/pull stays explicit.
  The containerd shims always add `--pull=never`.
  A profile that requests KVM passes `--device /dev/kvm` when available.
  Experimental `edera` and `sbx` select their shim with `--runtime`
  and use `offline-vm-seccomp.json`. `sbx` also sets `--snapshotter=erofs`.
  Other container backends can select a registered `REBREW_OCI_RUNTIME`.
  The helper leaves `--read-only` unset so Wine can write under
  `/opt/wineprefix` and `$HOME`. Ordinary compiles omit `--user`, run
  as the image's default user, and can read the full project
  root through a read-only mount. The CMake bridge mounts the project
  root and Wine prefix read-write. See [container controls](docs/THREAT_MODEL.md#5-mitigations-mapping).
- No claim that "docker-only" covers toolchains registered by an entry point
  or a `REBREW_TOOLCHAIN_OVERLAY_DIR` TOML file: a spec without `image` runs
  its `binary` on the host, passing only `PATH`, `HOME`, `TMPDIR`,
  `TEMP`, and `TMP` from the environment; `LC_ALL=C` and `TZ=UTC0` are
  pinned always, and a configured build epoch adds `SOURCE_DATE_EPOCH`
  (`native_compiler_env` in `src/rebrew/compiler/toolchain.py`).
- No claim that optional wibo / toolchain-media downloads are attested beyond
  the in-code host allow-list and hash checks described in
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). Wibo asset bytes are
  allow-listed, redirect-checked per hop, and checked against the release
  `digest`; the release-metadata GET that supplies that digest is pinned to
  `api.github.com` per hop (`wibo.py` `_trusted_wibo_metadata_url` /
  `_read_release_metadata`, which uses `follow_redirects=False`). None of that
  is content attestation: the digest is whatever the current GitHub release
  publishes. Wibo does not consume `GH_TOKEN`/`GITHUB_TOKEN`
  (those tokens are used only by toolchain pin-check/update HTTP to GitHub).
- No claim that dependency CVEs are absent; pin rationale lives in
  `pyproject.toml` comments and the changelog. In particular, diskcache's
  open pickle advisory is mitigated for packaged backends by `NoPickleDisk`,
  not by claiming the upstream advisory is fixed.
- The host DOSBox library helpers (`rebrew.compiler.msvc16`, `tc16`
  and `delphi16` via `rebrew.compiler.dosbox`) sit outside the
  image-backed CLI compile path; `msvc16`/`tc16` refuse flags carrying
  DOS command separators (`&|<>^%"`) or controls that would otherwise
  run as autoexec batch commands (commit 8c12e81c3). PDB reads on the shipped path use host
  `llvm-pdbutil` (`rebrew.binary.pdb_info` / `rebrew.toolchain_detect`).
- No claim that every shipped CLI command stays inside a container.
  `rebrew build calibrate-bss` executes the link command read from the project's
  `build/CMakeFiles/*/link.txt` and its `--compile-cmd` on the host,
  `rebrew build sweep-link-flags` executes that same `link.txt` command on the host,
  `rebrew build symbol-stubs --build-cmd` executes an operator-supplied build command on the host,
  `rebrew build check --objects` runs host `make -q -f <build.make>` in the
  build directory, and analysis helpers run host rizin/r2, kuna, objconv,
  llvm-pdbutil, diec, objdump, and nasm against target binaries. Linked-exe GA
  (`matching/ga.py` `compile_source` / `matcher/compiler.py` `build_candidate`)
  runs that host compiler only when the profile has no docker image; a
  profile whose spec has an image raises instead of starting host wine.
  `rebrew doctor` smoke-runs host wine or wibo plus `CL.EXE` only on that
  same image-less path (`check_compiler`); a docker-backed profile returns
  before the smoke. Treat a project tree from an untrusted source as able
  to run code on the host through the paths that do execute.
  Query mode still evaluates makefiles. The preflight rejects recognized
  executing forms and computed include names. Use `--objects` only with trusted
  build files. See the [host build boundary](docs/THREAT_MODEL.md#project-tree--host-process).
- No claim that reading a project's build files stays inside the project
  directory, except the cmake bridge's `@rsp` rewrite. That rewrite reads
  response files on the host and stages the copy in a temporary directory
  inside the read-write project root, but each `@` path must resolve to a
  regular file inside the project (`rebrew-project.toml` root): an absolute
  or `..` path outside it, a symlink (even to an in-project target), a
  directory, device or fifo, or a file over 8 MiB (`_MAX_RESPONSE_BYTES`)
  is refused before it is copied (`src/rebrew/buildsys/cmake_tc.py`
  `_response_source` / `_rewrite_response_files`, called from `_docker_run`
  and `_unshare_run`). The bound is the project root, not a narrower build
  directory, so a regular file already inside the tree can still be read
  and rewritten into that staging directory.
- No claim that the warm-sessions control socket is authenticated:
  `rebrew build warm-sessions` (`serve_sessions` in
  `src/rebrew/compiler/unshare.py`) binds an `AF_UNIX` socket under a
  per-run temp directory and exports its path to the wrapped command as
  `REBREW_UNSHARE_SESSIONS`, scrubbing every `REBREW_OPS_*` name from the
  wrapped command's environment first so a warm-sessions server started
  inside the ops worker does not hand the operator bearer token to a
  command that compiles untrusted source. Any local process that can reach the socket
  can submit runs (admitted image, mounts, env, argv, timeout) that the
  server executes in namespace-confined warm sandboxes as its own user;
  `_decode_request` bounds the request shape and `_accept` caps answer
  threads at 64 (`_SESSION_MAX_CONNECTIONS`) and the request
  receive is timeout-bounded (`_SESSION_RECEIVE_TIMEOUT_S` = 30 s in
  `compiler/unshare.py`) and the bound socket is pinned owner-only
  (`chmod(0o600)` at bind in `serve_sessions`); the wrapped command
  runs in its own session (`start_new_session`, commit 3445e451b) so
  interrupt/timeout teardown — and, since commit 67c6b6625, a successful
  wrapped-command exit (15 s grace, then SIGKILL of the still-live group
  before pool teardown) — kills its whole process group instead of
  orphaning grandchildren that pin the pool's pipes, but there is no token,
  peer-credential check, or per-request audit log for an
  accepted request (`_answer` now logs only a non-`UnshareError` fault as
  `warm session request failed` with traceback, without peer/image/argv
  attribution). Safe
  on a single-user host; on a multi-user host treat socket reachability
  as compile authority. See the
  [warm-sessions threats](docs/THREAT_MODEL.md#4-threats-per-boundary-stride-concrete).
- Metadata `file` checks depend on the consumer. `validate_identity_file`
  rejects absolute paths, drive spellings, and `..` components on write
  and in both compiled-source binders. `rebrew lint` W034 reports those
  invalid spellings. Retained identity paths additionally refuse invisible
  format characters and lone surrogates where they are written as portable
  paths (`portable_path_parts` in `src/rebrew/utils.py`, commit 25c3bbeb5)
  and coverage-input target identities refuse NFD spellings and lone
  surrogates (`canonical_coverage_input` in
  `src/rebrew/coverage/input_contract.py`, same commit); target names
  refuse invisible format characters and lone surrogates
  (`validate_target_name` in `src/rebrew/config/schema.py`, same commit).
  `validate_identity_file` itself does not check invisibles.
  `contained_path` resolves selected sources under `source_roots`, using the project root as the outer boundary. That
  allows project-internal paths and shared source paths recorded relative
  to `reversed_dir`. Verify-cache refresh separately checks the resolved
  path against `reversed_dir`. See the [metadata path inventory](docs/THREAT_MODEL.md#project-tree--host-process)
  for the checked consumers and the limits of each check.
- No claim that an imported project archive is trusted beyond the
  unpack and config refusals above: its installed `rebrew-project.toml`
  (minus the forbidden compiler keys) and in-tree paths govern later
  ops on that project. The archive is delivered by filestore key or
  presigned URL like any other ops binary input, under the same bearer
  token and workspace confinement.
- `REBREW_RUNNER` selects only among `wine`, `wibo`, and `zine`
  (`PE_RUNNERS` in `src/rebrew/config/env.py`); any other value is
  refused. A Windows-spelled or vendored spelling (`wine.exe`,
  `tools\wibo`) still names the same runner (`pe_runner_name` in the same
  module normalizes separators, case and a trailing `.exe`), so it cannot
  silently stop being recognised as a PE loader. For an image-backed
  toolchain it is passed into the container and into cache identity, not
  executed on the host. The
  separate `[compiler] runner` project setting names the host runner
  for image-less compiles, as above.
- Neither the dashboard nor the ops worker records a client/peer
  address in its retained logs (commit 220a03009): the dashboard
  per-request access line (`log_message` in
  `src/rebrew/coverage/dashboard.py`) and the ops refusal/error lines
  (`_refuse_connection`, `handle_error`, `_check_host` in
  `src/rebrew/ops/http.py`) carry the request id, the escaped `Host`
  where one was refused, and a traceback, but no peer address. Neither
  server retains the request query or an unknown path either: the
  dashboard reduces its stored line to `METHOD` + a known route (else
  `/unknown`) at `_stamp_request`, and ops logs the bounded `_route()`
  label (known op/`/health`/`/metrics`, else `/unknown`, commits
  f03416986/7071f636b) — so a `?q=` search name, a caller-supplied or
  unknown path segment, or a query value is not kept in either log.
  The dashboard's more specific Host-refusal, over-capacity, and
  unhandled-error lines follow the same rule.
- BinSync overlay checks source, signature, and comment targets. Prototype
  imports update the signature through the AST and apply the importer's
  source-tree check. `load_artifact` and `load_many` in `binsync/serial.py`
  raise `ValueError` for unreadable or unparseable state. A missing file
  returns `None` or `[]`.
- `container_backend` in `src/rebrew/utils.py` validates
  `REBREW_CONTAINER_RUNTIME` with `_CONTAINER_RUNTIME_RE`, and project
  load calls it (commit 2debf249c, `container_backend` from `load_config`
  in `src/rebrew/config/project.py`), so a bad runtime fails at config
  load / `rebrew cfg effective` with `ConfigError` instead of escaping
  as a traceback mid-build
  (`^[a-zA-Z0-9_\-\./\\:]+$`). Accepted bare names are `docker`, `podman`,
  `nerdctl`, `edera` and `sbx`. `container_runtime` maps the last two
  to `nerdctl`. Executable paths must be absolute, using POSIX or Windows
  syntax. The path identifies the program to spawn, so select it from a
  trusted location. The separate `REBREW_OCI_RUNTIME` setting names a
  runtime registered with the frontend. `load_config` also validates a
  non-empty `REBREW_CONTAINER_RUNTIME` at load (except the `unshare`
  spelling, commit 2debf249c), so a typo fails there, not at first spawn;
  a present-but-empty `REBREW_LLM_ENDPOINT` disables the LLM for one run
  instead of falling back to the project TOML endpoint.
- No claim that the project tree cannot redirect outbound traffic. A
  project's `[compiler] recompile_url` applies unless `REBREW_RECOMPILE_URL`
  is set, and its `[llm] endpoint` overrides `REBREW_LLM_ENDPOINT`, so a
  cloned project chooses where the function **source** is sent
  (`recompile_url` in `src/rebrew/compiler/compile.py`, `llm_config` in
  `src/rebrew/matching/llm_seed.py`), with one operator override: a
  present-but-blank `REBREW_LLM_ENDPOINT` disables LLM seeding for the
  run even when the TOML names an endpoint (commit 2debf249c,
  `src/rebrew/config/project.py`), and the `cfg effective` knob validator
  accepts the blank value (`_llm_endpoint` in `src/rebrew/config/env.py`). The one thing the project cannot take is the
  operator's **environment** key: `llm_config` refuses to send
  `REBREW_LLM_API_KEY` to a non-loopback `[llm].endpoint` unless
  `REBREW_LLM_ALLOW_PROJECT_ENDPOINT=1` is set
  (`_project_endpoint_allowed` in `src/rebrew/matching/llm_seed.py`). That gate reads
  the key's provenance, so a key committed in the project TOML still travels
  to that project's own endpoint. The recompile side is gated the same
  way: `_check_recompile_key_destination` in `src/rebrew/compiler/compile.py`
  refuses to send env `REBREW_RECOMPILE_API_KEY` to a project-supplied
  `[compiler] recompile_url` unless the host is loopback, the in-cluster
  host, or `REBREW_RECOMPILE_ALLOW_PROJECT_ENDPOINT=1` is set (strictly
  parsed; job-socket compiles are exempt and never forward the key).
  Source still follows the project URL when no env key is set. The key goes to
  the configured service and its same-origin artifact endpoint. It requires
  HTTPS or the explicitly configured in-cluster HTTP host. Direct compile
  calls generate a fresh idempotency key. Eligible retries within the call
  reuse it after an ambiguous outcome. Managed jobs persist their own
  attempt keys for recovery. See [remote compile](docs/TOOLCHAIN.md#compile-backends)
  and the [Relumea jobs service](https://github.com/relumea/rebrew-jobs/blob/main/README.md).
- No claim that a recompile endpoint only receives the source. The object it
  returns is written to the compile workdir and parsed for that run (LIEF's
  COFF parser, or host `objconv` on an OMF profile). It is not published into
  the compile cache: the service response has no image id, so a later run
  compiles again instead of replaying those bytes (`_cache_key_for` in
  `src/rebrew/compiler/compile.py`). Replies are read through a cap
  while streaming (`_read_capped` in
  `src/rebrew/compiler/recompile_client.py`, over
  `read_capped_body` in `src/rebrew/utils.py`): the compile reply is
  capped at 16 MiB (`_MAX_COMPILE_REPLY_BYTES`), the artifact at
  32 MiB (`_MAX_ARTIFACT_BYTES`), and the features/compilers
  discovery replies at their smaller caps, so a hostile or oversized
  body is refused without being held whole in memory; a client
  without a streaming `stream` method has already buffered its body,
  and only then is the buffered length checked; `read_capped_body`
  closes the response on every exit path, including an over-limit
  exit, so the connection is returned instead of pinned. The compile
  cache `size_limit` still bounds locally compiled objects only, and that
  limit is project-supplied: the 500 MiB default (`_DEFAULT_SIZE_LIMIT` in
  `src/rebrew/compiler/cache.py`) is replaced by `[cache] size_limit_mib` from
  `rebrew-project.toml` with no upper clamp (`cache_size_limit` in
  `src/rebrew/config/project.py`).
- `rebrew export decompme` uploads only with explicit consent: `--publish`
  is the non-interactive confirmation, otherwise `confirm_abort` requires
  a terminal (or refuses) before any byte leaves for the public service
  (`--publish` / `confirm_abort` in `src/rebrew/decompme.py`). A `--dry-run`
  uploads nothing and makes no network call.
- No claim that a decomp.me upload is revocable, or that it leaves the host
  over TLS. `POST /api/scratch` has no
  idempotency key and mints a public scratch, whose slug and `claim_token`
  exist only in the reply. A read timeout or dropped connection can thus
  hide a create the service already committed, leaving the uploaded function
  source, ASM, and context in a public scratch that neither the analyst nor
  `rebrew` can claim or delete. `rebrew export decompme` does not re-POST after a
  post-send transport failure (classifier `never_sent` in
  `src/rebrew/utils.py`, applied in `src/rebrew/decompme.py`), so a single run does not mint a second orphan,
  but a hand-run retry still does, and the existing orphan is not discoverable
  from the CLI. `validate_http_url` admits plain `http` to any host, so a
  non-TLS `--api` sends the function source, its object, and the returned
  `claim_token` in cleartext. The client refuses any 3xx on both the
  create and status/poll paths (`decomp.me redirected the scratch (HTTP …)`
  in `src/rebrew/decompme.py`) instead of following a redirect off-host.
- No claim that a decomp.me or other outbound URL is pinned in transport.
  The wibo asset and metadata fetches, the toolchain media download, and the
  `GH_TOKEN`-bearing GitHub commit lookup pass `trust_env=False`, so their
  httpx calls ignore `HTTPS_PROXY`, `SSL_CERT_FILE`, and
  `REQUESTS_CA_BUNDLE`. The recompile, decomp.me, MCP, LLM and
  OTLP clients also use `trust_env=False`. The OTLP exporter calls
  `httpx.post` in `src/rebrew/telemetry.py`. See the
  [HTTP client inventory](docs/THREAT_MODEL.md#1-attack-surface-inventory)
  for their implementations. Ops `download_file` additionally follows
  the worker's IP-pinning policy below.

  `REBREW_OTLP_ENDPOINT` is operator environment configuration.
  `telemetry.configure` **refuses** plain `http://` to a non-loopback host
  (commit 066b0f54c, `src/rebrew/telemetry.py`): the endpoint must be `https`,
  or `http` to `localhost`/`127.0.0.1`/`::1`; hosts other than those must use
  `https`, and a non-loopback `http` endpoint raises `ValueError` at
  `configure()` (called by `configure_from_env` in the CLI, ops serve, and
  dashboard serve paths, which refuse at startup). Loopback `http` stays
  allowed for a local dev collector. The `cfg effective` knob check
  (`_otlp_endpoint` in `src/rebrew/config/env.py`) shape-checks the URL
  only (`validate_http_url`), so a plaintext remote endpoint is refused at
  use, not at config time. Spans sent over `https` still carry trace and
  span IDs, operation names and status codes to that collector; they
  exclude source and credentials.

  The wibo asset is limited to 64 MiB (`_MAX_WIBO_DOWNLOAD_BYTES`).
  The release digest must contain 64 hexadecimal digits and is lowercased
  before the asset GET. Release metadata JSON is limited to 1 MiB
  (`_MAX_WIBO_METADATA_BYTES`). GitHub commit lookups request
  `application/vnd.github.sha`, cap replies at 1 MiB (`MAX_LIVE_SHA_BYTES`)
  and require 40 lowercase hexadecimal digits. Wibo asset and metadata
  downloads and commit lookups use `read_capped_body` to check the declared
  length and enforce the limit while streaming. `download_pinned_url`
  counts bytes while writing toolchain media to disk under the 2 GiB
  `MAX_PINNED_DOWNLOAD_BYTES` limit. MCP (Ghidra) tool replies are likewise capped at 1 MiB (`MAX_MCP_RESPONSE_BYTES` in `src/rebrew/ghidra/client.py`): the tool-call path reads streaming (`_post_mcp_tool_streamed` / `_read_body_capped`, declared length refused before any read, commit e9ea99b38) and a server-supplied `Mcp-Session-Id` is echoed only when it is printable ASCII (`_valid_session_id`, same commit), so an oversized body or a CR/LF-bearing session id from a compromised endpoint cannot pin memory or inject headers. The shared `run_process_group` helper refuses `shell=True` / `executable=` popen kwargs (same commit, `src/rebrew/utils.py`), keeping tool subprocesses argv-only.
- The ops worker's `download_file` requires HTTPS and a host and rejects
  nonempty userinfo. By default, `check_download_host` checks every
  resolved address is public unicast (`_is_public_unicast`: `is_global`
  and not multicast/unspecified) and, via `_embedded_ipv4_is_global`
  (`src/rebrew/ops/staging.py`), the IPv4 embedded in IPv4-mapped,
  NAT64 (`64:ff9b::/96`) and IPv4-compatible (`::/96`) addresses, and the
  IPv4 embedded in 6to4 (`2002::/16`) and Teredo (`2001:0000::/32`)
  literals. Redirects are followed only hop-by-hop with each `Location`
  host re-resolved and re-checked the same way before the next fetch.
  It refuses resolution errors and pins the validated
  IP for the fetch while retaining the original `Host` header and TLS
  server name. The request waits up to 10 seconds (`DNS_TIMEOUT_SECONDS`).
  A timed-out resolver can continue in the background: the staging
  path retains at most 32 outstanding resolvers (`DNS_RESOLUTION_LIMIT`),
  and the wildcard-bind Host allow-list resolvers in `ops/http.py`
  (`allowed_hosts_for`) and `coverage/dashboard.py`
  (`_local_interface_ips`) are each capped at 4 outstanding
  (`_DNS_SLOTS`); once a cap is hit, further resolutions are skipped
  and fall back to loopback aliases with a logged warning, so a hung
  `getaddrinfo` cannot accumulate unbounded daemon threads.
  Only the worker's environment can opt in to private downloads using
  `REBREW_OPS_ALLOW_PRIVATE_DOWNLOAD`, for example
  `REBREW_OPS_ALLOW_PRIVATE_DOWNLOAD=1`. `parse_env_bool` accepts
  `1`/`true`/`yes`/`on` and `0`/`false`/`no`/`off`, and startup
  validation rejects typos with `ConfigError`. The HTTP client uses
  `trust_env=False` and applies operator-provided `SSL_CERT_FILE` or
  `SSL_CERT_DIR` explicitly through `verify=`; both knobs are
  validated at startup/`cfg effective` to name an existing file /
  directory (`check_env_ssl_cert_file` / `check_env_ssl_cert_dir` in
  `src/rebrew/config/env.py`), so a dangling CA path is refused early
  instead of surfacing as an opaque TLS failure.

## Hardened behavior

These are checked behaviors, not guarantees beyond their stated scope.

- **Config dump credential redaction.** `rebrew cfg show`/`cfg set` print `***` for credential-named keys incl. `[metadata.pgsql] dsn` (`_SECRET_KEY_SUFFIXES`/`_is_secret_key`/`_redact_secrets` in `src/rebrew/binary/cfg.py`, commit b00a4f6b1), so a DB password in the DSN authority cannot reach terminal/CI logs via a config dump.
- **PostgreSQL schema validation.** `PgsqlStore._present` checks the exact
  columns, primary key, and the CHECK constraints (`_PATH_CHECK` on
  `path`, including the trailing `/.` and `/..` segments the v4 form
  missed, `revision > 0`, `schema_version = 1`; the upgrade restores
  missing `revision`/`schema_version` defaults (`SET DEFAULT 1`, commit
  2ba35b679)). It caches successful
  checks per connection and revalidates on a fresh connection. An advisory
  lock serializes first-use DDL; an upgrade adds any missing
  `revision > 0` / `schema_version = 1` CHECK `NOT VALID` and validates
  it in the same transaction (a violating row rolls the upgrade back).
  Queries have a 30-second statement timeout and diagnostics are redacted.
  The `(project, path text_pattern_ops)` prefix index is likewise rebuilt
  when the catalog shows it missing, invalid, or over the wrong
  columns/opclasses (`_ensure_prefix_index` in
  `src/rebrew/metadata/pgsql.py`), instead of trusting `IF NOT EXISTS` to
  repair a same-name index. The `(project, (right(path, N)))` path-tail
  expression indexes (`_TAIL_INDEXES` for N in 17/18/22, commit 5fcfe8002)
  are rebuilt on the same terms: `_index_row_ok` pins the `project,`
  column and `text_ops,` opclass lists and the `(project, (right(path, N)))`
  definition shape, so a same-name index on `path` alone, on the expression
  alone, or with the wrong opclass is dropped and recreated rather than
  trusted (commit bcc254e73). They back `provisioned_documents_named` /
  `named_documents_token`, so a pgsql-backed project's library lookups
  memoize instead of re-walking the tree per lookup.
- **Config load fails on stringy booleans and typo enums (8bb6dba2b).** `as_bool` (`src/rebrew/config/schema.py`), the `link.tsaware` check and `lint_enum` (`src/rebrew/config/project.py`) raise `ConfigError` at load instead of warning and running with the flag/rule silently off; an unquoted numeric `linker_version` likewise fails loud rather than warn-and-drop.
- **Truncating casts on stored sizes refused (7e89ee975).** Bare `int()` truncated a float `size` and raised `OverflowError` on `inf` past the `TypeError`/`ValueError` catches; `try_parse_int` now backs the BinSync importer, symbolize and catalog-grid size reads. The metadata writer likewise refuses a negative (or bool) `blocker_delta` instead of persisting a `-5B diff` quick-win (commit 993cdc58a, `src/rebrew/metadata/functions.py`).
- **SQLite schema v6 type guards.** The SQLite metadata schema carries
  `typeof(path) = 'text'` (plus an embedded-NUL refusal) and the
  `_PATH_CHECK`, `typeof(revision) = 'integer'` with `revision > 0`, and
  `typeof(content) = 'text'` CHECKs (`_SCHEMA_VERSION` 7 in
  `src/rebrew/metadata/sqlite.py`; v7 adds only the root-level partial
  index `metadata_documents_path_root` over the v6 table DDL): SQLite affinity could otherwise store
  a BLOB/`'abc'`/`42` where the columns declare TEXT/INTEGER, surfacing
  later as a bogus `b'...'` body, a bare `ValueError` from `int()`, or a
  `TypeError` crashing `documents()`. The v2→v6 rebuild chain enforces
  the guards on the copy `INSERT`, so a mistyped legacy row aborts the
  upgrade and rolls back (reject, never silently drop). The rebuild's
  `backup_table` name (interpolated into SQL) is allowlisted to
  `metadata_documents_v3/v4/v5` by a real check in
  `_rebuild_metadata_schema`, not `assert`, so an optimized
  interpreter cannot strip it (commit b00a4f6b1).
- **Host header folding.** Both sides of the Host allow-list comparison are
  folded through `fold_host` (`src/rebrew/utils.py`), which runs
  `strip_bidi_format` after NFC normalization and before casefold/IDNA, so a
  spelling variant does not bypass the allow-list. Ops error/reply text is
  bidi-stripped the same way (`error_body` and `bounded` in
  `src/rebrew/ops/core.py`), and since commit 2eba2f1ad those two also run
  `redact_log_personal_data` (emails, URL query/fragment/userinfo, home
  paths) on refusal detail, so an exception naming the analyst or a
  credentialed URL cannot ride the refusal reply verbatim; the ghidra MCP
  span copy truncates through the same redaction (commit 301fe54ae,
  `src/rebrew/ghidra/client.py`).
- **OTLP endpoint validation at startup.** `OTLP_ENDPOINT_ENV` in
  `src/rebrew/config/constants.py` is `validate_http_url`-checked in
  `env_knob_parsers` / `env_knob_errors` (reported by `rebrew cfg
  `REBREW_RUNNER`, `TRACEPARENT` (version-00 W3C traceparent only),
  `SSL_CERT_FILE`/`SSL_CERT_DIR` (existing file/directory),
  `REBREW_XVFB_AUTH` (absolute path), `SOURCE_DATE_EPOCH` (ASCII decimal,
  at most 12 significant digits), `REBREW_PROGRESS_FD`, `REBREW_CALL_DEADLINE`,
  `REBREW_CALL_REMAINING` (the monotonic remaining-seconds companion
  that wins when both are set, so a wall-clock step cannot shift a
  child's deadline; a negative value for either is refused as a
  malformed knob, not read as an already-expired budget, by
  `check_env_unix_time` in `src/rebrew/config/env.py`, commit
  ce10f3bb4; since commit a0397440d the same parser also refuses a
  remaining budget past one year (31536000 s) or an absolute deadline past
  now+1yr, and `call_deadline` in `src/rebrew/compiler/compile.py`
  re-refuses at use), `REBREW_OPS_MAX_DOWNLOAD` (≤16 GiB) /
  `REBREW_OPS_CONCURRENCY` / `REBREW_OPS_MAX_JOBS` (≤1024) via
  `check_env_ops_positive_int`, with the `serve_command` Typer bounds and
  `WorkerConfig.__post_init__` in `src/rebrew/ops/core.py` re-refusing
  programmatic values), and `REBREW_JOB_COMPILE_SOCKET`), and
  `src/rebrew/telemetry.py`
  `ENDPOINT_ENV` aliases that single source. `validate_http_url` admits
  plain `http` at the knob-check layer (that check is shape-only), but
  `telemetry.configure` (commit 066b0f54c, above) additionally refuses
  `http://` to a non-loopback host outright — loopback `http` stays
  allowed, anything else must be `https`.
  The same knob table also validates `TRACEPARENT` (version-00,
  non-zero ids; blank valid), `SSL_CERT_FILE`/`SSL_CERT_DIR`
  (existing absolute file/directory; blank valid), `REBREW_XVFB_AUTH`
  (absolute path; blank valid), and `SOURCE_DATE_EPOCH` (ASCII decimal
  seconds in `0..253402300799`) in `src/rebrew/config/env.py`, so a
  mistyped value is reported by `cfg effective` instead of silently
  discarding trace context, failing the first presigned download, or
  orphaning a spawned Xvfb.
- **Ops bearer throttling and supervised parsers.** `rebrew ops serve`
  refuses a token under 32 bytes, under 8 distinct characters, or carrying
  a control/bidi character (`check_env_ops_token` in
  `src/rebrew/config/env.py`, the single owner called from `serve` and
  reported by `rebrew cfg effective` via `env_knob_parsers`, so a token
  serve would refuse is named at config time, commit 863e56b6a;
  `REBREW_JOB_TOKEN` gets the same analyst-side rule via
  `check_env_job_token` — the external Go jobs owner still enforces only
  its own ≥32-byte floor, so config parity is not owner parity), and the
  HTTP layer (`src/rebrew/ops/http.py` `_auth_throttled`) answers 429
  `auth-throttled` with `Retry-After: 60` after 5 bearer
  failures from one peer inside 60 s (1 s delay, no compare run; table
  capped at 4096 peers; a successful bearer does not clear the peer's
  count, so failures expire by window alone, commit 514336f90). Tenant-parsing ops run in supervised forkserver
  children with per-op CPU/address-space ceilings and an allow-listed
  environment (no `REBREW_OPS_TOKEN`/API/job keys); a host that cannot
  supervise answers 501 instead of running the op in-process
  (`src/rebrew/ops/supervise.py`, ADR-036). The dispatch schema digest is
  `DISPATCH_SCHEMA_SHA256` in `src/rebrew/ops/core.py` (refreshed with the
  schema in commit a781e0ad5).
- **Analyst-side git exec pins and BinSync peer confinement.** Checked
  `git -C` reads (`git_text` in `src/rebrew/utils.py`, used by checkpoint,
  symbol-rewrite and readability scans) pin `_GIT_EXEC_PINS` on the argv
  (`core.fsmonitor=`, `core.hooksPath=<devnull>`, `credential.helper=`,
  pagers to `cat`, and the BinSync set), so a received tree's `.git/config`
  cannot execute a program through those reads. A tree whose local (or
  tree-internally included) config defines a filter/diff/merge driver
  (`filter.<name>.{clean,smudge,process}`, `diff.<name>.{textconv,command}`,
  `merge.<name>.driver` — sender-chosen names no `-c` pin can cover) is
  refused before the command runs (`_git_driver_refusal` in
  `src/rebrew/utils.py`, which lists config with the same pinned argv,
  commit c44a6d85f). A BinSync peer name is
  refused unless it is one plain path component under the peers root
  (`_peer_dir` in `src/rebrew/binsync/repo.py`).
- **Target names, identity paths and flag splitting.** `validate_target_name` in
  `src/rebrew/config/schema.py` refuses DOS-device stems, trailing dots,
  Windows-forbidden characters and invisible (bidi-format/zero-width/tag)
  characters in target names (NFC-normalized, collisions refused, commit
  25c3bbeb5); `portable_path_parts` in `src/rebrew/utils.py` likewise refuses
  any metadata identity path part carrying such a character, so
  `validate_identity_file` refuses it at every binder sink. `safe_shlex_split` in `src/rebrew/utils.py` keeps backslashes
  in Windows-spelled flag paths instead of silently rewriting the argv. A dash-leading relative path reaching a host tool (rizin, kuna, objconv, llvm-pdbutil, 7z, diec, `patch`) is spelled `./`-prefixed by `argv_operand` in `src/rebrew/utils.py` (commit 7237d6bde), container callers pass `--` before the image/target, `make -q` gets `--` before its objects, and `ToolchainSpec` in `src/rebrew/compiler/toolchain_spec.py` refuses a dash-leading toolchain image outright.
  `pe_runner_name` in `src/rebrew/config/env.py` recognizes `wine.exe` /
  backslash-spelled runner names at every recognition site.
- **Splat path containment.** `_rel` in `buildsys/splat_config.py` resolves paths against the
  operator's base and refuses input paths outside it, including paths
  that escape through a symlink. `--apply` enables writes to the project.
- **`rebrew build check --objects` include probe.** The preflight
  refuses recognized make function expansions, recursive recipe forms and
  computed include names before starting the host query. It recognizes
  `include`, `-include` and `sinclude`, tracks cycles, and caps include
  traversal at depth 32. Use the probe only with trusted build files.
  See the [host build boundary](docs/THREAT_MODEL.md#project-tree--host-process).
- **No `PATH` lookup for native toolchain binaries.** Image-less
  (plugin/overlay) toolchains resolve vendored-only: `compiler/toolchain.py`
  `_resolve_binary` has no `shutil.which` fallback, and a binary name
  containing a path separator or NUL is rejected, so a hostile project cannot
  plant `cl` on `PATH` to hijack the lookup. The matcher likewise ignores
  an ambient `REBREW_COMPILER_RUNNER` entirely (`_compiler_cmd_parts` in
  `src/rebrew/matcher/compiler.py`, commit 111254918): the runner comes
  from `[compiler] runner` via `msvc_env_from_config`, never from a
  forwarded process environment or a copy of it.
- **Strict JSON and integer parsing.** `json_print` (`src/rebrew/cli.py`)
  passes `allow_nan=False` on both tty and pipe paths, so `NaN`/`Infinity`
  cannot emit non-strict JSON. `utils.parse_int_literal` treats `010` as
  decimal ten by default.
  `utils.parse_c_integer_literal` follows C syntax and reads it as octal eight.
  Env decimal knobs go through `parse_decimal_int` (`0x`, underscore and
  non-ASCII spellings refused; commits e5166144d/0b593bf73).
- **Toolchain enum fields fail at construction.** `ToolchainSpec` /
  `ToolchainSource` `__post_init__` in `src/rebrew/compiler/toolchain_spec.py`
  rejects a typo'd `runtime`/`flags_style`/`arg_style`/`layout` or a `bits`
  outside 8/16/32/64 on every construction path, instead of silently taking
  the wrong flag axes or extractor (commit 66428e1b1).
- **Unpinned-epoch time-varying macros never hit the compile store.**
  When no epoch is pinned and the unit source names
  `__DATE__`/`__TIME__`/`__TIMESTAMP__` (expanding from the build
  clock/zone), the key salt in `src/rebrew/compiler/cache.py` salts
  the digest per call (`os.urandom(32)`, `_TIME_VARYING_RE`, commit
  8dcf721a6) so later bytes never reuse first-compile bytes. Since
  commit 8bbf53312 the trigger also scans macros in the reached-header
  closure (over the exact bytes parsed; a fallback or inconsistent
  closure counts as carrying) and in forced includes
  (`_closure_carries_time_macros` in
  `src/rebrew/compiler/cache.py`), so a header-defined macro salts
  the same way.
- **Persisted STATUS is canonical.** The writers in
  `src/rebrew/metadata/functions.py` alias-fold/upper-case the value
  and require it in `KNOWN_STATUSES` (empty allowed) before writing
  (commit 30aacd242), so no writer persists a spelling readers will
  not recognize. The trusted coverage bind (`TrustedCoverage.bind` in `src/rebrew/workspace/status.py`, commit cdcf2dd99) canonicalizes a worker verdict the same way (`exact`/`NEAR_MATCH` bind as `EXACT`/`NEAR_MATCHING`), refuses bool `va`/`size`/`match_count`, and refuses a partial `STUB`/`NEAR_MATCHING` verdict claiming every byte.
- **Content-digest cache keys.** The verify-cache sidecar/memo and the metadata document/member caches key on a SHA-256 content digest on every read, so an equal-size rewrite — including one with a restored mtime on an aged file, where stat alone cannot distinguish the new bytes — is not served pre-rewrite bytes/verdicts (`_content_hash` in `src/rebrew/verify/cache.py`, `_parsed_member` in `src/rebrew/metadata/files.py`, `store.digest()` beside the fingerprint in `src/rebrew/metadata/document.py` `cache_key`; a changed file mid-read is not memoized). Inside 2 s after mtime — where an equal-size rewrite can share one stat tick on coarse-timestamp filesystems — the source/headers fingerprints likewise revalidate by SHA-256 (2 s window via `_is_racy`/`is_racy_stat` in `src/rebrew/verify/hash.py`/`utils.py`). The plain in-process stat-keyed memos with no content-hash fallback — `_obj_table` in `src/rebrew/data/layout.py`, `image_sha256` in `src/rebrew/buildsys/linked_exact.py`, `_source_sha` in `src/rebrew/matcher/solutions.py` — instead skip both lookup and publish inside the racy window (`is_racy_stat`/`_is_racy`), so a same-tick rewrite re-reads/re-parses rather than serving previous bytes. `_source_body` in `src/rebrew/verify/hash.py` is the exception since commit e85dec66f: inside the racy window its hit is never served blindly — the file is re-read, the digest checked before serving, a changed body replaces the stale entry under the same key, and no new entry is published under a shareable stat identity; older files keep the stat fast path for the fingerprint memos. Since commit 66c2a59e5 the digest-joins-key rule also covers the coverage ETag stat key (`_stat_key` in `src/rebrew/coverage/toml.py`), the verify sidecar key (`verify/cli.py`), and the import-table / catalog-loader / metadata-binding memos (`formats/import_table.py`, `catalog/loaders.py`, `metadata/bindings.py`): inside the racy window a SHA-256 digest joins each stat key, so a same-tick same-size rewrite is a miss, never a wrong hit. The reference-binary id (`binary_id` in `src/rebrew/verify/cache.py`) always carries the binary's SHA-256, re-hashed inside the racy window and memoized by stat after it, so an unchanged reference keeps one id as it ages and a verify baseline saved right after a checkout still gates `--compare`.
- **Ops download client lifetime.** `download_file` closes its `httpx.Client`
  through a context manager.
- **Ops project-archive import.** `rebrew.import_archive` fetches the archive
  through the same hash-bounded, host-checked download path as other ops
  binaries, then unpacks it with member-by-member bounds (entry, unpacked-byte,
  tar-header and name caps; zip central-directory records counted before
  parsing; links/devices/FIFOs and absolute/`..`/duplicate members refused;
  `.rebrew` members skipped). Before anything replaces a workspace project it
  refuses configs that would run or reach something or keep metadata off TOML,
  requires exactly one in-archive target binary hashing to the request
  `sha256`, confines every target, applies the same settings/`raw_link`
  refusal to every nested `rebrew-project.toml` below the unpack root
  (commit 8e1603671), and captures the readset. See
  [`project_archive.py`](src/rebrew/project_archive.py) and the ops handler in
  `src/rebrew/ops/handlers_analysis.py`.
- **Toolchain 7z extraction.** `validate_7z_listing` in
  `src/rebrew/toolchain_cli/vendor.py` refuses absolute, `..`-escaping and
  symlink 7z members from the pre-extraction listing before extraction runs.
- **MCP streaming cap, session echo, argv helper.** Streamed MCP tool
  replies (`src/rebrew/ghidra/client.py` `_read_body_capped` /
  `_post_mcp_tool_streamed`, commit e9ea99b38) stop at
  `MAX_MCP_RESPONSE_BYTES` plus one chunk instead of buffering whole (every
  `tools/call` reads through `stream`; there is no buffered path); a server-supplied
  `Mcp-Session-Id` is echoed only when printable-ASCII `_valid_session_id`
  accepts it, else dropped sessionless. `run_process_group`
  (`src/rebrew/utils.py`) refuses `shell=True`/`executable=` kwargs before
  spawning. Tar unpacking (`toolchain_cli/vendor.py` `safe_extract_tar`,
  `compiler/unshare.py` `_unpack`) refuses absolute/drive members and
  maps unreadable archives to `ToolchainError`/`UnshareError`;
  `tests/fuzz_toolchain_tar.py`, `tests/fuzz_unshare_tar.py`,
  `tests/fuzz_include_specs.py` (preprocessor `#include` scanner,
  commit a31cc6f41), `tests/fuzz_pdb_export.py` (PDB CodeView identity
  reader and C type mapper, commit 576b501c0), and
  `tests/fuzz_c_ast.py`, `tests/fuzz_rich_header.py` (Rich-header decoder over the DOS stub) and `tests/fuzz_pe_image.py` are the coverage-guided harnesses for these parsers.
- **Ops idempotency reclaim.** An ops `Idempotency-Key` claim still held
  when the handler produces no reply is freed (`_abandon_idempotency` in
  `src/rebrew/ops/http.py`, commit 00f4048fa), so a retry does not draw
  `idempotency-key-in-progress` forever.
- **CI installer pins and stalls.** `tools/ci_apt_install.sh` resolves bare
  apt names through the `APT_PINS` noble pins (commit 10553b16d);
  `tools/ci_install_biome.sh`/`ci_install_vnu.sh` refuse a dest not ending
  `/biome` resp. `/vnu` before `rm -rf` and pass curl `--speed-time 30
  --speed-limit 10240` so a stalled mirror fails fast (commit ca4e673fd).
- **Ops caller cflags gate.** `checked_cflags` in `src/rebrew/ops/core.py` refuses a bearer-supplied flag string naming a file, path or output, passing through to another program, or using the long `--` spellings, file-writing/inspection forms, plugin-arg forms or a bare `-`/`--`; only a normalized plain-token string is written.
- **Parser load failures are logged, not swallowed.** `find_import_stub_slots`
  in `src/rebrew/formats/import_table.py` warns when `load_binary` cannot load
  the target instead of reporting no stubs in silence, and
  `matching/round_trip.py` warns via `_log()` when a compiled `.obj` cannot be
  read or its COFF/ELF parse fails, instead of degrading string/label
  resolution in silence. Switch dispatch (`find_switches` in
  `src/rebrew/binary/switch.py`), VA source-resolution skips
  (`resolve_source_arg` in `src/rebrew/cli.py`), CRT linkage detection
  (`_detect_crt_linkage` in `src/rebrew/library/flirt.py`), and lint W016
  section-lookup disablement (`src/rebrew/lint/__init__.py`) likewise warn
  rather than log at DEBUG, which the default level drops — a failed read
  no longer masquerades as an exhaustive negative (commit 593c3b38c).
  Unreadable local defines in binsync import (`_local_type_names` in
  `src/rebrew/binsync/importer.py`) and unreadable splat bindings
  (`_file_annotated_vas` in `src/rebrew/buildsys/splat_config.py`) warn and
  skip the file instead of silently reading as empty (commit 1457db455).
  The fallback COFF `parse is None` in
  `_extract_string_symbols` and `_extract_local_labels` still return `{}` silently.
- **Ops rejection correlation.** `rebrew ops serve` parse errors (400/414/431/505) now run under a server span (`_send_error_parsed` in `src/rebrew/ops/http.py`, commit fe073454f), so their rejection lines carry a trace id instead of `trace_id=-` with no span to pivot to (mirroring the dashboard); a supervised-child 5xx refusal fails its span, and supervised cleanup/fault lines carry the request id and trace id (`src/rebrew/ops/supervise.py`).
  The same surfacing covers BinSync local type-name collection and splat
  binding reads (unreadable files warn instead of vanishing), and layout
  generation: `layout_fingerprint` in `src/rebrew/binary/gate.py` raises
  `ValueError` naming the binary instead of returning an empty sentinel, so
  `check_layout_freshness` reports `match=False`/`unreadable` — never
  `unknown` — when a stored fingerprint exists but the reference binary
  cannot be fingerprinted.
- **Retained-log personal-data redaction.** `escape_log_text` in
  `src/rebrew/utils.py` runs `redact_log_personal_data` before bidi/control
  escaping: emails (and bare `user@host`) become `[redacted-email]` while
  decorated x86 symbols (`_WndProc@16`, `@f@8`, `?f@@YAHH@Z`) stay, URLs drop query, fragment and
  userinfo (scheme/host/path kept), and POSIX (`/home/<user>/…`, `/Users/…`,
  `~`) and Windows (`C:\Users\<user>\…`) home paths lose the user-name
  component. `retry_log_detail` and the LLM `sanitize_log_value` run the
  same redaction before their cuts. Ops refusal text sent to a remote
  caller runs the same redaction (`error_body`, `bounded`, `bounded_lines`
  and `without_host_paths` in `src/rebrew/ops/core.py`, commit 2eba2f1ad),
  so an exception naming the operator cannot ride the refusal verbatim;
  Ghidra MCP span errors redact before export (`redact_log_personal_data`
  in `src/rebrew/ghidra/client.py`, commit 301fe54ae).
- **Verdicts refused against unpersisted metadata.** `rebrew test`
  refuses to record a verdict when persisting the promoted `SIZE`,
  `CFLAGS`, or `TOOLCHAIN` fails (`error_exit` in
  `src/rebrew/verify/test.py`, commit 9172996b5) instead of warning and
  promoting anyway: a verdict measured under a size/flags/toolchain the
  store never accepted would read `EXACT` while other tools resolve the
  unpersisted value. Batch-object cleanup failure now logs at warning,
  not debug (`src/rebrew/verify/cli.py`, same commit), so the leaked
  directories are visible before disk fills.
- **False PostgreSQL backups refused.** The library backup functions and
  the restore drill refuse a project whose config selects PostgreSQL
  (`_refuse_pgsql_config` in `src/rebrew/metadata/sqlite.py`, commit
  b7d28ec8c): its documents live in the database, so a TOML bundle would
  manifest a backup that never held them and a green drill would restore
  files the restored config never reads. `backup_metadata_toml`,
  `backup_metadata_database`, and `verify_backup_bundle` all refuse,
  naming `pg_dump`.
- **Untrusted terminal names.** One-line table cells/verdicts render
  symbol/module/file/status names through `untrusted_ident` in
  `src/rebrew/utils.py` (markup escaped, invisible/control characters as
  `\xNN`, line breaks escaped so a name cannot fabricate an extra line);
  block text uses `untrusted_text`/`untrusted_literal`.
- **Job-compile socket spelling at consumers.** `REBREW_JOB_COMPILE_SOCKET`
  is refused unless it is exactly `/run/rebrew-job/owner.sock`, both in
  `cfg effective` (`check_env_job_compile_socket` in
  `src/rebrew/config/env.py`) and at the compile consumers in
  `src/rebrew/compiler/compile.py`, so a misspelling cannot silently
  disable the recompile-key gate and fall back to TCP.
- **Ops non-UTF-8 disk names.** A successful ops answer carrying a lone
  surrogate (a non-UTF-8 filename decoded `surrogateescape`) is refused
  as a 500 in `dispatch` (`_has_lone_surrogate` in
  `src/rebrew/ops/__init__.py`); an `error_body` detail replaces each
  surrogate with U+FFFD before encoding (`src/rebrew/ops/core.py`), and
  compiling-op refusals keep their `remote_compile` totals, including
  the transport engine-failure 500 (`_request_error_body` in
  `src/rebrew/ops/http.py`).
- **Backup carry for the include-closure sidecar.** The
  `.rebrew/include-closures.json` sidecar rides metadata bundles
  checksum/object-validated and restored 0600
  (`src/rebrew/metadata/sqlite.py`, commit 6cbb16418); exports below
  ride alongside it. Metadata backup bundles carry in-tree
  `coverage-*.toml` exports and TOML-backend
  `.before-transfer` snapshots beside each store
  (`extra_durable_sources` in `src/rebrew/metadata/sqlite.py`); durable
  sources not carried are named (`uncarried_backup_references`) instead
  of being silently dropped — including, since commit 15a81bac4, an
  absolute/`..` `[project].output_dir` whose GA `ga_runs/` tree a bundle
  cannot carry (`_warn_uncarried_backup_references` at backup time in
  `src/rebrew/metadata/sqlite.py`; `rebrew doctor` labels it distinctly). The include-closure sidecar
  (`.rebrew/include-closures.json`) rides too, validated by its
  self-check (`stamp\nchecksum\nbody`) at `_validate_extra` and kept
  `0600` (`_INCLUDE_CLOSURES_MODE`, commit 6cbb16418). Intake's
  stale-stub prune snapshots the functions store first
  (`_snapshot_functions_store` in `src/rebrew/intake.py`, commit
  bcb96cf28); non-SQLite snapshots ride under
  `.rebrew/prune-snapshots/<store path>.before-prune` via
  `preserve_prune_snapshot` in `src/rebrew/metadata/sqlite.py`
  (commit 5ae761532) and are carried in bundles like the SQLite
  `.before-prune` snapshots, so a prune mistake is restorable there as
  under `orphans prune`. An absolute `--output` outside the tree
  remains the operator's separate copy. Bundle staging fsyncs before
  rename and preserved-copy rotation is bounded at 1024 slots
  (commit 57f66e065).
- **Latency, coverage-percent, and token-estimate guards.** Ops and
  dashboard latency aggregation drops a non-finite/negative clock step
  to 0.0 (`OpsServer.record_request` in `src/rebrew/ops/http.py`,
  `log_request` in `src/rebrew/coverage/dashboard.py`); the catalog
  `coveragePercent` is floored, not rounded (`floor_pct` in
  `src/rebrew/catalog/grid.py` / `src/rebrew/utils.py`); the LLM prompt
  token estimate ceils (`_request_token_ceiling` in
  `src/rebrew/matching/llm_seed.py`), so a partial token is reserved
  rather than floored away.
- **Coverage identity is lossless and NFC-pinned.** The portable-snapshot
  ETag (`_coverage_etag` in `src/rebrew/coverage/dashboard.py`, commit
  4f99d400d) hashes sorted snapshot names and stat tuples
  (`mtime_ns`/`size`/`ino`/`ctime_ns`) NFC-normalized and encoded with
  `surrogateescape`, so a legal undecodable filename byte hashes instead
  of crashing the ETag and the NFC/NFD spellings of one name share one
  tag; a retained-coverage `verification_id`
  (`canonical_verification_records` in
  `src/rebrew/coverage/input_contract.py`, same commit) must itself be
  NFC, so the NFD spelling of one identity cannot mint a second digest.
- **Batch objects collected by declared extension.** Batch and
  precompile collection in `src/rebrew/compiler/compile.py`
  (`compile_batch_objs`/`precompile_batch`, commit 4c2072c4d) uses the
  toolchain spec's declared `obj_ext` (mingw `.obj`, sdcc `.rel`) instead
  of guessing `.o` for every posix-style spec, which silently dropped
  every object those batches produced. A spec without the field keeps
  the arg-style default used by test doubles.
- **Layout fingerprint fails closed.** `layout_fingerprint` in
  `src/rebrew/binary/gate.py` raises `ValueError` when the reference
  binary cannot be loaded or its PE layout cannot be read (no empty
  sentinel), and `check_layout_freshness` reports a present-but-unreadable
  stored fingerprint — or a stored fingerprint whose reference binary can
  no longer be fingerprinted — as `unreadable`/`match=False`. Only a
  genuinely absent fingerprint file is `unknown` (fresh) (commit
  1457db455). The layout-package writer (`gen_layout.py`) catches that
  `ValueError`, warns, and omits the fingerprint file rather than
  aborting or silently losing freshness.
- **Restored GA log stays appendable.** A restored `ga_runs.jsonl` is
  written `0644` (`restore_ga_runs` in `src/rebrew/matcher/solutions.py`;
  bundle restore via `_extra_mode`/`_GA_RUNS_MODE` in
  `src/rebrew/metadata/sqlite.py`, commit 79cf2898c) because recording
  appends to the restored log in place — a `0444` restore made every
  later run fail with `PermissionError`.
- **Dir-index cache read under its lock.** `_folded_children` in
  `src/rebrew/compiler/cache.py` reads `_DIR_INDEX` under
  `_DIR_INDEX_LOCK` (commit 0002ff1e4): writers pop/insert/evict under
  the same lock, and an unlocked read concurrent with a dict resize on a
  free-threaded interpreter crashed the include walk.
- **Pinned locale and prefix map on remaining build targets.** The
  `cli-contract`, `platforms`, `sbom`, and `sdist-check` Makefile targets
  and the CI `platforms` job pin `TZ=UTC LC_ALL=C PYTHONHASHSEED=0
  BUILD_PATH_PREFIX_MAP=$(CURDIR)=.` and unset ambient
  `PYTHONPATH`/`GIT_*` (commit bda662835), so help/clispec/SBOM bytes do
  not depend on the caller's locale or checkout path.
- **Ops knob ceilings at cfg, CLI and object construction.**
  `REBREW_OPS_CONCURRENCY` / `REBREW_OPS_MAX_JOBS` /
  `REBREW_WORKER_MAX_JOBS` refuse above 1024 (`MAX_OPS_CONCURRENCY` in
  `src/rebrew/config/constants.py`), and `REBREW_OPS_MAX_DOWNLOAD`
  refuses above 16 GiB (`MAX_OPS_DOWNLOAD_BYTES`): enforced by
  `check_env_ops_positive_int` in `src/rebrew/config/env.py` (reported by
  `rebrew cfg effective`), by Typer `max=` on
  `--concurrency`/`--max-jobs`/`--max-download` in
  `src/rebrew/ops/__init__.py`, by `worker_jobs_limit` in
  `src/rebrew/config/project.py`, and by the worker config
  post-init check in `src/rebrew/ops/core.py` (non-int/bool/out-of-range
  refused as `OpsError`) — a mistyped huge value cannot become a
  semaphore count, thread-pool size or disk-fill budget past the cap
  (commit a0397440d).
- **GA score saturation.** `Score.total` (`src/rebrew/matcher/core.py`)
  saturates a huge-int overflow to plus/minus `sys.float_info.max`,
  `GACheckpoint.from_dict` saturates a hand-edited NaN/inf/huge
  `best_score` (a NaN best reads as unbeatable, so `best.c` never
  updates), and `_compute_fitness` (`src/rebrew/matching/ga.py`) saturates
  a corrupt cached fitness and the `total + excess` sum — memo/checkpoint
  fitness stays finite, so strict JSON (`json_print` `allow_nan=False`)
  stays emit-able (commit c1aed8e08). Similarity scoring follows the
  same rule (commit 6de2289d7): `_weighted_score`
  (`src/rebrew/compare/similar.py`) reads a fractional `size` as unknown
  instead of truncating it, clamps a non-finite cosine to `0.0` (else
  `[0,1]`), and `_similarity_mean` (`src/rebrew/status/collect.py`) reads
  a huge-int entry as unmeasured instead of raising.
- **`python-flirt` wheel partition.** The FLIRT binding has no PyPI
  release; its one direct-URL logical pin in `pyproject.toml` is spelled
  once per artifact with a `#sha256=` fragment matching `uv.lock` —
  prebuilt cp315 wheels (linux x86_64/aarch64, macOS arm64, win_amd64)
  plus the sdist as the fallback — with mutually exclusive, exhaustive
  environment markers, so exactly one artifact is active per environment
  and a qualified host never falls back to building the Rust sdist
  (commit 5f423b3ac; gate
  `test_flirt_direct_urls_cover_each_environment_exactly_once` in
  `tests/test_packaging.py`). A zero-hit partition would drop the binding
  with only a warning from `src/rebrew/library/flirt.py`, which is why the
  partition is asserted, not assumed.
