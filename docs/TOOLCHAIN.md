# Toolchain & Environment

`rebrew toolchain list` lists profiles, plugins included (contributor checkout:
`uv run --frozen --managed-python --python 3.15.3 rebrew toolchain list`).
Packaged profiles and image pins: [vendored manifest](../src/rebrew/compiler/toolchains.json).

- [Execution backends](#compile-backends) and [image builds](#toolchain-standardization-docker-first)
- [Compiler detection](#toolchain-detection-doctor-alignment-check) and [registry extensions](#extending-the-registry-third-party--project-local-toolchains)
- [MSVC matrix](#the-msvc-10110-matrix) and [16-bit Windows builds](#16-bit-windows-ne-binaries-native-parsing--disassembly--byte-matching)
- [Disassemblers and decompilers](#disassemblers--decompilers) and [function discovery](#function-discovery)

## Compile backends

The default backend runs the profile's toolchain image through Docker.

### Cooperative Gust compilation

With `GUST_REBREW_SOCKET` set by a trusted local Gust coordinator, Rebrew can
offer single-file or batch MSVC compile actions just before the configured
`unshare` invocation. Rebrew still owns its object cache, compiler
selection, batch recovery and reference comparison. No setting changes the
configured backend. The socket is opt-in and must belong to the operator's
private coordinator.

Version 1 accepts an isolated, flat `/work` staging directory containing
only declared sources and supported Rebrew-generated response files. Extra
mounts, same-path project directories, existing outputs, undeclared files,
path-bearing flags and unsupported response syntax stay local in version 1.
The request carries staged
bytes, compiler profile, admitted image digest, PE runner, compiler argv,
timeout, expected object names and the optional reproducible clock.
Reference binaries, metadata stores, environment and the project tree do
not enter the action. Declines, missing replies and unusable replies invoke
the original local action. A completed compiler failure preserves its exit
status, diagnostics and any valid partial batch objects.

Configure the trusted worker command with the Python interpreter containing
Rebrew. It reads and writes one newline-terminated JSON object on standard
streams.

```sh
python3.15 -m rebrew.compiler.gust_worker
```

The worker requires an already prepared local export matching the requested
profile and digest. It runs only the registered compiler entry point in
`unshare`; the request cannot install a toolchain, supply a command or mount
host paths. Both ends limit each JSON line to 32 MiB. Each object carries a
SHA-256 digest, which Rebrew checks before publishing results in its staging
directory.

Version 2 adds `project_inputs`, a mapping of relative header paths to
base64 data. For an ordinary checkout, opt in to the fixed guest path in
`rebrew-project.toml`.

```toml
[compiler]
execution_backend = "unshare"
gust_guest_root = true
```

Rebrew maps eligible same-path project mounts and absolute project include
flags to `/var/tmp/gust-rebrew-project` before choosing local or remote
execution. The local fallback uses the same fixed paths and private
`/work` cwd. Ineligible mounts or flags keep their original behavior.
The opt-in has a distinct compiler-object and verification cache identity.
A private scratch checkout already at the fixed guest path can still use
the existing version 2 route without the opt-in.

The worker binds a private copy of just the proven header closure at the
fixed path. The transport contains relative input names and guest arguments.
An action that contains its host project path in input bytes stays local.
The closure uses `scan_include_closure` in MSVC mode with the final
include order and the exact SDK from the prepared image. SDK files stay
in the image. Only text headers under `src/` or `references/` can be sent.
Computed includes, unproven search paths, unstable inputs, alias paths
and unsupported flags defer to the original local compile. Literal lookup
misses are preserved when every searched directory is inside an admitted root.
Use Rebrew’s `-vv` to see sanitized Gust eligibility and fallback messages.
Gust’s coordinator trace is the source of worker placement evidence. No complete Guild workload has
been admitted by this route yet.

### Remote recompile service

`[compiler] recompile_url` (`REBREW_RECOMPILE_URL` wins) routes every compile
through a compatible remote compile service. Rebrew submits source to
`POST /api/v1/compile` and downloads the object. Set
`recompile_emit_assembly` to request assembly. The client grants no training
consent. An authenticated HTTPS service takes `REBREW_RECOMPILE_API_KEY` from
the environment, sent as a bearer credential to the service and its same-origin
artifact endpoint. Inside Kubernetes the service may be plain HTTP: set
`REBREW_RECOMPILE_INSECURE_CLUSTER_HOST` to that one host (ending in `.svc` or
`.svc.cluster.local`, for example `compiler.example.svc.cluster.local`); rebrew sends
the key over HTTP only when the URL host equals it exactly and refuses any other
HTTP URL. The compensating control is the cluster NetworkPolicy: rebrew's pods
must reach that service and nothing else, or the key travels readable in clear text.

Each compile call is one attempt with its own random `Idempotency-Key`. A retry
after a lost reply resends it, so the service reconciles rather than compiles
twice; a later compile of the same input (after a failure or image update) gets
a new key. Rebrew does not save the key or request.

### Remote retries and billing

`[compiler] recompile_concurrency` (default 2) caps the process's in-flight
compiles per service, independently of `jobs`. A retryable reply's `Retry-After`
can hold the whole service gate up to 300 s, even if its call gives up. Without
`Retry-After`, rebrew uses capped backoff.

| Responses | Action | Compile key |
| --- | --- | --- |
| Compile `capacity` or `runner_unavailable` | Wait until the call deadline | New key |
| Compile HTTP `429`, `503`, or `520` through `524` | Wait until the call deadline | Same key |
| Lost or unreadable compile reply, HTTP `408`, `425`, `500`, `502`, `504`, or `409 admission_conflict` | Retry within `recompile_retries` | Same key and body, including `emit_assembly` |
| Compile `publish_failed`, `409 admission_abandoned`, or `409 admission_expired` | Retry within `recompile_retries` | New key |
| Artifact HTTP `429`, `503` (including `platform_unavailable`, `store_unavailable`, `artifact_evidence_unavailable`), or `520` through `524` | Retry the download until the call deadline | Keep the billed compile |
| Lost artifact reply or HTTP `408`, `425`, `500`, `502`, or `504` | Retry the download within `recompile_retries` | Keep the billed compile |
| Other refusals, including compile `timeout`, `provenance_unavailable`, and `missing_artifact` | Stop | No further attempt |

Wait-class replies do not consume `recompile_retries`. Without a deadline, the
wait window is 300 s from compile start (`recompile_client.NO_DEADLINE_WAIT_SECONDS`).
Budgeted retries wait at least the supplied `Retry-After`, under the same cap.
Replaying a known key returns its first outcome without billing again.

`recompile_client._ANSWERS` implements the compile and artifact policies of the
recompile server's API documentation ("Client rules", in the recompile checkout,
not this tree). A key counts as free only where all supported releases 12.0.0
through 14.x agree: a response 14.0.1 calls unbilled can stay unknown and final
if 12.0.0 or 14.0.0 could return it after billing. A refusal issued before key
lookup can leave the key's earlier billing state unresolved.

An op reports `remote_compile` in successful replies and in refusals after a
compile call. Each call enters the ledger before sending and adds to at most
one count, by its last key:

| Count | Meaning | Examples |
| --- | --- | --- |
| `count` | Billed verdict received and stored | Object written or compiler rejection received |
| `billed_undelivered` | Known billed verdict unavailable to the op | Failed download after `status: "ok"`, local object write failure, `403 billed_not_delivered`, `409 retained_output_unavailable`, `410 artifact_expired` |
| `unsettled` | Billing remains possible | Child killed during the call, every reply lost, an unresolved server error at the deadline, or `409 admission_unrecoverable` |

These replies leave the call `unsettled`: recompile 12.0.0's `403 delivery_denied`
or `409 result_unavailable` after billing, and its relayed `401 unauthenticated`,
`403 forbidden`, or `423 account_under_review` after the compile (billing settled
later by maintenance); recompile 14.0.0's `402 workbench_plan_required` for a
compile billed while the plan was removed.

Throttles, `409 admission_conflict`, `402 model_credits_exhausted` and
`allowance_exhausted`, a `400` compiler refusal, and `413 source_too_large` can
leave a previously unsettled key unsettled: before 14.0.1 they can come before
key lookup. A later response that settles the key also settles an earlier lost reply.

Free calls add to no count: `admission_abandoned`, `admission_expired`, malformed
requests rejected before admission (`400 invalid_idempotency_key`,
`invalid_attribution`, or `malformed_request`, `413 body_too_large`, `415`,
`422`), `503 credit_ledger_unavailable` on a new compile, and a first response
that says nothing about the key.

### Withdrawn and uninstalled compilers

A registry-withdrawn compiler (`ToolchainSpec.withdrawn`, its reason; today
`msvc-9.0-sp1`, whose image compiles for Itanium, and `ee-gcc-2.9-990721`, whose
cc1 exits 0 after a missing include or `#error`) is never offered or run:
`rebrew toolchain list` shows the reason; `rebrew init`, `rebrew cfg target
set-compiler`, and `rebrew toolchain build` / `pull` / `vendor` refuse it;
toolchain sweeps and their counts omit it; `rebrew doctor` names the reason; any
compile naming it, local or remote, is refused before running
(`CompilerNotOffered`, `error_code` `compiler_withdrawn`, `NOT_RUN`). A config
naming it still loads, so stored evidence keeps its profile.

rebrew sends only compilers the service deployment installed. Before a compile it
reads `GET /api/v1/compilers` (cached 30 s per service, recompile's admission
window; `recompile_client.installed_compilers`); a compiler whose
`execution_status` is not `"admitted"` is refused unsent (`CompilerNotOffered`,
`error_code` `compiler_not_installed`, nothing compiled or billed, `NOT_RUN`).
`rebrew match toolchains` omits such profiles from the search and `--count` and
names them in JSON `not_installed`; `rebrew match run` and `match flags` refuse a
withdrawn or uninstalled profile before counting or compiling (error kind
`compiler_not_offered`). The listing gates only when at least one row reads
`"admitted"`. Recompile before 13 lists every row `"unavailable"` (it checks no
image), as does recompile 13 when its runtime does not answer; such a listing, a
404, or an unreadable listing holds nothing back, and the service's own
`400 compiler_not_installed` is the answer, final and unbilled. An unreadable
listing is remembered for the same 30 s (one request per window, not per
compile). The read takes a slot of the shared service gate (waiting out its
`Retry-After`), times out after 10 s (`compile.LISTING_TIMEOUT_SECONDS`), and is
not sent if it could not finish before the call's deadline.

Under `rebrew ops` the child knows its op's deadline (`REBREW_CALL_DEADLINE`;
3600 s for `verify_target`) and starts no attempt or wait that a whole request
(`compile_timeout` + 120 s) could not finish before it. A remote compile without
a verdict, any `RecompileError` (refused or failed by the service,
after retries or by an unretried refusal such as `timeout`,
or never sent: the deadline, headers a bundle cannot ship), is `NOT_RUN` ("not
run (service unavailable)"), never `COMPILE_ERROR` or a verdict. `rebrew verify`
reports it in its results and summary `not_run`, keeps the stored STATUS and
cache, and fails; `rebrew test` prints it as the result (`message`, `error`) for
each function of a multi-function file and exits 2; `rebrew build round-trip`
lists it as a `not_run` mismatch. A local toolchain that cannot run is `NOT_RUN`
with a structured `ToolchainError`; `COMPILE_ERROR` means the compiler ran and
rejected the source.

### Remote include bundles

A source reading project headers ships them as an include bundle
(`compiler.compile.remote_include_bundle`): every header its include closure
reaches through the local search directories, by project-relative path, with
`source_dir` (the source's project-relative directory) and include flags
rewritten relative to it. A `[compiler] includes` directory under the project's
`toolchain/` layout or outside the project is the toolchain's own header tree,
carried by the service image, so it is neither searched nor shipped. The service
runs the compiler in `source_dir` on `filename`, so `__FILE__` in the source,
`#pragma once`, and search order (including file's directory, then include flags
in order) match the local compile. Every local compile, single-file and batch,
searches: source directory, flags' include directories in order, then
`[compiler] includes` (MSVC searches `INCLUDE` after every `/I`). One difference
remains: `__FILE__` expanded inside a header spells that header's path as found
(absolute host path locally, relative to `source_dir` remotely); a header macro
used in the source expands to the source's name on both. A source without
project headers sends no bundle.

Before the first bundle, rebrew reads `GET /api/v1/features` and refuses the
compile (`RecompileError`, `kind="validation"`) unless it lists
`include-bundles` (older recompile releases answer 404). Also refused this way:
a macro-computed `#include`, a header outside the project root or not UTF-8, a
DOS toolchain (its wrapper stages its own include tree), or a bundle over the
service's bounds (`recompile_client.MAX_INCLUDE_*`: 256 files, 2,000,000 bytes
per file, 6,000,000 bytes total). A bundle refusal is a tooling failure;
`rebrew verify` keeps the earned STATUS.

### Local object cache

Under Docker, the local compile cache keys an object on the inspected image id
(`sha256:` plus 64 hex), and `docker run` uses that id with `--pull=never`, so a
missing image is an error, not a daemon pull. Independent compiles re-inspect the
tag before admission, so an external retag shows in a long-lived process; a batch
keeps one admitted id. `--network=none` stays. Toolchain build and pull are
separate commands. The tag is display metadata; if the id cannot be read, the
compile runs against the tag and bypasses the cache. Remote compiles also bypass
the local object cache; their execution provenance belongs to the service runner
(transport: `rebrew/compiler/recompile_client.py`).

`verify` and `test --all` compile many files in one compiler run. VC6 can emit
other code for a file there than alone, so such an object is cached apart from
single-file objects and decides a match only. For any other verdict the file is
compiled alone. Every other command ignores batch objects.

Local compile and per-entry verification caches hash reached header contents,
forced (`/FI`, `-include`) headers included. A nonliteral include uses a
conservative fingerprint of the header trees; a header absent on the host is
pinned by toolchain identity. Flags are hashed exactly as given: reorder or
repeat is a different key, since cl switches interact (`/Ox /Os` is not `/Os`).
Header bytes are reread at each key check, so edits show even with preserved
size and mtime. Both caches resolve header names in the compile's own search
order, so they hash the header the compiler opens and an include bundle ships,
by SHA-256 of the same bytes.

Every shipped profile is **image-backed**: `gcc-16.2.0`/`gcc-14.2.0`/`gcc-12.3.0`, `mingw-16.2.0`/`mingw-14.2.0`,
`clang-23.1.4`/`clang-18.1.8`/`clang-16.0.4` and `watcom-2.0-win16` carry the
compiler in their image like the rest (GCC from the GNU source tarball, Clang
from LLVM's prebuilt release, MinGW-w64 from the mingw-builds release, Watcom
from its snapshot), so no host toolchain is needed. Only a plugin toolchain
without an `image` runs as a host binary, inheriting only `PATH`, `HOME`,
`TMPDIR`, `TEMP` and `TMP`, plus `LC_ALL=C` and `TZ=UTC0` always and
`SOURCE_DATE_EPOCH` when set (image-backed compiles pin the same `LC_ALL`/`TZ`);
variables such as `CPATH`, `CL` or `INCLUDE` would change the object without
changing its cache key. See ADR 015.

---

### Explicit local backend

Select local compiler execution in `rebrew-project.toml`:

```toml
[compiler]
execution_backend = "docker" # docker | podman | unshare | host | edera | sbx
```

`[targets.<name>.compiler]` overrides the project choice. An explicit value wins
over `REBREW_CONTAINER_RUNTIME`; omitted, that variable applies (default Docker).
`runner` is the separate compiler-loader setting and selects no container
backend. Image build and pull keep using `REBREW_CONTAINER_RUNTIME`; set it to
`podman` to prepare images for Podman. CMake build drivers honor the project-level
`compiler.execution_backend` for CL, LINK and LIB; CMake commands carry a profile
pin, not a Rebrew target identity, so per-target overrides apply to test/verify only.
`REBREW_EXECUTION_BACKEND` overrides the project value for build drivers too.

`REBREW_OCI_RUNTIME=runc` (or `crun`/`youki`, where registered) selects a
runtime registered with the container frontend, which still loads the cached
image and runs with `--network=none` and `--pull=never`. It applies to Delphi and
CMake container runs too. The unshare backend uses its own namespace runner.

### Host backend (container-less)

`execution_backend = "host"` runs the pinned image's own tools without a
container, for hosts where every container route is slow or broken (Apple
Silicon cannot run the 32-bit Wine images under Rosetta; Podman emulation takes
tens of seconds per compile). The image stays the source of truth:

```sh
rebrew toolchain host-import msvc-6.0 --runtime docker   # or --runtime podman
rebrew toolchain host-import msvc-6.0 --archive msvc.tar # docker/podman `image save` output
rebrew toolchain host-import msvc-6.0 --registry-image ghcr.io/o/img@sha256:...  # needs crane
REBREW_EXECUTION_BACKEND=host REBREW_HOST_WINE=/abs/path/to/wine rebrew test src/f.c
```

`host-import` unpacks the image's `/opt` tree (layers and whiteouts applied)
into `$XDG_CACHE_HOME/rebrew/host/images-v1/<config-digest>/`. The digest is
the image's local id, so a re-pinned image gets a new directory and the tag map
points at it. A compile whose image was never imported fails and names the
import command. Only `/opt` is unpacked: every shipped Wine profile installs
there, and skipping the Linux userland avoids device nodes, absolute links and
case collisions on case-insensitive volumes.

The runner follows `spec.runtime`:

| Runtime | Host runner |
| --- | --- |
| `wine` | The profile's PE entry (`tool_root`/`CL.EXE`; LINK/LIB/RC for the CMake driver) under `REBREW_HOST_WINE` (absolute path) or `wine` on PATH |
| `native` | The vendored binary, as for image-less native profiles |
| other (`dosbox`, `dosemu2`, `wibo`...) | Refused (`kind="validation"`) |

Wine runs in a private persistent prefix per Wine build and image digest under
`$XDG_CACHE_HOME/rebrew/host/wineprefixes/`, seeded once with `wineboot -i`
under a file lock; parallel compiles share it. The environment is
`WINEDEBUG=-all`, `TZ=UTC0`, `LC_ALL=C`, and the image's INCLUDE/LIB with
`Z:\opt\...` remapped to the cache tree; image `/opt/...` arguments are
remapped the same way. The image's `WINEDLLOVERRIDES` applies; DLLs it loads
native-first (the crt image's `msvcrt=n,b`) are copied from the tool directory
into the prefix system directory, because recent Wine loads KnownDLLs such as
msvcrt only from there. `REBREW_RUNNER` / `REBREW_PE_RUNNER` select loaders
inside images and do not apply.

The host cannot pin the guest clock, so a set `SOURCE_DATE_EPOCH` is refused.
`REBREW_HOST_UNPINNED_CLOCK=1` accepts real-time timestamps instead: function
bytes are unaffected, but a linked PE differs in its header and export
directory `TimeDateStamp`. The compile cache keys host results by
`host-1:<wine path>:<wine --version>`, never sharing container results.
Linked comparison (`rebrew verify` link mode) is not supported on `host` yet.

### Experimental Edera and Docker SBX backends

Set `execution_backend = "edera"` or `"sbx"` in the project or target compiler
table (standalone compiler scripts reading the environment: set
`REBREW_CONTAINER_RUNTIME` to the same value). Both use `nerdctl` with a
configured containerd service.

- `edera`: Edera's containerd shim; needs a running Protect daemon. Prepare the
  local toolchain image, zone kernel, and initrd before compiling. Keep the
  daemon's registry egress disabled when the host must stay offline. See
  [Edera shim setup](https://docs.edera.dev/technical-overview/architecture/cri-shim/)
  and [Protect image configuration](https://docs.edera.dev/reference/configuration/daemon-toml/#oci).
- `sbx`: Docker SBX's Nerdbox shim through containerd. Install the shim and its
  guest assets; enable the EROFS snapshotter and differ for containerd. See
  [Nerdbox setup](https://github.com/containerd/nerdbox#configuring-containerd).

Load the compiler image into the same local containerd namespace first. Rebrew
resolves its manifest digest and runs with `--network=none` and `--pull=never`.
The VM profiles use a restricted variant of containerd's default seccomp profile
allowing only Unix sockets for local IPC. Both backends require an image-backed
profile and exclude remote recompilation.

### Experimental unshare backend

```toml
[compiler]
execution_backend = "unshare"
```

`rebrew verify --experimental-unshare` selects it for one verification. The
project setting also covers ordinary compiler calls from test, diff and matching.
Supported: image-backed **32-bit MSVC or Borland Wine** profiles on **unprivileged Linux
x86_64**. Unsupported profiles, kernel policy, missing prerequisites and remote
recompile conflicts fail without fallback; linked comparison inside verification
is unsupported and fails explicitly. Ordinary CMake builds run CL, LINK and LIB
through the same native runner, mounting the project at its host path and keeping
the nested build cwd. Each invocation gets a private Wine prefix (no shared
Docker-prefix lock); [warm sessions](#warm-wine-sessions-for-cmake-builds) let
invocations with identical inputs share one sandbox and Wine session instead.
Existing generated CMake toolchain files need no regeneration.

Install `cc`, `pkg-config`, and json-c development files (`libjson-c-dev` on
Debian/Ubuntu). The kernel must permit unprivileged user namespaces and rootless
overlayfs and provide `openat2`, `pidfd_open` and `close_range`. No root, setuid
helper, crun or runc needed. The packaged native C helper is built locally on first use.

On Ubuntu 24.04+, AppArmor can allow `/usr/bin/unshare` yet deny this locally
compiled helper; doctor's image checks do not establish helper permissions. From
a configured project, `rebrew verify --experimental-unshare --dry-run` probes the
actual helper and admitted image without writing verdicts. If it reports
`rebrew-unshare: unshare: Operation not permitted` or a denied `clone user/pid`,
inspect the host policy and kernel audit log:

```bash
sysctl kernel.apparmor_restrict_unprivileged_userns
sudo journalctl -k -b --grep='apparmor="DENIED"'
```

For a regular installation, have an administrator review the denial and an
application-specific policy for the trusted helper, per
[Ubuntu's AppArmor guidance](https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/#apparmor-unprivileged-user-namespace-restrictions).
Rebrew ships no validated host profile; use Docker or Podman until the helper
probe succeeds. CI relaxes the AppArmor namespace restriction only in disposable
hosted runners, never in regular installations.

Docker (or the `REBREW_CONTAINER_RUNTIME` frontend) must first have the profile's
image. Rebrew admits its immutable SHA-256 image ID and exports its filesystem
once, preserving archive timestamps. It records each tag's admitted ID
(`image-tags.json` in the cache). Each compile asks Docker for the tag's
current ID first, so a tag rebuilt outside rebrew is admitted on its next
compile; when Docker cannot answer, an exported tag runs from that record with
the daemon stopped.
To prepare a toolchain directly from a registry, install
[crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane)
and authenticate with `crane auth login` if required. Pass a digest-pinned
reference to `rebrew toolchain pull PROFILE --registry-image IMAGE@sha256:DIGEST`.
Rebrew imports the linux/amd64 filesystem under the profile's local image tag
and reuses the export on subsequent pulls. With a container runtime available,
an existing local image with the same tag takes precedence on compile.

Image preparation initializes a cached Wine prefix once through the native
helper; each compile changes it only in its private overlay. Versioned caches
leave active older runs untouched. Compiler runs use the cached filesystem
directly: new user/PID namespace, private mount/network/IPC/UTS/cgroup
namespaces, a disposable writable overlay, read-only include mounts and a
writable `/work`. The image's Wine prefix and home are writable only in that
invocation's overlay. Capabilities are dropped and no-new-privileges set before
exec.

The disposable root overlay uses volatile mode, so teardown does not sync
unrelated writes on its backing filesystem. Compiler output stays on the separate
writable `/work` bind mount.

Each run kills its PID namespace and removes its overlay on success, compiler
failure, timeout and interruption. Parent-death signals keep a lost caller or
launcher from leaving Wine descendants running. SIGKILL or power loss can leave
scratch files; the 24-hour stale-scratch sweep reclaims them, overlayfs mode-000
work directories included. The exported image and compiled helper are deliberate
persistent caches under `$XDG_CACHE_HOME/rebrew/experimental-unshare` (normally
`~/.cache/...`). When a tag is recorded with a new image, rebrew removes every
export in `images-v2/` that no recorded tag (`image-tags.json`) names and no run
is using; an export still in use is removed by a later recording.

This is a limited OCI-profile consumer, **not a general OCI runtime**: no Docker
seccomp policy, no cgroup resource limits. Use it for trusted local projects and
toolchain images. Compile and verification caches include the backend/helper
identity, so its measurements cannot reuse Docker verdicts.

#### Warm Wine sessions for CMake builds

A fresh sandbox boots a whole Wine session per tool run (wineserver,
`wineboot --init`, services, explorer, plugplay, device hosts), slower than CL
itself on a small source. Wrap the build to pay that once per sandbox:

```bash
rebrew build warm-sessions -- cmake --build build --parallel 8
```

The command runs with `REBREW_UNSHARE_SESSIONS` naming a control socket. Each
`rebrew build driver cl|link|lib` run under it goes to a long-lived sandbox that
first started a persistent `wineserver -p` (under the `SOURCE_DATE_EPOCH` clock
when set, like the tool runs):

- A run uses a sandbox only if image ID, session command, project root,
  read-only mounts and environment (`SOURCE_DATE_EPOCH`, `INCLUDE`, `LIB`
  included) equal those it was built from; only argv and cwd vary. The run sees
  fresh-sandbox mounts plus what earlier runs left in its private Wine prefix
  overlay, `/tmp` and `/home/rebrew`.
- A sandbox runs one tool at a time, with its own overlay and wineserver.
  Concurrent runs get separate sandboxes, at most `--workers` (default CPU
  count); at the limit the least recently used idle one stops to make room, and
  with all busy a run waits within its timeout.
- A run past its timeout (3600 s for CMake tools) kills its sandbox and fails. A
  sandbox whose run died by signal, or whose helper exited, is discarded. A
  sandbox that cannot be set up fails the run, no fallback.
- All sandboxes stop when the command exits. If the wrapper dies, each helper
  sees its channel close and kills its namespace, in-flight run included.
- A run whose `REBREW_UNSHARE_SESSIONS` socket has no listener warns and uses a
  fresh sandbox, as do runs outside the wrapper.

Objects match a fresh-sandbox build byte for byte; MSVC records the object path,
so compare objects compiled to the same `/Fo` path.

## MSVC6 Toolchain (Compile Backend)

The `rebrew/msvc:6.0-win32` image supplies MSVC6 and its Wine runtime, run by
Docker (default), Podman, or the [experimental unshare backend](#experimental-unshare-backend);
no host Wine/compiler fallback. It contains:

| Tool | Purpose |
|------|---------|
| `CL.EXE` | C/C++ compiler (primary compilation tool) |
| `LINK.EXE` | Linker |
| `LIB.EXE` | Library manager (extract .obj from .lib archives) |
| `DUMPBIN.EXE` | Binary dumper (see below) |
| `EDITBIN.EXE` | Binary editor (modify PE headers, base addresses) |

---

## VC6 + Processor Pack (msvc-6.0-sp5-pp)

`rebrew/msvc:6.0-sp5-pp-win32` is MSVC 6.0 SP5 with the Visual C++ 6.0
Processor Pack applied (from `archaic-msvc/msvc600_sp5_vcpp`). The pack replaces
the code generator (`c2.dll` 13.00.9044.0), adds MASM 6.15 (`ml.exe`) to
`VC98/Bin`, and installs the MMX/SSE/SSE2 intrinsic headers (`mmintrin.h`,
`xmmintrin.h`, `emmintrin.h`, `fvec.h`, `dvec.h`, `ivec.h`, `mm3dnow.h`).

`cl.exe` is **unchanged** (12.00.8804) and VC6 has **no `/arch` option** even
with the pack: `/arch:SSE` and `/G7` are rejected with D4002; `/G5`, `/G6` and
`/QIfist` are accepted. Write SSE/SSE2 code with the pack's intrinsics or
assemble `.asm` with the shipped MASM.

The `13.10.xxxx` compiler line is VC7.1 (Visual Studio .NET 2003: `msvc-7.1` =
13.10.3077, `msvc-7.1-sp1` = 13.10.6030), not this pack. The pack is SP5-only;
SP6 removes it.

---

## MinGW GCC (mingw-16.2.0 profile, for PE/x86_32 targets)

PE/x86_32 binaries built with MinGW GCC (signs: a `.buildid` or `.eh_frame` section,
GNU-style multi-byte `0f 1f` nops, call-based stack probe
`mov eax, N; call ___chkstk_ms`) use the `mingw-16.2.0` profile:

```toml
[compiler]
profile = "mingw-16.2.0"
command = ""             # image-backed: the image IS the compiler
includes = ""            # mingw ships its own headers inside the image
libs = ""
cflags = "-O2"   # add target-specific tuning by hand, for example -march=pentium4
base_cflags = ""         # -c is added by rebrew for posix-style profiles
```

`rebrew init --toolchain mingw-16.2.0` writes this configuration except the
`-march` tuning (it writes the empty `command`/`runner` every image-backed
profile gets). The pipeline uses `-I/-c/-o` flag style, and the image
`rebrew/mingw:16.2.0-win32` (its wrapper runs the Windows PE driver through
wine) compiles. `mingw-14.2.0` selects `rebrew/mingw:14.2.0-win32`.

**Caveat: codegen-version sensitivity:** byte-exact matching needs the author's
*exact* GCC version. Modern GCC (for example 16.x) differs from 4.x–7.x in argument
passing (accumulate-outgoing-args), stack probing (chkstk convention), and
scheduling, so old MinGW binaries usually match only *structurally*. Use the
`rebrew diff` structural ratio, keep the semantic reconstruction, and record the
byte difference as a blocker.

### ELF/x86_64 profiles

`gcc-16.2.0`/`gcc-14.2.0`/`gcc-12.3.0` and
`clang-23.1.4`/`clang-18.1.8`/`clang-16.0.4` are first-class ELF profiles
(posix flags, `.o` objects) backed by their own images
(`rebrew/gcc:16.2.0-linux-x64`, `rebrew/gcc:14.2.0-linux-x64`,
`rebrew/gcc:12.3.0-linux-x64`, `rebrew/clang:23.1.4-linux-x64`,
`rebrew/clang:18.1.8-linux-x64`, `rebrew/clang:16.0.4-linux-x64`). Pick the
version matching the reference compiler. GNU images build GCC from the release
tarball; Clang images extract LLVM's prebuilt release. All six carry a minimal
posix flag-sweep axis set (`rebrew.flag_data.GCC_FLAGS`), so `rebrew match flags
SOURCE` emits flags they accept, not the MSVC fallback.

**Analysis note:** rizin's `aaa` mis-merges functions on this toolchain; use
`aa; aap` (function-prelude analysis) for the function list. Ghidra headless
gives correct boundaries but is slow on loaded machines.

---

## Delphi 1.0 (16-bit NE whole-program builds)

The `delphi-1.0` profile compiles complete Pascal programs into Windows 3.x NE
executables with DCC.EXE under DOSBox in its image. With a target on that
profile, build and compare:

```bash
rebrew build delphi src/<target>/MAIN.DPR --output build/MAIN.EXE --map build/MAIN.MAP
rebrew binary ne-compare build/MAIN.EXE --json
```

The build always rebuilds source units and writes a requested segment map from
the same compiler invocation. `ne-compare` reports exact file/segment agreement
separately from content overlap and exits 1 when the complete files differ.
Neither command writes function verdicts or managed metadata. With the target's
`raw_link` set to the built executable, `rebrew status` shows the same content
overlap beside its same-offset score, using the target's `content_window`.

DCC emits a linked `.exe`, not per-function objects. `rebrew verify` and
`rebrew test` build the program owning a function's unit (the one `.dpr` beside
it) with the configured flags, once per verify batch, and compare the target's
function bytes with the same NE segment and offset of the build as loaded: each
fixup is applied like the Windows loader (selectors as segment numbers, imports
as module and name), so a packaged target spelling a fixup differently from DCC
(a far pointer as a stored offset plus a selector fixup) still compares.
Identical loaded bytes are EXACT. Bytes equal outside fixed-up locations are
RELOC: a fixup resolves to a different target or cannot be resolved (OS fixups
stay as in the file; an entry ordinal missing from the entry table). A function
whose position moved in the build is a mismatch, not searched for. Every staged
program input (the `.dpr` and its `.pas`, `.inc`, `.dfm`, `.res` and `.dcu`
siblings) enters each function's verification fingerprint, since any unit can
move another's bytes. `rebrew build delphi`'s `--units` and `--cfg` have no
verify equivalent; verify uses the image's library. The build runs on the local
backend: with a recompile service configured (`REBREW_RECOMPILE_URL` or
`[compiler] recompile_url`) the verdict is NOT_RUN and nothing is compiled,
because the recompile client returns an object, not a linked program. A
toolchain that cannot run (no container runtime, no image) is NOT_RUN with its
error, not a COMPILE_ERROR on the source.

`rebrew.compiler.delphi16.compile_ne` exposes the build to Python. See
`recompile-toolchains/delphi/1.0-win16/source/README.md` for the source recipe
and RTM.EXE / non-tmpfs requirements, and the NE section below for the
analysis-side support matrix.

The preserved Delphi 1.0 source tree holds `DCC.EXE` (Delphi Compiler 8.0,
September 1995), `DELPHI.DSL`, the `CMDLINE.PAK` tools, and the RTL/VCL units
from `UNITS.PAK` and `LIB.PAK`. The sibling recipe documents the Quantum archive
extractor in `recompile-toolchains/delphi/1.0-win16/source/pak_extract.py`.

### Delphi whole-program API

`rebrew build delphi` and `rebrew.compiler.delphi16.compile_ne` require
`rebrew/delphi:1.0-win16`; the API forwards `execution_backend`. Source bytes
and safe 8.3 basenames are kept; long program basenames become `SRC.DPR`. The
build stages sibling PAS/DCU/DFM/RES/INC files with collision checks in a fresh
directory per invocation, adds `-B` to rebuild units and `-GS` when a map is
requested. An explicit units directory replaces the image's library tree.
Custom DCC.CFG and switches are preserved.

---

## Per-library overrides (rebrew-libraries.toml)

A `rebrew-libraries.toml` at a source subtree's root sets its compiler profile
or flags; per-function `TOOLCHAIN` and `CFLAGS` metadata override it. Manage it
with `rebrew library`:

```bash
rebrew library set src/game/crt --preset msvcrt-static
rebrew library set src/game/crt --toolchain msvc-6.0-sp6 --cflags "/O2 /Gd /MT"
rebrew library show src/game/crt
rebrew library remove src/game/crt
```

```toml
# src/game/crt/rebrew-libraries.toml before removal
library = "msvcrt-static"     # preset for fields left unset
toolchain = "msvc-6.0-sp6"     # optional: compiler profile (docker image)
cflags = "/O2 /Gd /MT"       # optional: compiler flags
```

The only keys are `library`, `toolchain`, and `cflags`. Every read checks the
file: an unrecognized key, a `toolchain` naming no registered profile, or a
`library` that is no known preset logs a warning (understood fields still
apply); a non-string value is a hard error, never a silently stringified
compiler argument.

Resolution (most specific first): `TOOLCHAIN` per-function metadata → nearest
`rebrew-libraries.toml` walking up from the function's directory → project
default. `CFLAGS` inserts the matching per-module `cflags_presets` entry between
the library override and the project default. **Known-library presets** cover
shipped runtimes with known build settings: `msvcrt-static` expands to
`msvc-6.0` with `/O2 /Gd /MT` (static, multithreaded CRT), `msvcrt-dynamic` to
the same profile with `/O2 /Gd /MD`; also `msvc16-runtime`, `borland-runtime`,
and `watcom-runtime`. An override's profile selects that profile's toolchain
image; the configured execution backend and its profile restrictions still apply.


## Toolchain standardization (docker-first)

`rebrew toolchain` (see [CLI.md](CLI.md)) manages toolchains through one
abstraction (`rebrew.compiler.toolchain`) on Godbolt's Compiler Explorer
convention: **one container image per toolchain-version**, the compiler behind a
wrapper inside. All 358 shipped toolchains are image-backed, each image
supplying Wine, DOSBox, or a native Linux compiler. Docker is the default local
backend; `execution_backend` selects Podman or, for supported 32-bit MSVC or Borland Wine
profiles, [experimental unshare](#experimental-unshare-backend). Shipped
profiles have no host Wine/wibo/DOSBox fallback; a missing image is a hard error
(run `rebrew toolchain build <name>` or `rebrew toolchain pull <name>`). A plugin
toolchain without an image runs its vendored binary directly, no PATH lookup.
The image build source (Dockerfiles, wrappers, shared `base`) lives in the
sibling **recompile-toolchains** checkout (override: `REBREW_TOOLCHAINS_DIR`),
read by `rebrew toolchain build` and `rebrew toolchain vendor`.

`rebrew toolchain list` is the inventory (`--json` adds image, runtime, and flag
style per profile). Notes on the families documented here:

- `msvc-6.0`: image `rebrew/msvc:6.0-win32`, MSVC 6.0 under wine from the
  sha256-pinned archaic-msvc `msvc600` tarball, CL.EXE 12.00.8168.
- The **MSVC 1.0–11.0 examples** ([matrix below](#the-msvc-10110-matrix))
  list selected classic-line profiles; the registry also includes variants
  such as `msvc-6.0-sp5-pp` and newer profiles such as `msvc-12.0-u4`. Each
  image `rebrew/msvc:<version>-<arch>` and its `rebrew toolchain vendor`
  source tree use the same SHA-256-pinned source archive.
- `msvc-1.52`: see [16-bit Windows NE builds](#16-bit-windows-ne-binaries-native-parsing--disassembly--byte-matching).
- `delphi-1.0`: DOSBox; image `rebrew/delphi:1.0-win16`; a containerized
  compile produces a genuine NE 6.01 executable.
- `mingw-16.2.0`/`mingw-14.2.0`: MinGW-w64 i686; images
  `rebrew/mingw:16.2.0-win32` / `rebrew/mingw:14.2.0-win32`. The driver is a
  Windows PE binary, so the image's wrapper runs it under wine.
- `gcc-*` and `clang-*` ELF images: see [ELF/x86_64 profiles](#elfx86_64-profiles).
- `watcom-2.0-win32`: Open Watcom 2.0 x86 32-bit, image
  `rebrew/watcom:2.0-win32` (native Linux `wcc386`; the image path is the
  compile path). `watcom-2.0-win16`: Open Watcom 2.0 `wcc`, 16-bit DOS,
  running natively in image `rebrew/watcom:2.0-win16`. This pair pins
  `2026-09-01-Build`; `watcom-2.0-20261001-win16` and
  `watcom-2.0-20261001-win32` pin `2026-10-01-Build`.
- `borland-5.5`: Borland C++ 5.5 free command-line tools under wine, image
  `rebrew/borland:5.5-win32`; bcc32 OMF objects parse via objconv; vendored
  from archive.org `BorlandC55`.
- `borland-3.1`: Turbo C++ 3.1 (the classic DOS-game compiler, for example id
  Software's early titles), 16-bit DOS under DOSBox in image
  `rebrew/borland:3.1-win16`; TCC.EXE's Borland 16-bit OMF parses via
  `rebrew.formats.omf16`; vendored from archive.org `turboc3.1_202112`;
  `compile_and_compare` returns EXACT against a TCC-built object.
- `borland-2.0`: Turbo C 2.0, 16-bit DOS under DOSBox; tree
  `recompile-toolchains/borland/2.0-win16` assembled from archive.org
  `turboc20` floppies; image `rebrew/borland:2.0-win16`, in the smoke gate.
  diec reports this 1988/89 compiler as "Borland C/C++ 1991". C89-strict
  (rejects `//`), so skeletons use `/* */` markers.
- `ido-5.3`/`ido-7.1`: SGI IDO reimplementations, MIPS-II big-endian (N64);
  native-Linux images `rebrew/ido:5.3-n64` / `rebrew/ido:7.1-n64` from
  sha256-pinned decompals/ido-static-recomp v1.2 release assets; the recomp
  `cc` runs natively (no wine); in the smoke gate, objects byte-identical
  across runs.

**Every registry toolchain with a pinned source has a verified containerized
path.** No fallback to host-installed Wine/DOSBox; unshare uses the admitted
image filesystem. The Delphi whole-program API requires an image.
`rebrew toolchain smoke` gates byte-reproducibility for every image-backed
profile with a golden object hash. Pre-ANSI `msc-3.0` and `msc-4.0` compile a
K&R form of the smoke source (`kr.c`).

**Source drift** (`rebrew toolchain check-updates`): every GitHub-codeload pin
(archaic-msvc, archaic-toolchains, itsmattkc) records its source commit; the
checker compares it with the live head via the GitHub API (no download): the
branch's for a `refs/heads/<branch>` URL, the default branch's (`HEAD`) for a
commit URL (every codeload pin's form from recompile-toolchains 1.18.0 on). A
changed upstream (for example a preservation fix) reports `DRIFTED`. `rebrew
toolchain update` downloads that head's archive (`tar.gz/<commit>`) to report
the new pin. A `Last-CI-build` release tag is re-downloaded and re-hashed,
as are the dated Open Watcom `ow-snapshot` assets (a rolling name under a
versioned tag). Every other pin (decomp.me / archive.org payloads,
16-bit media in the recompile-toolchains checkout) is immutable and
reported as static, as is a profile whose name carries its pinned commit
(`ack-6.2-7afa32a-linux386`): a later commit is a new profile. Scheduled workflow and token mapping: [CI.md](CI.md).

Pins belong to recompile-toolchains: rebrew reads its generated
`toolchains.json`, vendored byte for byte as
`src/rebrew/compiler/toolchains.json` from release `TOOLCHAINS_RELEASE` and
checked against `TOOLCHAINS_MANIFEST_SHA256`
(`src/rebrew/compiler/toolchain_data.py`) on every read. To re-pin: `rebrew
toolchain update <name>` prints the new sha256 and commit; set them in
recompile-toolchains' `sources.json`, run `make generate docs` there, release,
copy the release's `toolchains.json` over the vendored file, and update both
constants. `rebrew toolchain vendor`, `build` and `smoke --print-goldens`
rebuild the host tree, image and smoke golden. rebrew edits no file in the
recompile-toolchains checkout except host trees `vendor` assembles. Image
swaps are transactional: a failed build/pull restores the previously
registered image under the tag.

> **Headless by construction:** shipped Windows/DOS profiles use the image
> runtime through Docker/Podman or, for supported MSVC or Borland Wine profiles, unshare;
> no desktop window or host `DISPLAY`. No shipped image-backed profile reaches
> the host Xvfb path (`rebrew/compiler/headless.py` serves a plugin toolchain
> registered without an `image` whose command is `wine`). Images set
> `WINEDEBUG=-all` and a Wine prefix; unshare gives each run a private overlay.
>
### PE loaders

Set `REBREW_RUNNER=wine|wibo|zine` to choose the loader inside the toolchain
image, including under unshare. MSVC and GameCube/Wii `mwcc-*` default to
Wine; `mwccarm-*`, `mwccpsp-*`, `mwccps1-*`, `mwccdc-*`, most `mwcps2-*`, and `gcc-*-sn*` to Wibo.
Wine is most compatible. Wibo starts faster but some tools fail, including
MSVC 6.0 debug builds that write a PDB. VC6 can also emit other code under
wibo 1.2.0 than under Wine, because its heap reuses memory in another order.
Use one loader for the build and for `test` and `verify`.

After changing loaders, use a fresh CMake build tree or rebuild. Object and
verdict caches distinguish the loader. CMake warm sessions apply to Wine.
Remote Recompile must advertise `pe-runner`. Zine needs an image that
includes it; Zine 0.10.0 can fail MSVC 6.0 `/VERSION` and DLL export links.

VC6 can emit other code for unchanged input, probably because some of its
choices follow the order in which the heap hands freed memory back. Two cases
are measured with `msvc-6.0-sp5-pp`: wibo with `/W3` or `/W4` compiled one
function to 54 bytes that takes 52 under Wine or without the flag, and one Wine
batch of many files stored an object that 108 later batches and every single
compile contradicted. When a verdict falls without a change of its inputs, run
`rebrew cache clear`, then compile that file alone with
`REBREW_RUNNER=wine rebrew test FILE`.

`rebrew doctor` reports a host Wibo binary (informational); `rebrew toolchain
install-wibo` downloads it without changing image-backed configuration.

**Image layout convention** (Godbolt-style): Dockerfiles at
`<family>/<version>-<arch>/Dockerfile` in the recompile-toolchains checkout
produce `rebrew/<family>:<version>-<arch>`. The top-level directory is the
**unversioned compiler family** (`msvc/`, `delphi/`, `watcom/`); version and
target architecture live in the subdirectory and tag, so `msvc/6.0-win32/`,
`msvc/1.52-win16/`, or a future `msvc/6.0-windows-x86/` coexist unambiguously.

**Base images.** `rebrew toolchain build` resolves the Dockerfile's `FROM`
(including a default `ARG BASE_IMAGE`) and builds local Rebrew bases oldest
first. A `rebrew/` base with no Dockerfile in the checkout must already exist
locally; the build refuses to pull it under that tag. Every build the command
runs passes `--pull=false` (`docker build --pull` is a boolean, so that is
the spelling every runtime reads as never-pull): a missing local base fails
the build instead of being fetched under the tag, and a stale local base is
not silently reused. The digest-pinned distribution base at the bottom of
the chain is still pulled by its Dockerfile `FROM`. `rebrew/base:1.0` supplies Wine, Wine32,
DOSBox, download tools, `WINEDEBUG=-all`, `WINEPREFIX=/opt/wineprefix`, and
`SDL_VIDEODRIVER=dummy`; toolchain images add compiler and wrapper. Vendored
files sit at the version directory's top level so host and image share the
layout.

**Common wrapper helpers**: `base/wrapper-common.sh` (recompile-toolchains
checkout) holds the shared entrypoint machinery (`rebrew_pick_source` finds
the readable source in MSVC-style flags-first argv, `rebrew_dosbox_run` is the
headless DOSBox sandbox, `rebrew_copy_back` copies artifacts back); each
wrapper (`cl`, `cl16`, `dcc`) sources it rather than re-implementing the
sandbox.

**Image entry convention:** every image's `ENTRYPOINT` *is* the compiler
wrapper (`cl`, `cl10`, `cl15`, `cl16`, `tcc`, `bcc`, `wcc`, `wcc386`, `dcc`,
`gcc`, `clang`, `cc`, `mingw`), published as `ToolchainSpec.image_entrypoint`.
The docker runner passes it with `--entrypoint` immediately before the image,
so a consumer overriding the entrypoint names the same wrapper. The wrapper
dispatches to the real compiler (`rebrew_run` for wine images, DOSBox for
16-bit), mirroring Godbolt's "image = toolchain + wrapper" model.

Notes:

- **Watcom** (`wcc386`) emits **OMF**, converted to COFF via an **objconv** you
  supply under `tools/objconv` (gitignored, not shipped; build it with
  `make build-objconv OBJCONV_DIR=<checkout>` at the Makefile pin) and parsed by LIEF
  transparently; 32-bit OMF byte-matching is enabled. `profile =
  "watcom-2.0-win32"` compiles through the toolchain runner in
  `rebrew.compiler.compile` (`-fo=`/`-I` flags, docker image), so `rebrew
  test`/`verify` work. `profile = "watcom-2.0-win16"` (16-bit DOS `wcc`, image
  `rebrew/watcom:2.0-win16`) uses the same runner with wcc flags
  (`-fo=`/`-I`/`-zq`, no `-c`: wcc16 rejects it with E1073); objects parse via
  the omf16 decoder, giving 16-bit DOS/Watcom compile+compare (verified:
  `compile_and_compare` returns RELOC 100% against a wcc-built object; the
  chkstk call reloc slot masks correctly).
- **Borland C++ 4.5/5.0 (bcc32)**: the fully surveyed `turbo-c-v-4.5` CD has
  207 `.PAK` **Quantum** archives (extractable with
  `recompile-toolchains/delphi/1.0-win16/source/pak_extract.py`); `.CA1`/`.CA2`
  containers embed a Quantum stream at offset 5 (`[count u32][DS\0Z …]`;
  TCW.CA1 = TCW IDE + DLLs). **The CD carries no compiler binary** (no
  BCC32/BCC/TLINK; Windows-IDE-only release). Extraction is deferred until the
  **Borland C++ 4.5/5.0 floppy set** (a different archive.org item) is
  sourced.
- **Symantec C++ / Zortech C++**: detected as family hints. Intel C++ has
  the `icc-5.0.1-010525z` profile.

### Reproducible, self-contained builds

Every toolchain image builds **reproducibly from a clean checkout with only
docker** (no host files):

- **Base** (`base/` in the recompile-toolchains checkout, `rebrew/base:1.0`)
  pins the debian digest, so apt resolves the same snapshot every build.
- **Downloads are SHA-256-verified** (for example the `msvc-6.0` tarball, the dated
  Open Watcom snapshots above, the Borland InstallShield payload); a changed
  source fails the build.
- **The six 16-bit `archaic-toolchains` profiles** (msvc-1.0/1.5/1.52,
  borland-2.0/3.1, delphi-1.0) download the pinned `archaic-toolchains`
  codeload tarball their image builds from, sha256-verified and extracted
  with the wrapper directory stripped. `rebrew toolchain vendor <name>`
  reproduces that tree without user-supplied media; for delphi-1.0 it renames
  `delphi-lib/` to `DELPHI/LIB`, the path DCC.CFG and the Docker wrapper use.
- Extraction tolerates 7z warning exits but **verifies the compiler binary
  exists**, so a bad extraction fails loudly.
- All images carry **OCI provenance labels** (source/license/title).

`rebrew toolchain smoke` is the **byte-reproducibility gate**: it compiles a
fixed source in each image with deterministic inputs (fixed work dir and
source mtime, since OMF/COFF objects embed both) and checks the object sha256
against golden bytes. First it checks the object's machine: an ELF or COFF
object whose machine (ELF `e_machine` and class, COFF machine type) differs
from the profile's declared target (catalogue row `arch`; `bits` from the
registry where set, else the row) is `MISMATCH (writes <arch>/<bits>,
declared <arch>/<bits>)` and fails regardless of its golden, since no target
of the profile can match it (`msvc-9.0-sp1` wrote IA-64 objects under an x86
name). 16-bit x86 profiles and other object formats are unchecked. A bare
run skips withdrawn profiles and profiles with neither an image nor a
vendored host tree, but a named withdrawn profile is refused and a named
profile with neither an image nor a host tree fails as infrastructure; a
run where every target is skipped fails with exit 2 instead of passing.
Recipes mask volatile fields such as COFF timestamps and Turbo C 2.0 / 3.1
COMENT ticks. Without a profile argument, the command iterates the built-in
recipe table. An earlier local `borland-2.0` image differed from its
recorded golden. After bumping a pinned source (new tarball/snapshot),
`rebrew toolchain smoke --print-goldens` regenerates the masked hashes
WITHOUT comparing: run it twice, confirm stable hashes, then paste them
into `SMOKE_GOLDEN` in `src/rebrew/toolchain_cli/smoke.py`.

For a new or overlay profile without a golden, select a compatible built-in
recipe explicitly:

```bash
rebrew toolchain smoke msvc-6.0-sp5-crt --fixture msvc-6.0-sp5 --print-goldens --json
```

`--fixture` reuses the source, compiler flags and timestamp mask. It requires
a named profile and `--print-goldens`; no expected hash is inherited and the
golden table is unchanged. Missing recipes, missing runners and nonzero
compiler exits are infrastructure failures. Existing output is removed before
each compile so a stale object cannot pass.

Exit code: `1` when an object mismatches its golden (image drift, the finding
this gate surfaces), `2` when a toolchain could not run (missing image, docker
timeout, no object), when a named profile has neither an image nor a vendored
host tree, or when a run decides nothing because every target was skipped.
`--json` reports the same split in `{"results": …,
"passed": false}`.

`rebrew toolchain vendor <name>` assembles the **host tree** from the image's
pinned source (sha256-verified download) into
`<family>/<version>-<arch>/source` in the recompile-toolchains checkout, so
host trees and containers are byte-identical. Layout rule:

- **MSVC 6.0 keeps the `VC98/` master layout**: the pinned `msvc600` source
  (archaic-msvc) already ships `VC98/` (`VC98/Bin/CL.EXE`, matching the
  canonical config paths and legacy `tools/MSVC600/VC98/...` references), so
  `vendor` applies no wrap. The decomp.me mirrors (flat `Bin/Include`, no
  `Lib`) are compile-only: `rebrew doctor`'s missing-lib-path warning is
  expected and harmless for `/c` object builds.

### Toolchain Detection (doctor alignment check)

`rebrew doctor`'s "Toolchain alignment" check guesses what built the target
and warns when the configured `[compiler] profile` cannot byte-match it.
`rebrew toolchain detect <binary>` exposes the detector standalone, outside
any project ("what built this exe?" before onboarding); inside a project it
also reports whether the configured profile can byte-match (`--json`
machine-readable). Layers, best-first:

1. **The `.comment` section** of an ELF file: GCC and Clang write their name and
   version there ("GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0" is GCC 13.3.0).
   When it names one of them, Detect It Easy does not run. A program built with
   Clang names GCC too, for the startup files of the C library, and is `clang`.
   Several compilers or versions give the confidence `medium`, and the version is
   the newest. Without the section, a GCC version of Detect It Easy below 5 becomes
   "GCC 5 or later" when the file has names of the libstdc++ of GCC 5 (`__cxx11`,
   `GLIBCXX_3.4.21` and later).
2. **Detect It Easy** (`diec -j --heuristicscan`): strongest signatures for
   MSVC (per-version, for example `12.00.9782` = MSVC 6.0), Borland/Delphi, linkers.
   Used when `diec` is on PATH or vendored at `tools/diec/diec` with its
   bundled libraries in `tools/diec/lib/`. Supported: Detect It Easy 4.0
   (release `4.0.0`, https://github.com/horsicq/DIE-engine/releases/tag/4.0.0;
   Arch package `detect-it-easy-bin`); 3.x unsupported. Without it, evidence
   records `Detect It Easy not available` and other backends decide.
3. **PDB** (`llvm-pdbutil`), when a sibling `.pdb` exists: the `S_COMPILE3`
   record carries the compiler version and may include symbolic CodeView
   flags (compilation attributes). A `.zig-cache` module path identifies Zig.
4. **PE metadata** (Rich header / linker version / CRT imports): the strongest
   **per-version** MSVC fingerprint, no external tool. LINK.EXE's Rich header
   records the compiler front/back-end build; with the optional-header linker
   version it pins the exact compiler (for example linker 6.0 + C1 9782 =
   `12.00.9782` = `msvc-6.0-sp6`; VC 6.0 SPs are distinct C1 builds: 8168 RTM,
   8447 SP3, 8966 SP5, 9782 SP6). VC 2.0-4.2 linkers write no Rich header; the
   linker version alone names the version (2.50 -> VC 2.0, 3.0 -> 4.0, 3.10 ->
   4.1, 4.20 -> 4.2; a bare 2.x is ambiguous with MinGW). The msvcpX.dll
   import (msvcp60/70/71/80/90/100) is a secondary binder. Runs after PDB (a
   PDB-reported family wins) but before codegen heuristics (version-exact
   beats a family guess). The detector suggests the **version-exact** profile
   (`suggested_profiles`, for example `msvc-6.0-sp6`), and `profile_matches_detection`
   flags a configured profile that cannot byte-match (different MSVC version =
   different codegen) before the first compile. A withdrawn exact profile
   falls back to the linker era, as for an unknown build. C1 30729 (VC 2008
   SP1) suggests the offered `msvc-9.0` profile: a compiler candidate, not an
   established byte match.
5. **Structural heuristics**: `.buildid` and `.eh_frame` sections, GNU `0f 1f` nops vs MSVC
   alignment nops / int3 padding, imports, Delphi RTL strings, GCC
   arg-passing era (pre-8 push style vs modern accumulate style).
6. **MSVC optimization fingerprint**: `.text` wrapper-call codegen identifies
   the build's optimization level: `/O2` (load-first `mov eax,[esp+4]; push
   eax` + `add esp,N`) vs `/O1` (push-[mem] `push dword [esp+4]` + `pop
   ecx`), or `mixed` when both appear (per-file /O overrides, common in MS
   products, for example Win2K's mspaint). The wrong level silently breaks
   byte-matching at every wrapper call site. Feeds `rebrew binary analyze`
   (Optimization line), `rebrew init` (seeds compiler cflags), and a `rebrew
   doctor` "Optimization level" check that warns on mismatch and points mixed
   builds at per-function flag sweeps.

   **Pre-6.0 constant-caching fingerprint** separates the MSVC compiler era:
   MSVC 4.x/5.0 hoist a small loop-invariant constant into a callee-saved
   register and store via it (mov ebx,imm32 then mov [mem],ebx); MSVC 6.0
   emits mov [mem],imm32 immediates. `src/rebrew/toolchain_detect/` counts
   store-via-reg sites and, on a strong signal, appends "(pre-6.0
   constant-caching codegen; compiler may be MSVC 4.x/5.0)" to the version
   hint, even when DIE names era 12.00 (MSVC 6.0), since compiler and
   CRT/linker eras are independent fingerprints. Example: the Europa 1400
   server (guild-rebrew) player-init loop caches 1000 in ebx, which neither
   vendored 6.0 compiler (RTM, C1 8168, or SP6, C1 9782) produces; only MSVC
   4.2/5.0 does, so such loops need msvc-5.0/msvc-4.2, not msvc-6.0.

   **Codegen fingerprint catalog**: every byte-level fingerprint the detector
   uses (VC 7.0+ `lea esp,[esp]` loop-alignment nops, rep movs/stos inlining,
   magic-number division, SSE2 vs x87 FPU, `rep ret` GCC idiom, stack-probe
   symbols `__chkstk` / `___chkstk_ms` / `__aNchkstk` / `__CHK`, 16-bit MZ
   entry-code scan) is documented per compiler version (verified byte
   patterns, cross-version deltas, "100% unique" markers) in
   [codegen/](codegen/README.md). Add new fingerprints to the per-version file
   there first, then wire them into `src/rebrew/toolchain_detect/`.


### Per-Function Toolchain Override

A target built with **mixed** MSVC versions (for example the Europa 1400 server:
mostly 6.0, scattered 4.2/5.0-compiled files) cannot be byte-matched by one
compiler. `rebrew test`/`verify`/`diff`/`match` honor a per-function
toolchain:

- `rebrew test <va> --toolchain msvc-5.0` compiles that function with MSVC
  5.0 (image `rebrew/msvc:5.0-win32`) and can persist the choice to
  `rebrew-functions.toml` (`toolchain` field, same lifecycle as `cflags`).
  Use `--no-promote` while comparing candidates. A saved override lets
  `verify` and `test --all` reuse the profile.
- The normal annotation pipeline reads the value (`merge_into_binding`
  overlays it onto the parsed function), so every compiling tool (test,
  verify, diff, prove, match, the GA, flag sweeps) uses the override.
- CLI `--toolchain`/`--cflags` take precedence; the override fills the
  fallback chain (per-function metadata → nearest `rebrew-libraries.toml` →
  project defaults).
- The compile cache keys on the admitted image id (the tag is display
  metadata), flags and the include-dir closure, so different images never
  share entries. A compile whose image id cannot be read is not cached.
- **Execution stays image-backed.** The override selects a different image;
  the configured backend and its profile restrictions still apply. An
  msvc-5.0 override uses `rebrew/msvc:5.0-win32`, whose compiler loads its
  own matching C1.DLL/C2.DLL. The old host-Wine per-override retargeting of
  `WINEPATH`/`INCLUDE`/`LIB`/`PATH` (`vendored_msvc_env`) is gone. ADR-008
  records the original Docker standardization.

To compare toolchains, run `rebrew test <va> --toolchain <name> --no-promote
--json` per function and compare match counts; names are registry ids
(`msvc-5.0`, `msvc-4.2`, `msvc-6.0`, …) from `rebrew toolchain list`. Quick
triage: a loop caching a small constant in ebx, esi, or edi (the pre-6.0
constant-caching fingerprint) is a reason to try MSVC 4.x or 5.0.

The alignment check fails when the detected family has no compatible profile
and passes with a warning for families that may only match
structurally (Zig under `mingw-16.2.0`). GCC is the family `mingw` on a PE file
and `gcc` on any other. The `gcc` and `clang` profiles of the table build for x86-64 ELF.
There rebrew suggests the profile with the major version that the file names (`gcc-12.3.0`
for GCC 12.2.0), and `gcc-14.2.0` or `clang-18.1.8` when none has it. For
another architecture and for Mach-O rebrew suggests none, and the check passes for a
profile outside the table, such as `gcc-2.95.2-ps1`. It is **arch-aware**: a 16-bit
NE/DOS binary (for example Windows 3.x games) accepts only profiles with registry
`bits = 16` (for example `msvc-1.52`, `borland-3.1`, `delphi-1.0`; `watcom-2.0-win32`'s
wcc386 is 32-bit). `msvc-6.0` on an NE project passes the family check but
would silently yield `COMPILE_ERROR` for every function; the arch check
catches it, and `doctor` names the 16-bit profiles to choose from. See
`profile_matches_detection` in
[`rebrew.toolchain_detect`](../src/rebrew/toolchain_detect/__init__.py).

### Extending the registry (third-party / project-local toolchains)

`rebrew.toolchains` is a setuptools entry-point group of zero-arg callables
returning `dict[str, ToolchainSpec]`, so an installed package can add
compilers without editing rebrew. Packaged profiles are the base registry; a
duplicate name between any two sources raises `RegistryError`
(`src/rebrew/registry.py`).

Unpackaged project-local toolchains are TOML files in the directory named by
`REBREW_TOOLCHAIN_OVERLAY_DIR`, each holding one or more `name = { … }`
tables of `ToolchainSpec` fields:

```toml
# /path/to/overlay/mytc.toml
[mytc]
image = "rebrew/custom:1.0-win32"
binary = "mycc"
flags_style = "posix"
obj_ext = ".o"
```

Declaration errors: unknown spec fields, `flags_style` outside
`msvc`/`posix`, `arg_style` outside `msvc`/`posix`/`dos`/`borland`/`watcom`.
A name colliding with a packaged toolchain raises `RegistryError`.
`arg_style` is the input/output argument dialect (`msvc` = `/Fo`, `posix` =
`-c -o`, `dos` = source first, `borland` = `-c` + source-stem object,
`watcom` = `-fo=`/`-zq`), defaulting to what `flags_style` implies; declare it
only when the call differs from the flag syntax. Either mechanism yields a
first-class profile, usable in `rebrew-libraries.toml`, per-function
metadata, and `rebrew test --toolchain`. `rebrew toolchain list` reports
provenance (`origin`: `packaged`, `entry-point:<module>`, or `data-file
<path>`; the human table shows the column only when a non-packaged toolchain
exists); `rebrew doctor`'s Cache check reports an unregistered `[cache]
backend` before the first compile.

Extension points completing a plugin toolchain's integration:

- **`rebrew.flag_sets`**: GA sweep axes. Zero-arg callable returning
  `dict[profile, (Flags, tiers)]` (tiers = `{tier: [axis ids]}`, `"full":
  None` = all axes). Without one, `rebrew match flags` refuses a posix-style
  profile rather than compile invalid combinations; an MSVC-style profile
  falls back to the `msvc-6.0` axes.
- **`rebrew.toolchain_detectors`**: detection-family alignment. Zero-arg
  callable returning `dict[family, list[profile]]`; `rebrew doctor`'s family
  check and `rebrew init --guess-compiler` then accept the profile for that
  family (for example an MSVC-derivative plugin declaring `{"msvc": ["mytc"]}`). A
  family the packaged table marks un-matchable becomes matchable once a
  plugin declares profiles for it.
- **`rebrew.binary_detectors`**: novel compiler families. A callable `(path)
  -> ToolchainInfo | None` runs when every packaged backend (DIE/PDB/PE
  metadata/heuristics) leaves the family unknown; the first non-None result
  supplies the family, which flows through the alignment table above. With
  `toolchain_detectors`, a novel compiler is detectable end-to-end: `rebrew
  toolchain detect` names it and doctor/init accept its profiles.
- **`rebrew.library_presets`**: known-library build settings. Zero-arg
  callable returning `dict[name, {toolchain, cflags}]`; `library = "<name>"`
  in a `rebrew-libraries.toml` fills missing fields from it.
- **`rebrew.msvc_versions`**: version-exact MSVC matching. Zero-arg callable
  returning `dict["build:<n>" | "linker:<M>.<m>", list[profile]]` (for example
  `{"build:8168": ["mytc"]}`); the profiles join `suggested_profiles` for
  that build/linker era, so doctor's check of the MSVC build accepts
  an MSVC-derivative plugin for its exact build (union per key: a build
  number is evidence, not an identity).
- **`rebrew.binary_loaders`**: novel container formats. A callable `(path,
  fmt) -> BinaryInfo | None` runs when LIEF cannot parse the file (NE/MZ are
  native); the first `BinaryInfo` result wins. A loader or detector that
  raises or returns another type is skipped with a warning.

A registered toolchain declaring `bits = 16` (entry-point or overlay TOML)
joins the 16-bit arch-alignment set: accepted on x86_16 DOS/NE targets and
flagged on 32/64-bit binaries, like packaged 16-bit profiles. Plugin CLI
commands (entry-point groups `rebrew.commands` / `rebrew.multicommands`)
appear under a separate `Plugins` help panel.

`rebrew.flag_sets` and `rebrew.library_presets` are tuning data: a provider
may override a packaged name. `rebrew.toolchain_detectors` extends packaged
family sets (union).

#### Local Borland 5.0 through Wine

To use your own Borland 5.0 install on Linux, create an executable launcher
at `/absolute/project/tools/bcc32-wine`, adjusting paths for your install.

```sh
#!/bin/sh
exec /usr/bin/wine /absolute/project/tools/BC5/BIN/bcc32.exe "$@"
```

Save `borland.toml` in the `REBREW_TOOLCHAIN_OVERLAY_DIR` directory. Omitting
`image` selects the native runner (the packaged `borland-5.0` profile uses a
container).

```toml
["borland-5.0-local"]
binary = "bcc32-wine"
host_path = "/absolute/project/tools"
flags_style = "posix"
arg_style = "borland"
bits = 32
```

Set these fields in `rebrew-project.toml`, keeping other compiler settings.

```toml
[compiler]
profile = "borland-5.0-local"
command = "./tools/bcc32-wine"
includes = "tools/BC5/INCLUDE"
```

```bash
chmod +x tools/bcc32-wine
export REBREW_TOOLCHAIN_OVERLAY_DIR="$PWD/overlay"
rebrew test src/example.c --toolchain borland-5.0-local --no-promote
```

Use local execution with no Recompile URL. Rebrew runs the launcher from a
staging directory and searches the original source and configured include
directories. Run `rebrew cache clear` after replacing Wine or Borland without
changing the launcher.

### Archived MSVC Toolchains (additional MSVC versions)

The most complete collection is the **`archaic-msvc`** GitHub org: one repo
per compiler version, VC 2.0 through VC 10.0 (every VC 6.0 SP level, VC 5.0 +
SPs, VC 7.0/7.1, VC 8.0/9.0/10.0). `rebrew toolchain vendor <name>` fetches
and verifies a profile's pinned tree (repo names in the matrix below).

### The MSVC 1.0–11.0 matrix

Selected MSVC profiles through 11.0. Each row has a `ToolchainSpec` + pinned
sha256 source (`rebrew toolchain vendor <name>` assembles the host tree;
`rebrew toolchain build <name>` builds `rebrew/msvc:<version>-<arch>` from the
same tarball), a config/init/detect profile, and a smoke-gate golden.

**Standalone use**: the docker build source is
[`maci0/recompile-toolchains`](https://github.com/maci0/recompile-toolchains)
(Dockerfiles, wrappers, shared `base` image, pinned-source manifest
`sources.json`); images download SHA-256-pinned sources. The six classic
16-bit profiles use the `archaic-toolchains` archives under
[reproducible builds](#reproducible-self-contained-builds). Rebrew's
`toolchain build`/`vendor` use a checkout of that repo: the sibling directory
by default, overridable via `REBREW_TOOLCHAINS_DIR`. A missing checkout errors
with `git clone https://github.com/maci0/recompile-toolchains ../recompile-toolchains`;
a git checkout not at the vendored release tag `v<TOOLCHAINS_RELEASE>` is
refused until checked out there. Any tool (for example a `recompile`-style
compiler-as-a-service) can build or pull these images without rebrew.

| Profile | Version | CL.EXE | Compiler | Source | Runtime |
|---|---|---|---|---|---|
| `msvc-1.0` | 1.0 (1992, 16-bit) | n/a | 16-bit Phar Lap | `archaic-toolchains/msvc10` | DOSBox |
| `msvc-1.5` | 1.5 (1993, 16-bit) | n/a | 16-bit Phar Lap | `archaic-toolchains/msvc15` | DOSBox |
| `msvc-1.52` | 1.52 (1995, 16-bit) | n/a | 16-bit Phar Lap | `archaic-toolchains/msvc152` | DOSBox |
| `msvc-2.0` | 2.0 (1994) | 9.00 | first 32-bit | archaic-msvc `msvc200` | docker |
| `msvc-2.1` | 2.1 (1994) | 9.10 | also the 2.2 compiler | archaic-msvc `msvc210` | docker |
| `msvc-4.0` | 4.0 (1995) | 10.00.5270 | | `archaic-toolchains/msvc400` | docker |
| `msvc-4.1` | 4.1 (1996) | 10.10.6038 | | archaic-msvc `msvc410` | docker |
| `msvc-4.2` | 4.2 (1996) | 10.20 | | archaic-msvc `msvc420` | docker |
| `msvc-5.0` | 5.0 (1997) | 11.00.7022 | | archaic-msvc `msvc500` | docker |
| `msvc-5.0-sp1` | 5.0 SP1 | 11.00.7022 | (same CL) | archaic-msvc `msvc500sp1` | docker |
| `msvc-5.0-sp2` | 5.0 SP2 | 11.00.7022 | (same CL) | archaic-msvc `msvc500sp2` | docker |
| `msvc-5.0-sp3` | 5.0 SP3 | 11.00.7022 | (same CL) | archaic-msvc `msvc500sp3` | docker |
| `msvc-6.0` | 6.0 (1998) | 12.00.8168 | RTM..SP3 | archaic-msvc `msvc600` | docker |
| `msvc-6.0-sp1` | 6.0 SP1 | 12.00.8168 | (same CL) | archaic-toolchains `msvc600_sp1` (RTM + SP1 fixes; SP1 payload not preserved) | docker |
| `msvc-6.0-sp2` | 6.0 SP2 | 12.00.8168 | (same CL) | archaic-toolchains `msvc600_sp2` (RTM + official SP2 payload) | docker |
| `msvc-6.0-sp3` | 6.0 SP3 | 12.00.8168 | (same CL) | `archaic-toolchains/msvc600_sp3` | docker |
| `msvc-6.0-sp4` | 6.0 SP4 | 12.00.8804 | | archaic-toolchains `msvc600_sp4` (headers/libs + Bin) | docker |
| `msvc-6.0-sp5` | 6.0 SP5 | 12.00.8804 | (same CL) | archaic-msvc `msvc600_sp5` | docker |
| `msvc-6.0-sp6` | 6.0 SP6 | 12.00.8804 | (same CL) | archaic-msvc `msvc600_sp6` | docker |
| `msvc-6.0-win9x` | 6.0 (Win9x target) | 12.00.8168 | distinct C2.DLL, wine runtime | vendored `msvc/6.0-win9x-win32` | docker (wine) |
| `msvc-7.0` | 7.0 (2002) | 13.00.9466 | VC 7.0 RTM, canonical `7.0-win32` dir | archaic-msvc `msvc700` | docker |
| `msvc-7.0-rtm` | 7.0 RTM | 13.00.9466 | true 7.0 | archaic-msvc `msvc700` | docker |
| `msvc-7.0-sp1` | 7.0 SP1 | 13.00.9466 | (same CL) | archaic-msvc `msvc700_sp1` | docker |
| `msvc-7.1` | 7.1 (2003) | 13.10.3077 | | archaic-msvc `msvc710` | docker |
| `msvc-7.1-sp1` | 7.1 SP1 | 13.10.6030 | | archaic-msvc `msvc710_sp1` | docker |
| `msvc-8.0` | 8.0 (2005) | 14.00.50727 | | archaic-msvc `msvc800` | docker |
| `msvc-8.0-sp1` | 8.0 SP1 | 14.00.50727.762 | | archaic-msvc `msvc800_sp1` | docker |
| `msvc-9.0` | 9.0 (2008) | 15.00.21022 | | archaic-msvc `msvc900` | docker |
| `msvc-9.0-sp1` | 9.0 SP1 | 15.00.30729 (Itanium) | withdrawn: the image compiles for Itanium | archaic-toolchains `msvc900_sp1` | docker |
| `msvc-10.0` | 10.0 (2010) | 16.00.30319 | | archaic-msvc `msvc1000` | docker |
| `msvc-10.0-sp1` | 10.0 SP1 | 16.00.40219 | | archaic-msvc `msvc1000_sp1` | docker |
| `msvc-11.0` | 11.0 (2012) | 17.00.50522 | | archaic-msvc `msvc1100` | docker |

Notes:

- **`msvc-1.5`/`msvc-1.52` (16-bit)** compile through their `cl15`/`cl16`
  image wrappers (DOSBox in the image) to 16-bit OMF decoded by
  `rebrew.formats.omf16`; verified end-to-end (VC 1.5 produces a parseable
  `push bp`-style function object).
- **`msvc-1.0` (VC 1.0)** compiles end-to-end: tree assembled from the
  WinWorld 3.5" floppy set (SZDD payload decompressed, pinned tarball).
  CL.EXE, a Phar Lap TNT DOS-extender (PE32), runs headless under DOSBox in
  the image (`cl10` wrapper) and emits 16-bit OMF decoded by
  `rebrew.formats.omf16`; smoke-gated and verified (its smoke object is
  byte-identical to 1.5/1.52's, the shared 16-bit codegen).
- **Service packs share compiler binaries**: VC 6.0 is **12.00.8168 through
  SP3** (RTM..SP3 driver byte-identical, sha `c2eed74a…` in the pinned
  `msvc600` tarball; the legacy vendored tree carries the `91ca0dde…` build
  of the same version) and **12.00.8804 from SP4 on**, verified against the
  official **Visual Studio 6 SP4 CD** (archive.org item
  `microsoft-visual-studio-6-sp4-x05-78387-x05-78367d1-2000-microsoft-cd`,
  part numbers X05-78387 / X05-78367D1), whose `vc98/bin/cl.exe` is exactly
  12.00.8804, the binary SP4/SP5/SP6 carry (sha `1bf99f20…`).
- **SP1/SP2/SP3 profiles**: these changed no compiler binaries or include
  headers (verified from the official SP2 disc payload), only CRT/MFC
  sources+libs and runtime DLLs, so `msvc-6.0-sp1` and `msvc-6.0-sp2` share
  msvc-6.0's byte-identical smoke object. The `msvc-6.0-sp1` tree is a
  reconstruction (RTM + SP1-fixed files from the cumulative SP2 payload)
  because no public archive preserves the standalone SP1 payload
  (`VSE600SP1.EXE`); see the repo README. `msvc-6.0-sp4` carries SP4
  headers/libs + the 8804 compiler (decomp.me `msvc6.4` Bin, sha-verified
  byte-identical to the SP4 CD).
- **VC 2008 SP1 withdrawn**: the inspected `VC/bin/cl.exe` reported
  15.00.30729.01 and wrote IA-64 objects (COFF machine `0x0200`); it returns
  only with the x86 SP1 compiler. CLI behavior:
  [withdrawn compilers](#withdrawn-and-uninstalled-compilers).
- **VC 11.0**: `msvc-11.0` is VS 2012 (cl.exe 17.00.50522); `msvc-12.0-u4`
  is Visual Studio 2013 Update 4.
- **Retired names**: aliases `msvc6.3` / `msvc6.6` are gone (now
  `msvc-6.0-sp3` / `msvc-6.0-sp6`); a config naming them is an unknown
  profile and fails to load. `msvc6.3` still appears in doctor's legacy-path
  download hints, naming the decomp.me tarball, not a profile. `msvc-7.0` and
  `msvc-7.0-rtm` both build the VC 7.0 RTM compiler (13.00.9466) from
  `msvc700`, into `7.0-win32` and `7.0-rtm-win32`; the 13.10.3077 build is
  `msvc-7.1`.

#### Historical decomp.me compiler mirrors

Vendored MSVC trees use `bin/cl.exe`, `include/`, and `lib/`, with casing
that varies by version. Earlier `msvc-5.0` (11.00.7022) checks used Microsoft
VC5.0 product binaries such as `BIND.EXE`.

The recorded decomp.me Win32 compiler collection came from
`github.com/decompme/compilers` (`platforms/win32/`) and OmniBlade's `msvcwin9x`
release. The preservation release
`github.com/archaic-toolchains/msvc600-win9x/releases/download/2026-11-10/`
copies a subset byte for byte (msvc6.0/6.3/6.4/6.5/6.5pp/6.6/7.0, no `Lib`
directories):

| Version | File | CL version | Notes |
|---------|------|------------|-------|
| msvc6.0 | `msvc6.0.tar.gz` (6.2 MB) | 12.00.x | same SP line as the local master |
| msvc-6.0-sp3-win32 | `msvc6.3.tar.gz` (6.6 MB) | 12.00.8168 | SP3 C1 build 8447. In the [corpus probes](codegen/msvc/msvc-6.md), SP3 generated the same bytes as SP6. |
| msvc-6.0-sp6-win32 | `msvc6.6.tar.gz` (6.6 MB) | 12.00.8804 | **SP4+ driver: distinct from `msvc-6.0`'s RTM..SP3 8168** |
| msvc-7.0-win32 | `msvc7.0.tar.gz` (33 MB) | 13.10.3077 | The mirror contains a 7.1 build. `rebrew toolchain vendor msvc-7.0` assembles the `Vc7/` tree for 13.00.9466 from the current pin. |
| msvc4.x/7.1/8.0 | Absent from this mirror snapshot | n/a | |

The archives have flat paths; the base profile's vendored tree is
`recompile-toolchains/msvc/6.0-win32/source/VC98/`.

- msvc-6.0-sp3-win32/6.6: `Bin/CL.EXE`, `Include/`, **no `Lib/`** (compile-only; link with
  a full toolchain's Lib, for example the master's).
- msvc-7.0-win32: `Bin/cl.exe` (lowercase!), `Include/`, `MFC/`, **no `Lib/`**.

Get the base image with `rebrew toolchain pull msvc-6.0` or `rebrew toolchain
build msvc-6.0`; select SP3 or SP6 with `rebrew init --toolchain msvc-6.0-sp3`
or `--toolchain msvc-6.0-sp6`. `tests/test_toolchain_roundtrip.py` checks
`EXACT` against each profile's own image, skipping unavailable images. Manual
round trip: compile a snippet, link against a full toolchain's `Lib`, intake
the result, and `rebrew test` for `EXACT`.

#### Service packs: what differs, and how to tell which one a target used

The seven `6.0` through `6.0-sp6` images use two CL.EXE driver versions and
differing include and library trees. `6.0-sp5-pp` reuses the SP5 12.00.8804
driver under `/opt/msvc6.0-sp5-pp/VC98/Bin`; `6.0-win9x` ships its own 12.00.8168
build under `/opt/msvc6.0-win9x/Bin`. The root column is each profile's
registry `tool_root` (with the image's `Bin`/`bin` casing); the wrapper and
`LIBCMT.LIB` columns are earlier local image measurements.

| Image | CL.EXE | Container toolchain root | Wrapper exports INCLUDE/LIB | LIBCMT.LIB sha256 |
|---|---|---|---|---|
| `rebrew/msvc:6.0-win32` | 12.00.8168 | `/opt/msvc6.0/VC98/Bin` | yes | `1ef9c27b4f76…` |
| `rebrew/msvc:6.0-sp1-win32` | 12.00.8168 | `/opt/msvc6.0-sp1/VC98/bin` | **no** | `1ef9c27b4f76…` |
| `rebrew/msvc:6.0-sp2-win32` | 12.00.8168 | `/opt/msvc6.0-sp2/VC98/bin` | **no** | `1ef9c27b4f76…` |
| `rebrew/msvc:6.0-sp3-win32` | 12.00.8168 | `/opt/msvc6.0-sp3/VC98/Bin` | **no** | No `Lib` in the measured image |
| `rebrew/msvc:6.0-sp4-win32` | 12.00.8804 | `/opt/msvc6.0-sp4/VC98/bin` | **no** | `5dc8e4bc5377…` |
| `rebrew/msvc:6.0-sp5-win32` | 12.00.8804 | `/opt/msvc6.0-sp5/VC98/Bin` | **no** | `28b9f0496237…` |
| `rebrew/msvc:6.0-sp6-win32` | 12.00.8804 | `/opt/msvc6.0-sp6/VC98/Bin` | yes | `a541c95e5ffd…` |

Consequences:

- **Include and library paths.** `run_toolchain` derives `INCLUDE` and `LIB`
  from each profile's `tool_root` via `rebrew.compiler.toolchain.image_msvc_env`,
  as the CMake bridge does. In the earlier builds only the base and SP6
  wrappers set both; without the derived environment, SP1 through SP5
  failed with `C1083` (`score: Infinity`, `0/0`).
  `rebrew match toolchains <seed.c> --toolchains 6.0` also selects
  `msvc-6.0-sp5-crt`, `msvc-6.0-sp5-pp`, and `msvc-6.0-win9x`; to check only
  the seven table rows, add
  `--exclude-toolchains msvc-6.0-sp5-crt,msvc-6.0-sp5-pp,msvc-6.0-win9x`
  and compare their `bytes` counts for the same seed.
- **CRT and code generation.** In those builds, the 8168 (RTM..SP3) profiles
  with a `LIBCMT.LIB` shared one copy; SP4, SP5, and SP6 each had their own,
  differing in the CRT small-block-heap family (`___sbh_*`, `___old_sbh_*`).
  Sweeping a target's near-miss functions, the seven builds produced
  byte-identical objects for all but one function, differing only by
  `obj 2055` versus `obj 2030` between `{SP3, SP4}` and the rest (neither
  matching the target). Sweep near-misses, but do not expect the SP level to
  close a layout or register mismatch.

To identify a target's service pack, compare its CRT function bodies against
each candidate `LIBCMT.LIB` with the member's relocation slots zero-filled:
linked-in library code is byte-identical to the member outside its
relocations, and the variant covering the most target functions built the
binary. `docker cp <container>:/opt/msvc6.0-spN/VC98/Lib .` extracts a
candidate from a container of that profile's image;
`rebrew.formats.archives.parse_archive` reads the archive and
`rebrew.library.gen_flirt_pat.parse_coff_obj` parses member function bodies.
A body matching only one variant pins the pack: for the Guild's `server.dll`
the sbh family matched SP4/SP5/SP6 but not the 8168 builds, and
`___old_sbh_resize_block` (169 B at `0x1001e638`) matched SP5 alone.

Change the registry's `tool_root` together with any Dockerfile install path.

### Provenance & checksums (official releases only)

The [vendored manifest](../src/rebrew/compiler/toolchains.json) records
current sources and full SHA-256 values; `rebrew.compiler.toolchain_data.pinned_sources`
reads the pins the Dockerfiles verify. `rebrew toolchain vendor` refuses a
hash mismatch. `rebrew toolchain smoke` compares eligible builds (including
the 16-bit `msvc-1.0`) with their golden object hashes.

Prefer original Microsoft binaries from `archaic-msvc`; fill gaps from
preservation sources. Some pinned trees combine official payloads or
reconstruct service-pack layouts:

| Profile or release | Provenance |
|---|---|
| `msvc-1.0` | WinWorld `visual-c/1x` Professional 3.5-inch floppy set, preserved in `archaic-toolchains/msvc10` |
| `msvc-1.5` | Archive.org item `en_vc152`, preserved in `archaic-toolchains/msvc15` |
| `msvc-1.52` | Archive.org item `en_vc152_202512`, preserved in `archaic-toolchains/msvc152` |
| `msvc-4.0` | The earlier source was itsmattkc's `MSVC400` snapshot. The current pin uses `archaic-toolchains/msvc400`. |
| `msvc-6.0-sp1` | RTM with SP1 fixes reconstructed from the cumulative SP2 payload |
| `msvc-6.0-sp2` | RTM with the official SP2 payload |
| `msvc-6.0-sp3` | The earlier compiler payload was decomp.me's `msvc6.3`. The current pin uses `archaic-toolchains/msvc600_sp3`. |
| `msvc-6.0-sp4` | SP4 headers and libraries paired with the preserved `msvc6.4` compiler |
| `msvc-6.0-sp5`, `msvc-6.0-sp6` | Full product trees from `archaic-msvc` |
| `msvc-9.0-sp1` | 9.0 tree with the 15.00.30729 compiler from the VS2008 SP1 DVD. The preserved compiler targets Itanium. |

The `archaic-toolchains` repositories also document Borland, Turbo C, Open
Watcom, and Delphi media and checksums.

## 16-bit Windows NE Binaries (native parsing + disassembly + byte matching)

Rebrew natively parses 16-bit Windows 3.x NE executables (MZ stub plus `NE`
header), including games and Delphi 1.0 applications.

1. **NE parsing** (`src/rebrew/formats/ne_loader.py`): MZ `e_lfanew` → NE
   header (segment table with sector math, resident name table = exports,
   module reference + imported names = Win16 imports). Segments become
   `BinaryInfo` sections with synthetic flat VAs `(segment << 16 | offset)`,
   so `load_binary`, `extract_raw_bytes`, `rebrew binary strings`, and `rebrew
   binary analyze` work on NE targets. The DATA bit (0x0001) classifies code
   vs data segments. Segment tables whose on-disk segments share file bytes
   are refused (`NeParseError`), since every per-segment pass would reread
   them per entry. Borland segments carry a `[index\x00][name-string][content]`
   marker (detected conditionally); MSVC 16-bit segments start directly with
   code, and enumeration skips no bytes for them. `is_ne` reads the
   signature at `e_lfanew` (Borland: 0x40; MSVC 16-bit linker: 0x400, past a
   fixed stub read).
2. **16-bit disassembly.** The `x86_16` arch preset (`CS_MODE_16`, 2-byte
   pointers) gives segmented x86 decoding (far calls, segment registers) to
   `rebrew binary asm show`, `rebrew similarity function`, and
   `rebrew source graph --cu-map`.
3. **Function enumeration.** `rebrew.formats.ne_loader.enumerate_ne_functions`
   runs a 16-bit linear sweep (`push bp` / `enter` prologs, `ret`/`retf`
   epilogs) for both conventions: Borland (skip marker+name) and MSVC (code
   from offset 0, segment entry forced as a function start since MSVC entry
   code opens `push ds/pop ax/nop/inc bp`). Each segment may decode
   `SWEEP_DECODE_PER_BYTE` bytes per byte of its length, at most
   `SWEEP_DECODE_BUDGET` (1 MiB); entry-table seeds decode first and are
   charged like guessed prologs. Recorded runs found 1783 functions in
   `holiday.exe` (Borland) and 137 in `ski16.exe`, the original 1991 16-bit
   SkiFree (MSVC).
4. **Strings.** NE targets scan data segments for Pascal (length-prefixed)
   strings as well as ASCII/UTF-16 runs.
5. **Toolchain detection.** `detect_toolchain` classifies NE targets by
   segment markers: Borland markers → `delphi` (high confidence), markerless
   segments with content → `msvc` (16-bit MSVC-style); without segments it
   falls back to RTL string evidence.
6. **16-bit compilation and byte matching.** `msvc-1.52` runs the Phar Lap
   TNT DOS-extender compiler under DOSBox in `rebrew/msvc:1.52-win16`; the
   `cl16` wrapper takes a source argument and supplies `/nologo /c`.
   `rebrew test`, `rebrew verify`, and `rebrew match flags` support its C89
   objects. The flag sweep covers 75 targeted combinations, including memory
   models `/AS /AM /AC /AL`. `msvc-4.2` emits i386 COFF for 32-bit matching.

`rebrew.formats.omf16` decodes MSVC 1.52 unoptimized code from `0xA0` records
with `PUBDEF` (`0x90`) publics and `/O`-optimized code from `0xC2` records
with `0x96`/`0xCA` name lists. `parse_obj_symbol_and_relocs` extracts
rel16 (`e8`/`e9`), absolute disp16, and far16 (`9a`/`ea`) slots, falling back
to objconv-to-COFF conversion when native extraction fails. Stock objconv can
crash on these objects; the fixed `tools/objconv/objconv` build adds 16-bit
relocation methods and COMDAT-to-COFF section support. Build it with
`make build-objconv OBJCONV_DIR=<checkout>` at the pin in the Makefile
(`OBJCONV_SHA`); see the objconv row in [CONTRIBUTING](../CONTRIBUTING.md).
Format details: [OMF notes](OMF_NOTES.md).

16-bit workflow: `rebrew intake <ne.exe>` (enumerates and documents every
function as a STUB blocker), `rebrew binary analyze <ne.exe>` for the
dossier (format, toolchain family, imports, strings), and
`rebrew binary asm show <va>` for disassembly. For byte matching, set
`compiler.profile` to a `bits = 16` profile emitting a per-function object
(MSVC 16-bit: `msvc-1.52`, `msvc-1.5`, or `msvc-1.0`; also `borland-2.0`,
`borland-3.1`, `watcom-2.0-win16`), or `delphi-1.0` for a Pascal program;
`rebrew verify` then runs the compile/compare loop. A 32-bit profile
short-circuits with a notice and exits 2. In the recorded SkiFree run, the
`msvc-1.52` image compiled all 137 functions with zero `COMPILE_ERROR` results.

For Delphi applications such as `holiday.exe`, see
[Delphi 1.0 builds](#delphi-10-16-bit-ne-whole-program-builds) for the Pascal
whole-program workflow.

---

## Disassemblers & Decompilers

### Ghidra

With ReVa MCP configured, Rebrew requests decompilation and caller
references and reads live data labels. Function creation and bookmarks also
work through the Ghidra CLI backend. Names, comments, and types are exchanged
through a BinSync state directory; see
[Ghidra and BinSync integration](BINSYNC_INTEGRATION.md).

### radare2 / rizin

Rebrew runs `rizin` for function discovery. The `r2ghidra` and `r2dec`
backends use Rizin's `rz-ghidra` and `rz-dec` plugins or their radare2
counterparts ([skeleton options](CLI.md#rebrew-skeleton) list backends).
Correct questionable extents before using them as byte-match inputs; see
[function discovery](#function-discovery).

### IDA / Binary Ninja

Exchange supported fields through their BinSync plugins and a state directory.
Check library attribution with [FLIRT signatures](FLIRT_SIGNATURES.md).

## Binary Analysis Tools

### DUMPBIN.EXE (MSVC6)

Override the MSVC6 image's `cl` entrypoint with `wine` to run DUMPBIN:

```bash
docker run --rm -v "$PWD":/work -w /work --entrypoint wine rebrew/msvc:6.0-win32 /opt/msvc6.0/VC98/Bin/DUMPBIN.EXE /EXPORTS target.dll
docker run --rm -v "$PWD":/work -w /work --entrypoint wine rebrew/msvc:6.0-win32 /opt/msvc6.0/VC98/Bin/DUMPBIN.EXE /IMPORTS target.dll
docker run --rm -v "$PWD":/work -w /work --entrypoint wine rebrew/msvc:6.0-win32 /opt/msvc6.0/VC98/Bin/DUMPBIN.EXE /HEADERS target.dll
docker run --rm -v "$PWD":/work -w /work --entrypoint wine rebrew/msvc:6.0-win32 /opt/msvc6.0/VC98/Bin/DUMPBIN.EXE /DISASM /RAWDATA:1 some_file.obj
```

### objconv

COFF/PE/ELF/OMF format conversion and comp.id extraction (verify compiler version):

```bash
objconv -fasm file.obj /dev/null 2>&1 | grep "comp.id"
```

### objdump (GNU Binutils)

```bash
objdump -x target.dll | grep -A30 "Export Table"   # Dump export table
objdump -d -M intel candidate.obj                   # Disassemble an obj
```

### yara

Signature-based binary pattern matching for bulk identification:

```bash
mkdir -p .scratch
echo 'rule msvc6_stdcall { strings: $a = { 55 8B EC 83 EC } condition: $a }' > .scratch/test.yar
yara .scratch/test.yar target.dll
```

---

## Python Libraries

Runtime dependencies and optional extras: [package manifest](../pyproject.toml).
Installation and build prerequisites: [Quick start](../README.md#quick-start)
and [contributor setup](../CONTRIBUTING.md#bootstrap-clean-clone).

## Function Discovery

`rebrew binary functions` merges format-specific discovery backends into a
`{va, size, name}` inventory; `--output` saves it. See
[discovery and extent rules](CLI.md#rebrew-binary-functions) and
[name normalization](NAME_NORMALIZATION.md) for other tools' results.

## Usage Recommendations

Select a profile with [compiler detection](#toolchain-detection-doctor-alignment-check)
and search breadth with [flag sweep tiers](FLAG_SWEEP_TIERS.md). The
[workflow guide](WORKFLOW.md) covers comparing, diagnosing, and matching
functions.

## Native build timestamps

For local Docker builds, `SOURCE_DATE_EPOCH` is decimal UTC seconds. Native
Linux compilers receive the standard variable. Wine-based CMake drivers and
compiler wrappers use the pinned base-image clock, so native CL/LIB/LINK
date their own output; objects and PEs are not timestamp-patched. Wine clock
support is limited to `0..2147483647`; other values fail before the native
tool runs. Monotonic clocks and file mtimes stay real, and Wineprefix
initialization precedes clock control. The wibo runner is unsupported because
its static executable bypasses preloading. Images with Zine clock support use
its guest clock. Object and verification cache identities include the epoch.

Rebuild existing images with `rebrew toolchain build <profile>` to install
the clock helper and its pinned 32-bit/64-bit libfaketime 0.9.13 libraries;
the build resolves the Dockerfile's `ARG BASE_IMAGE` default and builds that
base first. Setting the epoch on an old image fails rather than silently
using real time. The clock dependency and its full source/license live in the
sibling recompile-toolchains base recipe.

```sh
SOURCE_DATE_EPOCH=1071482016 rebrew build driver lib -- /nologo /MACHINE:IX86 /DEF:src/server.def /OUT:build/server.lib
SOURCE_DATE_EPOCH=1771046057 rebrew build driver link -- <ordinary link arguments> build/server.exp
```

A native-LIB EXP keeps its export timestamp through LINK; the later native
LINK supplies the COFF timestamp. Use separate build phases when the
reference carries different stamps. This controls timestamps only, not data,
import, relocation, or header layout equality. Remote recompile services do
not inherit this local clock.

## Rebrew executable selection in generated CMake toolchains

`rebrew build cmake-toolchain` re-resolves Rebrew on each configure, discarding
an old `_REBREW_EXECUTABLE` cache entry. Set `REBREW_EXECUTABLE` to an existing
absolute executable path to select an install; otherwise the toolchain takes
the first `rebrew` on `PATH`, refusing any resolution that is not an existing
absolute file. After moving a uv environment, regenerate older toolchain files
and reconfigure; generated build recipes keep their configured executable
until then.

## Borland C++ 5.0 CMake builds

`rebrew build cmake-toolchain --toolchain borland-5.0` writes Borland rules:
`rebrew build driver cl` runs `BCC32.EXE` and `rebrew build driver link` runs
`TLINK32.EXE`, each with the image's own `INCLUDE` and `LIB` directories (the
image's `TLINK32.CFG` names a `D:\BC5` install). A compile also searches the
source's own directory, as `rebrew test` does: BCC32 resolves quoted includes
from the current directory, which under CMake is the build directory. The driver sorts the link
arguments into TLINK32's `objects, exe, map, libraries, def, resources` fields
and writes them as a response file. The map file lands beside the image.
Archives (`TLIB`) are not bridged; `rebrew build driver lib` refuses the profile.
Only `borland-5.0` has been built end to end.

Pass `/m` to TLINK32 for a map with publics. Rebrew reads that map for
placement (`verify --text`, `verify --data`, `binary relocs`, `data list` and
`check-data-placement`) and takes section addresses from the linked image beside
it, since the map is section-relative. The map names no objects or archives, so
`build link-providers` and `build check-tu-data` refuse it.

Pass the startup object and TLINK32 options as link options, and the import and
runtime libraries as link libraries:

```cmake
add_executable(game src/a.c src/b.c)
target_link_options(game PRIVATE /Tpe /aa /c c0w32.obj)
target_link_libraries(game PRIVATE import32.lib cw32i.lib)
```

```sh
rebrew build cmake-toolchain --toolchain borland-5.0 --output cmake
cmake -G Ninja -B build -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-borland-5.0-docker.cmake
cmake --build build   # build/game.exe and build/game.map
```
