# Toolchain & Environment

`rebrew toolchain list` lists profiles, including plugins. In a contributor
checkout, use `uv run --frozen --managed-python --python 3.15.2 rebrew toolchain list`.
See the [vendored manifest](../src/rebrew/compiler/toolchains.json) for packaged
profiles and image pins.

- [Execution backends](#compile-backends) and [image builds](#toolchain-standardization-docker-first)
- [Compiler detection](#toolchain-detection-doctor-alignment-check) and [registry extensions](#extending-the-registry-third-party--project-local-toolchains)
- [MSVC matrix](#the-msvc-10110-matrix) and [16-bit Windows builds](#16-bit-windows-ne-binaries-native-parsing--disassembly--byte-matching)
- [Disassemblers and decompilers](#disassemblers--decompilers) and [function discovery](#function-discovery)

## Compile backends

The default backend runs the profile's toolchain image through Docker.

### Remote recompile service

Setting `[compiler] recompile_url` (or `REBREW_RECOMPILE_URL`, which wins)
routes every compile through the sibling [recompile](https://github.com/relumea/recompile)
service instead: the same pinned images over `POST /api/v1/compile` plus an
artifact download, with optional assembly output via `recompile_emit_assembly`.
The client does not grant training consent.
For an authenticated HTTPS service, set `REBREW_RECOMPILE_API_KEY` in the environment.
Inside a Kubernetes cluster the service may be plain HTTP: set
`REBREW_RECOMPILE_INSECURE_CLUSTER_HOST` to that one service host (it must end in `.svc` or
`.svc.cluster.local`, for example `recompile.recompile.svc.cluster.local`) and rebrew sends the key
over HTTP only when the URL host equals it exactly; any other HTTP URL still refuses. The
compensating control is the cluster NetworkPolicy: rebrew's pods must be allowed to reach that
service and nothing else on the network, or the key travels in clear text where others can read it. The
key is sent as a bearer credential to the configured service and its
same-origin artifact endpoint. Every compile call is one attempt with its own random
`Idempotency-Key`: a retry after a lost reply resends it, so the service reconciles that
attempt instead of compiling twice, and a later compile of the same input, after a failure
or an image update, is a new attempt with a new key. Neither key nor request is saved.
Job-socket compiles use their own capability, and the jobs owner keys each attempt: the
same key again after an ambiguous outcome or a refusal that may follow a billed compile, a
new one after a refusal without a verdict ([Relumea jobs service](https://github.com/relumea/rebrew-jobs/blob/main/README.md)).

### Remote retries and billing

For each service, `[compiler] recompile_concurrency` (default 2) caps the
process's in-flight compiles independently of `jobs`. A retryable reply's
`Retry-After` can hold the whole service gate for up to 300 s, even if the
call that received it gives up. Rebrew uses capped backoff when the service
supplies no `Retry-After`.

| Responses | Action | Compile key |
| --- | --- | --- |
| Compile `capacity` or `runner_unavailable` | Wait until the call deadline | New key |
| Compile HTTP `429`, `503`, or `520` through `524` | Wait until the call deadline | Same key |
| Lost or unreadable compile reply, HTTP `408`, `425`, `500`, `502`, `504`, or `409 admission_conflict` | Retry within `recompile_retries` | Same key and body, including `emit_assembly` |
| Compile `publish_failed`, `409 admission_abandoned`, or `409 admission_expired` | Retry within `recompile_retries` | New key |
| Artifact HTTP `429`, `503` (including `platform_unavailable`, `store_unavailable`, `artifact_evidence_unavailable`), or `520` through `524` | Retry the download until the call deadline | Keep the billed compile |
| Lost artifact reply or HTTP `408`, `425`, `500`, `502`, or `504` | Retry the download within `recompile_retries` | Keep the billed compile |
| Other refusals, including compile `timeout`, `provenance_unavailable`, and `missing_artifact` | Stop | No further attempt |

Wait-class replies do not consume `recompile_retries`. Without a deadline,
the wait window is 300 s from the start of the compile
(`recompile_client.NO_DEADLINE_WAIT_SECONDS`). Budgeted retries wait at least
the supplied `Retry-After`, subject to the same cap. A replay of a known key
returns its first outcome without billing the compile again.

`recompile_client._ANSWERS` implements the compile and artifact policies from
the recompile server's API documentation ("Client rules"; that document lives
in the recompile checkout, not this tree). It treats a key as free only where
all supported releases from 12.0.0 through 14.x agree. A response that
14.0.1 calls unbilled can remain unknown and final if 12.0.0 or 14.0.0 could
return it after billing. A refusal issued before key lookup can leave the
key's earlier billing state unresolved.

An op reports `remote_compile` in both successful replies and refusals after
a compile call. Each call enters the ledger before it is sent and contributes
to at most one count, based on its last key:

| Count | Meaning | Examples |
| --- | --- | --- |
| `count` | Billed verdict received and stored | Object written or compiler rejection received |
| `billed_undelivered` | Known billed verdict unavailable to the op | Failed download after `status: "ok"`, local object write failure, `403 billed_not_delivered`, `409 retained_output_unavailable`, `410 artifact_expired` |
| `unsettled` | Billing remains possible | Child killed during the call, every reply lost, an unresolved server error at the deadline, or `409 admission_unrecoverable` |

Recompile 12.0.0 can answer `403 delivery_denied` or `409 result_unavailable`
after billing. It can also relay `401 unauthenticated`, `403 forbidden`, or
`423 account_under_review` after the compile, with billing settled later by
maintenance. Recompile 14.0.0 can return `402 workbench_plan_required` for a
compile billed while the plan was removed. These replies leave the call
`unsettled`.

Throttles, `409 admission_conflict`, `402 model_credits_exhausted` and
`allowance_exhausted`, a `400` compiler refusal, and `413 source_too_large`
can leave a previously unsettled key unsettled. Before 14.0.1, these can be
returned before the known key is looked up. A later response that settles
the key also settles an earlier lost reply.

Free calls contribute to none of the three counts. Examples include
`admission_abandoned`, `admission_expired`, malformed requests rejected
before admission (`400 invalid_idempotency_key`, `invalid_attribution`, or
`malformed_request`, `413 body_too_large`, `415`, `422`), and
`503 credit_ledger_unavailable` on a new compile. A first response that
says nothing about the key also leaves the call outside the counts.

### Withdrawn and uninstalled compilers

A compiler the registry withdraws (`ToolchainSpec.withdrawn`, its reason; today
`msvc-9.0-sp1`, whose image compiles for Itanium, and `ee-gcc-2.9-990721`, whose
cc1 exits 0 after a missing include or `#error`) is not offered and never run:
`rebrew toolchain list` shows it with the reason, `rebrew init` and
`rebrew cfg target set-compiler` refuse it, toolchain sweeps and their counts leave it out,
`rebrew toolchain build` / `pull` / `vendor` refuse it, `rebrew doctor` names the
reason, and a compile that names it, local or remote, is refused before anything
runs (`CompilerNotOffered`, `error_code` `compiler_withdrawn`, `NOT_RUN`). A
project whose config names it still loads, so stored evidence keeps its profile.

rebrew sends only compilers the service's deployment has installed. Before a
compile it reads `GET /api/v1/compilers` (kept 30 s per service, recompile's own
admission window; `recompile_client.installed_compilers`), and a compiler whose
row reads `execution_status` other than `"admitted"` is refused unsent:
`CompilerNotOffered` with `error_code` `compiler_not_installed`, nothing compiled
or billed, `NOT_RUN`. `rebrew match toolchains` leaves such profiles out of the
search and its `--count`, and names them in its JSON `not_installed`; `rebrew match
run` and `match flags` refuse a withdrawn or uninstalled profile before they count
or compile (error kind `compiler_not_offered`). The listing gates only when at least one row reads
`"admitted"`: recompile before 13 lists every row `"unavailable"` (it checks no
image), and so does recompile 13 when its runtime does not answer, so such a
listing, a 404 or a listing that cannot be read holds nothing back, and the
service's own `400 compiler_not_installed` is the answer, final and unbilled. A
listing that could not be read is remembered for the same 30 s, so a failing
route costs one request per window rather than one per compile; the read takes a
slot of the service gate the compiles share (and waits out its `Retry-After`),
times out after 10 s (`compile.LISTING_TIMEOUT_SECONDS`), and is not sent when it
could not finish before the call's deadline. A
job compile reads the listing through the jobs owner's mediator, which cuts it to
the job's own compilers, so it gates only when one of those reads `"admitted"`.
Under `rebrew ops` the child command knows its op's deadline
(`REBREW_CALL_DEADLINE`; 3600 s for `verify_target`) and starts no attempt or wait
that a whole request (`compile_timeout` + 120 s) could not finish before it. A remote compile
without a verdict, any `RecompileError` (the service or the jobs owner refused
or failed it, through the retries or with a refusal not retried such as a
spent job budget or a `timeout`, or it
was never sent: the deadline, headers a bundle cannot ship), is `NOT_RUN`
("not run (service unavailable)"), never a `COMPILE_ERROR` or a verdict:
`rebrew verify` reports it in its results and its summary's `not_run`, keeps
the stored STATUS and cache, and fails; `rebrew test` prints it as its result
(`message`, `error`), for each function of a multi-function file, and exits 2;
`rebrew build round-trip` lists it as a `not_run` mismatch. A local toolchain
that cannot run is `NOT_RUN` with a structured `ToolchainError`;
`COMPILE_ERROR` means the compiler ran and rejected the source.

### Remote include bundles

A source that reads project headers ships them with the compile as an include
bundle (`compiler.compile.remote_include_bundle`): every header its include
closure reaches through the directories a local compile searches, by its
project-relative path, with `source_dir` (the source's project-relative
directory) and the include flags rewritten relative to it. A `[compiler]
includes` directory under the project's `toolchain/` layout or outside the
project is the toolchain's own header tree, which the service's image
carries, so it is neither searched nor shipped. The service runs the compiler
in `source_dir` on `filename`, so `__FILE__` in the source,
`#pragma once`, and the search order (the including file's directory first,
then the include flags in order) match the local compile. Every local compile,
single-file and batch, searches the same order: the source's directory, the
flags' include directories in order, then `[compiler] includes`, where MSVC
searches `INCLUDE` (after every `/I`). One difference stays: `__FILE__`
expanded while the compiler reads a header spells that header's path as each
compile found it (an absolute host path locally, a path relative to
`source_dir` remotely); a macro defined in a header and used in the source
expands to the source's name on both. A source without project headers sends
no bundle. Before the first bundle, rebrew reads the service's
`GET /api/v1/features` and refuses the compile (`RecompileError`,
`kind="validation"`) unless it lists `include-bundles`; recompile releases
before the route answer 404 there. A source whose headers cannot ship is
refused the same way: an `#include` a macro computes, a header outside the
project root or not UTF-8, a DOS toolchain (its wrapper stages its own include
tree), or a bundle over the service's bounds. `recompile_client.MAX_INCLUDE_*`
mirrors the limits of 256 files, 2,000,000 bytes per file, and 6,000,000 bytes
total. A bundle refusal is a tooling failure. `rebrew verify` keeps the
earned STATUS.

### Local object cache

For Docker execution, the local compile cache keys an object on the inspected
image id (`sha256:` plus 64 hex), and `docker run` uses that same id with
`--pull=never`, so a missing image is an error rather than a daemon pull.
Independent compiles re-inspect the tag before admission, making an external
retag visible in a long-lived process; a batch keeps one admitted id throughout.
`--network=none` stays. Toolchain build and pull are separate commands.
The image tag is display metadata. When that id cannot be read, the
compile still runs against the tag and bypasses the cache. Remote compiles
also bypass the local object cache. Their execution provenance belongs to
the service runner. The transport lives in `rebrew/compiler/recompile_client.py`.

Local compile and per-entry verification caches hash the contents of reached
headers, forced (`/FI`, `-include`) headers included. A nonliteral include
uses a conservative fingerprint of the header trees, and a header absent on the
host is pinned by the toolchain identity. Compiler flags are hashed exactly as
given: a reorder or repeat is a different key, because cl's option switches
interact (`/Ox /Os` is not `/Os`). Header bytes are reread when a key is
checked, so edits remain visible even when a file's size and modification time are preserved. Both
resolve a header name in the compile's own search order, so the header they hash
is the one the compiler opens and the one an include bundle ships, identified by
the SHA-256 of the same bytes.

Every shipped profile is **image-backed**: `gcc-16.2.0`/`gcc-14.2.0`/`gcc-12.3.0`, `mingw-16.2.0`/`mingw-14.2.0`,
`clang-23.1.4`/`clang-18.1.8`/`clang-16.0.4` and `watcom-2.0-win16` hold the compiler inside their image like the
rest of the matrix (GCC built from the GNU source tarball, Clang from LLVM's
prebuilt release, MinGW-w64 from the mingw-builds release, Watcom from its
snapshot), so a compile needs no host toolchain. Only a plugin toolchain
registered without an `image` runs as a host binary, with only `PATH`, `HOME`,
`TMPDIR`, `TEMP` and `TMP` from the host environment, plus `LC_ALL=C` and
`TZ=UTC0` always, and `SOURCE_DATE_EPOCH` when an epoch is set (image-backed
compiles pin the same `LC_ALL`/`TZ` pair); variables such as `CPATH`, `CL` or
`INCLUDE` would change the object without changing its cache key. See ADR 015.

---

### Explicit local backend

Select local compiler execution in `rebrew-project.toml`:

```toml
[compiler]
execution_backend = "docker" # docker | podman | unshare | edera | sbx
```

The same key under `[targets.<name>.compiler]` overrides the project choice.
An explicit value wins over `REBREW_CONTAINER_RUNTIME`. Omitting it preserves
that environment setting, whose default is Docker. `runner` is the separate
compiler-loader setting; it does not select a container backend. Image build and
pull commands keep using `REBREW_CONTAINER_RUNTIME`; set that variable to
`podman` when preparing images for Podman execution. CMake build drivers honor
the project-level `compiler.execution_backend` for CL, LINK and LIB as well.
CMake commands carry a profile pin rather than a Rebrew target identity, so
per-target backend overrides apply to test/verify, not to CMake commands.

Set `REBREW_OCI_RUNTIME=runc` to select a runtime registered with the container
frontend. Use `crun` or `youki` where the frontend has them registered. The
frontend still loads the cached image and runs the compiler with
`--network=none` and `--pull=never`. This setting applies to Delphi and CMake
container runs too. The unshare backend uses its own namespace runner.

### Experimental Edera and Docker SBX backends

Set `execution_backend = "edera"` or `execution_backend = "sbx"` in the
project or target's compiler table. For standalone compiler scripts that
read their backend from the environment, set `REBREW_CONTAINER_RUNTIME` to
the same value. Both use `nerdctl` with a configured containerd service.

- `edera` uses Edera's containerd shim and requires a running Protect
  daemon. Prepare the local toolchain image, zone kernel, and initrd before
  compiling. Keep registry egress disabled for the Protect daemon when the
  host also needs to stay offline. See [Edera shim setup](https://docs.edera.dev/technical-overview/architecture/cri-shim/)
  and [Protect image configuration](https://docs.edera.dev/reference/configuration/daemon-toml/#oci).
- `sbx` uses Docker SBX's Nerdbox shim through containerd. Install the shim
  and its guest assets and enable the EROFS snapshotter and differ for the
  containerd service. See [Nerdbox setup](https://github.com/containerd/nerdbox#configuring-containerd).

Load the compiler image into the same local containerd namespace before use.
Rebrew resolves its manifest digest and runs with `--network=none` and
`--pull=never`. The VM profiles use a restricted variant of containerd's
default seccomp profile that allows only Unix sockets for local IPC.
These backends require an image-backed
profile and cannot be combined with remote recompilation.

### Experimental unshare backend

```toml
[compiler]
execution_backend = "unshare"
```

For one verification invocation, use `rebrew verify --experimental-unshare`.
The project setting also applies to ordinary compiler calls from test, diff and
matching. This opt-in currently supports image-backed **32-bit MSVC/Wine**
profiles on **unprivileged Linux x86_64**. Unsupported profiles, kernel policy,
missing prerequisites and remote recompile conflicts fail without fallback.
Linked comparison inside verification is currently unsupported and fails explicitly.
Ordinary CMake builds support CL, LINK and LIB through the same native runner;
they mount the project at its host path and retain the nested build cwd. Each
invocation gets a private Wine prefix; no shared Docker-prefix lock is used.
[Warm sessions](#warm-wine-sessions-for-cmake-builds) let invocations with
identical inputs reuse one sandbox and its Wine session instead.
Existing generated CMake toolchain files need no regeneration for this choice.

Install a C compiler (`cc`), `pkg-config`, and json-c development files
(`libjson-c-dev` on Debian/Ubuntu). The kernel must permit unprivileged user
namespaces and rootless overlayfs, and provide `openat2`, `pidfd_open` and
`close_range`. No root, setuid helper, crun or runc is required. The packaged
native C helper is built locally on first use.

On Ubuntu 24.04+, AppArmor can allow `/usr/bin/unshare` while denying this
locally compiled helper. Doctor's image checks do not establish helper
permissions. From a configured project, run
`rebrew verify --experimental-unshare --dry-run` to probe the actual helper and
admitted image without writing verdicts.
If it reports `rebrew-unshare: unshare: Operation not permitted` or a denied
`clone user/pid`, inspect the host policy and kernel audit log:

```bash
sysctl kernel.apparmor_restrict_unprivileged_userns
sudo journalctl -k -b --grep='apparmor="DENIED"'
```

For a regular installation, have an administrator review the denial and an
application-specific policy for the trusted helper, following
[Ubuntu's AppArmor guidance](https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/#apparmor-unprivileged-user-namespace-restrictions).
Rebrew does not ship a validated host profile. Use Docker or Podman until the
actual helper probe succeeds. CI relaxes the AppArmor namespace restriction
only in disposable hosted runners; it does not configure regular installations.

Docker (or the `REBREW_CONTAINER_RUNTIME` frontend) must initially have the
profile's image. Rebrew admits its immutable SHA-256 image ID and exports its
filesystem once, preserving archive timestamps. It records which ID each tag was
admitted as (`image-tags.json` in the cache), so later compiles of an exported
tag do not ask Docker and run while the daemon is stopped. Retagging through
rebrew (`rebrew toolchain pull`, image swaps) drops the record; after rebuilding
a tag outside rebrew, run `rebrew toolchain pull` so the next compile admits the
new image. Image preparation initializes a
cached Wine prefix once through the native helper; each compile changes that
prefix only in its private overlay. Versioned caches leave active older runs
untouched. Compiler runs then use that cached filesystem directly: a new
user/PID namespace, private mount/network/IPC/UTS/cgroup namespaces, a disposable
writable overlay, read-only include mounts and a writable `/work`. The image's
Wine prefix and home are writable only in that invocation's overlay. Capabilities
are dropped and no-new-privileges is set before executing the compiler.

The disposable root overlay uses volatile mode so teardown does not synchronize
unrelated writes on its backing filesystem. Compiler output stays on the separate
writable `/work` bind mount.

Each run kills its PID namespace and removes its private overlay on success,
compiler failure, timeout and interruption. Parent-death signals prevent a lost
caller or launcher from leaving Wine descendants running. SIGKILL or power loss
can leave scratch files; the existing 24-hour stale-scratch sweep reclaims them,
including overlayfs mode-000 work directories. The exported image and compiled
helper are intentional persistent caches under
`$XDG_CACHE_HOME/rebrew/experimental-unshare` (normally `~/.cache/...`).

This is a limited OCI-profile consumer, **not a general OCI runtime**. It does
not implement Docker's seccomp policy or cgroup resource limits. Use it for
trusted local projects and toolchain images. Compile and verification caches
include the backend/helper identity, so measurements from this experiment
cannot reuse Docker verdicts.

#### Warm Wine sessions for CMake builds

A fresh sandbox boots a whole Wine session for one tool run: wineserver,
`wineboot --init`, services, explorer, plugplay and device hosts, which take
longer than CL itself on a small source. Wrap the build to pay that once per
sandbox:

```bash
rebrew build warm-sessions -- cmake --build build --parallel 8
```

The command runs with `REBREW_UNSHARE_SESSIONS` naming a control socket. Each
`rebrew build driver cl|link|lib` run it starts goes to a long-lived sandbox
that first started a persistent `wineserver -p` (under the `SOURCE_DATE_EPOCH`
clock when that is set, as the tool runs are):

- A run uses a sandbox only when the image ID, session command, project root,
  read-only mounts and environment (`SOURCE_DATE_EPOCH`, `INCLUDE`, `LIB`
  included) all equal the ones it was built from; only the argv and cwd differ
  per run. The run sees the same mounts as in a fresh sandbox, plus what earlier
  runs of that sandbox left in its private Wine prefix overlay, `/tmp` and
  `/home/rebrew`.
- Each sandbox runs one tool at a time, with its own overlay and wineserver.
  Concurrent runs get separate sandboxes, at most `--workers` (default: CPU
  count); at the limit the least recently used idle one is stopped to make
  room, and with all busy a run waits within its timeout.
- A run past its timeout (3600 s for CMake tools) kills its sandbox and fails.
  A sandbox whose run died by a signal, or whose helper exited, is discarded.
  A sandbox that cannot be set up fails the run, without a fallback.
- Every sandbox stops when the command exits. If the wrapper dies, each helper
  sees its channel close and kills its namespace, a run in flight included.
- A run whose `REBREW_UNSHARE_SESSIONS` socket has no listener logs a warning
  and uses a fresh sandbox. Runs outside the wrapper use fresh sandboxes.

Objects match a fresh-sandbox build byte for byte; MSVC also records the
object path, so compare objects compiled to the same `/Fo` path.

## MSVC6 Toolchain (Compile Backend)

The `rebrew/msvc:6.0-win32` image supplies MSVC6 and its Wine runtime.
Docker is the default execution backend; Podman and the supported
[experimental unshare backend](#experimental-unshare-backend) use the same
toolchain image. There is no host Wine/compiler fallback. The image contains:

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
Processor Pack already applied (built from `archaic-msvc/msvc600_sp5_vcpp`).
The pack replaces the code generator (`c2.dll` 13.00.9044.0), adds MASM 6.15
(`ml.exe`) to `VC98/Bin`, and installs the MMX/SSE/SSE2 intrinsic headers
(`mmintrin.h`, `xmmintrin.h`, `emmintrin.h`, `fvec.h`, `dvec.h`, `ivec.h`,
`mm3dnow.h`).

`cl.exe` itself is **unchanged** (12.00.8804) and VC6 has **no `/arch`
option** even with the pack: `/arch:SSE` and `/G7` are rejected with D4002,
while `/G5`, `/G6` and `/QIfist` are accepted.  SSE/SSE2 code is written
with the pack's intrinsics, or assembled from `.asm` with the shipped MASM.

The `13.10.xxxx` compiler line belongs to VC7.1 (Visual Studio .NET 2003:
`msvc-7.1` = 13.10.3077, `msvc-7.1-sp1` = 13.10.6030), not to this pack.  The
pack is SP5-only; SP6 removes it.

---

## MinGW GCC (mingw-16.2.0 profile, for PE/x86_32 targets)

Some PE/x86_32 binaries are built with MinGW GCC instead of MSVC (identifiable
by a `.buildid` section, GNU-style multi-byte `0f 1f` nops, and a call-based
stack probe `mov eax, N; call ___chkstk_ms`).  For these, use the `mingw-16.2.0`
compiler profile:

```toml
[compiler]
profile = "mingw-16.2.0"
command = ""             # image-backed: the image IS the compiler
includes = ""            # mingw ships its own headers inside the image
libs = ""
cflags = "-O2"   # add target-specific tuning by hand, e.g. -march=pentium4
base_cflags = ""         # -c is added by rebrew for posix-style profiles
```

`rebrew init --toolchain mingw-16.2.0` creates this configuration apart from the
`-march` tuning, which init does not add (it writes the empty `command`/`runner`
every image-backed profile gets).  The compile
pipeline is profile-aware: `-I/-c/-o` flag style, and the image
`rebrew/mingw:16.2.0-win32` (whose wrapper runs the Windows PE driver
through wine) compiles the source.  `mingw-14.2.0` selects the 14.2.0 build
(`rebrew/mingw:14.2.0-win32`).

**Caveat: codegen-version sensitivity:** byte-exact matching requires the
author's *exact* GCC version.  Modern GCC (e.g. 16.x) differs from older GCC
(4.x–7.x) in argument passing (accumulate-outgoing-args), stack probing
(chkstk convention), and scheduling, so old MinGW-built binaries usually
match only *structurally*. Use the `rebrew diff` structural ratio, keep the
semantic reconstruction, and record the byte difference as a blocker.

### ELF/x86_64 profiles

`gcc-16.2.0`/`gcc-14.2.0`/`gcc-12.3.0` and
`clang-23.1.4`/`clang-18.1.8`/`clang-16.0.4` are first-class ELF profiles
(posix flags, `.o` objects) backed by their own images
(`rebrew/gcc:16.2.0-linux-x64`, `rebrew/gcc:14.2.0-linux-x64`,
`rebrew/gcc:12.3.0-linux-x64`, `rebrew/clang:23.1.4-linux-x64`,
`rebrew/clang:18.1.8-linux-x64`, `rebrew/clang:16.0.4-linux-x64`). Select the
version matching the reference compiler. The GNU images build
GCC from the release tarball; the Clang images extract LLVM's prebuilt
release.  All six carry a minimal posix flag-sweep axis set
(`rebrew.flag_data.GCC_FLAGS`), so `rebrew match flags SOURCE` emits flags
these compilers accept rather than the MSVC fallback.

**Analysis note:** rizin's `aaa` mis-merges functions on this toolchain;
use `aa; aap` (function-prelude analysis) for the function list.  Ghidra
headless gives correct boundaries but is slow on loaded machines.

---

## Delphi 1.0 (16-bit NE whole-program builds)

The `delphi-1.0` profile compiles complete Pascal programs into Windows 3.x NE
executables using DCC.EXE under DOSBox in its toolchain image. Select a target
configured with that profile, then build and compare:

```bash
rebrew build delphi src/<target>/MAIN.DPR --output build/MAIN.EXE --map build/MAIN.MAP
rebrew binary ne-compare build/MAIN.EXE --json
```

The build always rebuilds source units and writes a requested segment map from
the same compiler invocation. `ne-compare` reports exact file/segment agreement
separately from content overlap; it exits 1 when the complete files differ.
Neither command writes function verdicts or managed metadata. With the
target's `raw_link` set to the built executable, `rebrew status` shows the same
content overlap beside its same-offset score, using the target's
`content_window`.

DCC emits a linked `.exe`, not a per-function object. `rebrew verify` and
`rebrew test` therefore build the program a function's unit belongs to (the one
`.dpr` beside it) with the configured flags, once per verify batch, and compare
the function's bytes in the target with the same NE segment and offset of that
build as loaded: each fixup is applied the way the Windows loader would, with
selectors as segment numbers and imports as their module and name, so a packaged
target that spells a fixup differently from DCC (a far pointer becomes a stored
offset plus a selector fixup) still compares. Identical loaded bytes are EXACT.
Bytes equal outside the fixed-up locations are RELOC: a fixup resolves to a
different target, or cannot be resolved (OS fixups stay as in the file, and an
entry ordinal missing from the entry table). A function whose position moved
in the build is a mismatch, not a search. Every staged program input (the `.dpr`
and its `.pas`, `.inc`, `.dfm`, `.res` and `.dcu` siblings) is part of each
function's verification fingerprint, since any unit can move another's bytes.
`--units` and `--cfg` of `rebrew build delphi` have no verify equivalent; verify
uses the image's library.

`rebrew.compiler.delphi16.compile_ne` exposes the build to Python callers. See
`recompile-toolchains/delphi/1.0-win16/source/README.md` for the source recipe
and RTM.EXE / non-tmpfs requirements, and the NE section below for the
analysis-side support matrix.

The preserved Delphi 1.0 source tree includes `DCC.EXE` (Delphi Compiler 8.0,
September 1995), `DELPHI.DSL`, the `CMDLINE.PAK` tools, and the RTL/VCL units
from `UNITS.PAK` and `LIB.PAK`. The sibling source recipe documents the
Quantum archive extractor in
`recompile-toolchains/delphi/1.0-win16/source/pak_extract.py`.

### Delphi whole-program API

`rebrew build delphi` and `rebrew.compiler.delphi16.compile_ne` require
`rebrew/delphi:1.0-win16`. The API forwards `execution_backend`. Source
bytes and safe 8.3 basenames are retained. Long program basenames use
`SRC.DPR`. The build stages sibling PAS/DCU/DFM/RES/INC files with collision
checks and uses a fresh directory per invocation. It adds `-B` to rebuild
units and adds `-GS` when a map is requested. An explicit units directory
replaces the image's library tree. Custom DCC.CFG and switches are preserved.

---

## Per-library overrides (rebrew-libraries.toml)

Use a `rebrew-libraries.toml` file at the root of a source subtree to set its
compiler profile or flags. Per-function `TOOLCHAIN` and `CFLAGS` metadata can
override these settings. Manage subtree settings with `rebrew library`:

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

The only keys are `library`, `toolchain`, and `cflags`.  A hand-edited file
is checked on every read: an unrecognized key, a `toolchain` that names no
registered profile, or a `library` that is not a known preset logs a warning
(the fields rebrew does understand still apply), and a non-string value is a
hard error rather than a silently stringified compiler argument.

Resolution (most specific first): `TOOLCHAIN` is per-function metadata →
nearest `rebrew-libraries.toml` walking up from the function's directory →
project default. `CFLAGS` inserts the matching per-module `cflags_presets` entry
between the library override and the project default. **Known-library presets**
cover the shipped runtimes rebrew knows the build settings for. For example,
`msvcrt-static` expands to
`msvc-6.0` with `/O2 /Gd /MT` (static, multithreaded CRT), and
`msvcrt-dynamic` uses the same profile with `/O2 /Gd /MD`. Presets also
include `msvc16-runtime`, `borland-runtime`, and `watcom-runtime`. When the
override supplies a profile, it selects that profile's toolchain image.
The configured execution backend and its profile restrictions still apply.


## Toolchain standardization (docker-first)

`rebrew toolchain` (see [CLI.md](CLI.md)) manages compiler toolchains
through a uniform abstraction (`rebrew.compiler.toolchain`), modeled on Godbolt's
Compiler Explorer convention: **one container image per toolchain-version**,
with the compiler behind a wrapper inside the image. All 346 shipped
toolchains are image-backed: each image supplies Wine, DOSBox, or a native
Linux compiler (see `rebrew toolchain list`). Docker is the default local
backend; select Podman or, for supported 32-bit MSVC/Wine profiles,
[experimental unshare](#experimental-unshare-backend) through
`execution_backend`. There is no host Wine/wibo/DOSBox fallback for shipped
profiles; a missing image is a hard error (run `rebrew toolchain build <name>`
or `rebrew toolchain pull <name>`). A plugin toolchain registered without an
image executes its vendored binary directly; no PATH lookup is used. The image build source (Dockerfiles,
wrappers, the shared `base`) lives in the standalone **recompile-toolchains**
checkout: the sibling repo (overridable via `REBREW_TOOLCHAINS_DIR`),
and `rebrew toolchain build` and `rebrew toolchain vendor` read it from there.

`rebrew toolchain list` is the inventory (`--json` adds image, runtime, and
flag style per profile). Notes on the families documented here:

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
- `watcom-2.0-win32`: Open Watcom 2.0 x86 32-bit; image
  `rebrew/watcom:2.0-win32` (native Linux `wcc386`; the image path is the
  compile path). `watcom-2.0-win16` is Open
  Watcom 2.0 `wcc`,
  16-bit DOS; image `rebrew/watcom:2.0-win16`, the compiler running natively
  inside it. This pair pins `2026-09-01-Build`. The corresponding
  `watcom-2.0-20261001-win16` and `watcom-2.0-20261001-win32` profiles pin
  `2026-10-01-Build`.
- `borland-5.5`: Borland C++ 5.5 free command-line tools under wine; image
  `rebrew/borland:5.5-win32`; bcc32 emits OMF objects that parse via
  objconv; vendored from the archive.org `BorlandC55` item.
- `borland-3.1`: Turbo C++ 3.1, 16-bit DOS under DOSBox in image
  `rebrew/borland:3.1-win16`; TCC.EXE produces
  Borland 16-bit OMF that parses via `rebrew.formats.omf16`; vendored from the
  archive.org `turboc3.1_202112` item (the classic DOS-game compiler, e.g. id
  Software's early titles); `compile_and_compare` returns EXACT against a
  TCC-built object.
- `borland-2.0`: Turbo C 2.0, 16-bit DOS under DOSBox; tree
  `recompile-toolchains/borland/2.0-win16` assembled from the archive.org
  `turboc20` floppies; image `rebrew/borland:2.0-win16`, in the smoke gate.
  diec reports this 1988/89 compiler as "Borland C/C++ 1991". C89-strict: it
  rejects `//` comments, so skeletons use `/* */` markers.
- `ido-5.3`/`ido-7.1`: SGI IDO reimplementations; MIPS-II big-endian (N64);
  native-Linux images `rebrew/ido:5.3-n64` / `rebrew/ido:7.1-n64` from the
  sha256-pinned decompals/ido-static-recomp v1.2 release assets; the recomp
  `cc` runs natively, no wine; in the smoke gate, objects byte-identical
  across runs.

**Every registry toolchain with a pinned source has a verified containerized
path.** The compile pipeline has no fallback to host-installed Wine/DOSBox;
unshare uses the admitted image filesystem. The Delphi whole-program API
requires an image.
`rebrew toolchain smoke` gates byte-reproducibility for every image-backed
profile with a golden object hash. The pre-ANSI `msc-3.0` and `msc-4.0`
compile a K&R form of the smoke source (`kr.c`).

**Source drift is tracked** (`rebrew toolchain check-updates`): every
GitHub-codeload pin (archaic-msvc, archaic-toolchains, itsmattkc)
records the commit it was taken from, and the checker compares it with the
live head via the GitHub API (no download): the branch's for a
`refs/heads/<branch>` URL, the default branch's (`HEAD`) for a URL that names
the commit, the form every codeload pin takes from recompile-toolchains 1.18.0
on; a changed upstream repo (e.g. a preservation fix) is reported as `DRIFTED`.
`rebrew toolchain update` downloads that head's archive
(`tar.gz/<commit>`) to report the new pin.  The pins are recompile-toolchains': rebrew reads
them from that repository's generated `toolchains.json`, vendored byte for
byte as `src/rebrew/compiler/toolchains.json` from the release
`TOOLCHAINS_RELEASE` names and checked against `TOOLCHAINS_MANIFEST_SHA256`
(`src/rebrew/compiler/toolchain_data.py`) on every read.  To re-pin,
`rebrew toolchain update <name>` prints the new sha256 and commit; set them
in recompile-toolchains' `sources.json`, run `make generate docs` there and
release, then copy the release's `toolchains.json` over the vendored file
and update both constants.  `rebrew toolchain vendor`, `build` and `smoke
--print-goldens` rebuild the host tree, the image and the smoke golden.
rebrew edits no file in the recompile-toolchains checkout except the host
trees `vendor` assembles.  The image swap is transactional: a failed
build/pull restores the previously registered image under the tag.  A
`Last-CI-build` release tag is re-downloaded and
re-hashed; a `refs/heads/...` branch tarball is resolved by asking the
GitHub API for the branch head (no download).  Every other pin (the dated
Open Watcom snapshots, decomp.me / archive.org payloads, the 16-bit media
in the recompile-toolchains checkout) is immutable and reported as static.  The scheduled workflow and its token
mapping are described in [CI.md](CI.md).

> **Headless by construction:** shipped Windows/DOS profiles use the image
> runtime through Docker/Podman or, for supported MSVC/Wine profiles, unshare.
> No desktop window or host `DISPLAY` is needed. No shipped image-backed profile
> reaches the host Xvfb path (`rebrew/compiler/headless.py` stays live for a plugin
> toolchain registered without an `image` whose command is `wine`). Images set
> `WINEDEBUG=-all` and a Wine prefix; unshare gives each run a private overlay.
>
### PE loaders

Set `REBREW_RUNNER=wine|wibo|zine` to choose the loader inside the toolchain
image, including under unshare. MSVC and GameCube/Wii `mwcc-*` default to
Wine. `mwccarm-*`, `mwccpsp-*`, most `mwcps2-*`, and `gcc-*-sn*` default
to Wibo. Wine has the broadest compatibility. Wibo starts faster and some
tools, including MSVC 6.0 debug builds that write a PDB, can fail.

Use a fresh CMake build tree or rebuild when changing loaders. Object and
verdict caches distinguish the loader. CMake warm sessions apply to Wine.
Remote Recompile must advertise `pe-runner`. Zine needs an image that
includes it. Zine 0.10.0 can fail MSVC 6.0 `/VERSION` and DLL export links.

`rebrew doctor` reports a host Wibo binary for information.
`rebrew toolchain install-wibo` downloads it without changing image-backed
configuration.

**Image layout convention** (Godbolt-style): Dockerfiles live at
`<family>/<version>-<arch>/Dockerfile` under the recompile-toolchains
checkout and produce `rebrew/<family>:<version>-<arch>`; the
top-level directory is the **unversioned compiler family** (`msvc/`,
`delphi/`, `watcom/`) and the version + target architecture live in the
subdirectory and image tag, so `msvc/6.0-win32/`,
`msvc/1.52-win16/`, or a future `msvc/6.0-windows-x86/` coexist
without ambiguity.

**Base images.** `rebrew toolchain build` resolves the Dockerfile's `FROM`,
including a default `ARG BASE_IMAGE`, and builds local Rebrew bases oldest
first. A `rebrew/` base with no Dockerfile in the checkout must already be
present locally; the build refuses rather than pull it under that tag.
`docker build --pull` is a boolean, so the build passes no pull flag.
`rebrew/base:1.0` supplies Wine, Wine32, DOSBox, download tools, and
`WINEDEBUG=-all`, `WINEPREFIX=/opt/wineprefix`, and `SDL_VIDEODRIVER=dummy`.
Toolchain images add their compiler and wrapper. Vendored files live at the
version directory's top level so the host and image share the layout.

**Common wrapper helpers**: `base/wrapper-common.sh` (recompile-toolchains
checkout) provides the shared entrypoint machinery; `rebrew_pick_source`
(locates the readable source among MSVC-style flags-first argv),
`rebrew_dosbox_run` (headless DOSBox sandbox), `rebrew_copy_back`
(artifact copy-back), and each wrapper (`cl`, `cl16`, `dcc`) sources it
instead of re-implementing the sandbox logic.

**Image entry convention:** every image's `ENTRYPOINT` *is* the compiler
wrapper (`cl`, `cl10`, `cl15`, `cl16`, `tcc`, `bcc`, `wcc`, `wcc386`, `dcc`,
`gcc`, `clang`, `cc`, `mingw`).  The registry publishes each image's wrapper as
`ToolchainSpec.image_entrypoint`, and the docker runner passes it explicitly
with `--entrypoint` immediately before the image, so a consumer that
overrides the entrypoint still names the same wrapper; the wrapper itself
dispatches to the real compiler (via `rebrew_run` for the wine images,
DOSBox for the 16-bit ones).  This mirrors Godbolt's "image = toolchain +
wrapper" model.

Notes:

- **Watcom** (`wcc386`) emits **OMF** objects: converted to COFF via an
  **objconv** you supply under `tools/objconv` (gitignored, not shipped) and
  parsed by LIEF transparently;
  32-bit OMF byte-matching is enabled.  A project configured with
  `profile = "watcom-2.0-win32"` compiles through the toolchain runner in
  `rebrew.compiler.compile` (`-fo=`/`-I` flag shape, docker image), so
  `rebrew test`/`verify` work for Watcom targets.
  `profile = "watcom-2.0-win16"` (16-bit DOS `wcc`, image
  `rebrew/watcom:2.0-win16`) routes through the
  same toolchain runner with the wcc flag shape (`-fo=`/`-I`/`-zq`, no
  `-c`; wcc16 rejects it with E1073); its objects parse via the omf16
  decoder too, so 16-bit DOS/Watcom targets get compile+compare support
  (verified: `compile_and_compare` returns RELOC 100% against a wcc-built
  object; the chkstk call reloc slot masks correctly).
- **Borland C++ 4.5/5.0 (bcc32)**: the `turbo-c-v-4.5` CD was fully surveyed;
  its 207 `.PAK` files are **Quantum** archives (extractable with
  `recompile-toolchains/delphi/1.0-win16/source/pak_extract.py`), the `.CA1`/`.CA2` containers hold an
  embedded Quantum stream at offset 5 (`[count u32][DS\0Z …]`; TCW.CA1 =
  the TCW IDE + DLLs), but **the CD carries no compiler binary** (no
  BCC32/BCC/TLINK anywhere; it is the Windows-IDE-only release).  The
  compiler needs the actual **Borland C++ 4.5/5.0 floppy set** (different
  archive.org item), not this CD: extraction deferred pending that source.
- **Symantec C++ / Zortech C++**: detected as family hints. Intel C++ has
  the `icc-5.0.1-010525z` profile.

### Reproducible, self-contained builds

Every toolchain image builds **reproducibly from a clean checkout with only
docker**: no host files:

- **Base** (`base/` in the recompile-toolchains checkout, `rebrew/base:1.0`)
  pins the debian digest, so apt resolves the same snapshot on every build.
- **Downloads are SHA-256-verified.** Examples include the `msvc-6.0` tarball,
  the dated Open Watcom snapshots listed above, and the Borland InstallShield
  payload. A changed source fails the build.
- **The six 16-bit `archaic-toolchains` profiles** (msvc-1.0/1.5/1.52, borland-2.0/3.1,
  delphi-1.0) download the same pinned `archaic-toolchains` codeload tarball
  their image builds from, sha256-verified and extracted with the wrapper
  directory stripped.  `rebrew toolchain vendor <name>` reproduces that tree
  with no user-supplied media: it downloads the pin, and for delphi-1.0
  renames the tarball's `delphi-lib/` to `DELPHI/LIB`, the path DCC.CFG and
  the Docker wrapper uses.
- Extraction tolerates 7z's warning exits but **verifies the compiler
  binary exists**, so a bad extraction fails loudly.
- All images carry **OCI provenance labels** (source/license/title).

`rebrew toolchain smoke` is the **byte-reproducibility gate**: it compiles
a fixed source in each image with deterministic inputs (fixed work dir +
fixed source mtime; OMF/COFF objects embed the source path and
modification time) and verifies the object sha256 against golden bytes.
Before the hash it checks what machine the object is for: an ELF or COFF object
whose machine (ELF `e_machine` and class, COFF machine type) is not the
profile's declared target (the catalogue row's `arch`, and `bits` from the
registry where it sets them, else from the row) is `MISMATCH (writes <arch>/<bits>,
declared <arch>/<bits>)` and fails the run, whatever its golden says: an image
that compiles for another architecture produces objects no target of the profile
can match (`msvc-9.0-sp1` wrote IA-64 objects under an x86 name). 16-bit x86
profiles and other object formats are not checked. A withdrawn profile is skipped.
Smoke recipes mask volatile fields such as COFF timestamps and Turbo C
2.0 / 3.1 COMENT ticks. With no profile argument, the command iterates over
the built-in smoke recipe table. An earlier local `borland-2.0` image
differed from its recorded golden. When a pinned source is bumped (new
tarball/snapshot), `rebrew toolchain smoke --print-goldens`
regenerates the masked hashes WITHOUT comparing: run it twice, confirm
the hashes are stable, then paste them into `_SMOKE_GOLDEN`.

For a newly registered or overlay profile without a golden, select a
compatible built-in smoke recipe explicitly:

```bash
rebrew toolchain smoke msvc-6.0-sp5-crt --fixture msvc-6.0-sp5 --print-goldens --json
```

`--fixture` reuses the source, compiler flags and timestamp mask. It requires
a named profile and `--print-goldens`; no expected hash is inherited and the
golden table is not modified. Missing recipes, missing runners and nonzero
compiler exits report infrastructure failures. Existing output is removed
before each compile so an old object cannot satisfy the gate.

Exit code: `1` when an object does not match its golden (the image drifted,
which is the finding this gate exists to surface), `2` when a toolchain
could not run at all (missing image, docker timeout, no object produced).
`--json` reports the same split in `{"results": …, "passed": false}`.

`rebrew toolchain vendor <name>` assembles the **host tree** from the same
pinned source the image builds from (a sha256-verified download), extracting into `<family>/<version>-<arch>/source` under the
recompile-toolchains checkout, so host trees and containers are
byte-identical.  Two layout rules apply during assembly:

- **MSVC 6.0 keeps the `VC98/` master layout**: the pinned `msvc600`
  source (archaic-msvc) already ships the classic `VC98/` wrapper
  (`VC98/Bin/CL.EXE`, matching the canonical config paths and every legacy
  `tools/MSVC600/VC98/...` reference), so `vendor` applies no wrap; the
  decomp.me mirrors (flat `Bin/Include`, no `Lib`) are compile-only:
  `rebrew doctor` warns about the missing lib path, which is expected and
  harmless for `/c` object builds.

### Toolchain Detection (doctor alignment check)

`rebrew doctor` runs a "Toolchain alignment" check that guesses what
actually built the target and warns when the configured `[compiler] profile`
cannot byte-match it.  The detector is also exposed directly:
`rebrew toolchain detect <binary>` (works standalone, outside any project;
handy for "what built this exe?" before onboarding a new binary).  With a
project present it additionally reports whether the configured profile can
byte-match the detection (`--json` machine-readable).  Detection is layered,
best-first:

1. **Detect It Easy** (`diec -j --heuristicscan`): the strongest signatures
   for MSVC (per-version, e.g. `12.00.9782` = MSVC 6.0), Borland/Delphi,
   linkers.  Used when `diec` is on PATH or vendored at `tools/diec/diec`
   with the bundled libraries it loads in `tools/diec/lib/`.  The supported
   version is Detect It Easy 4.0 (release `4.0.0`,
   https://github.com/horsicq/DIE-engine/releases/tag/4.0.0; on Arch the
   `detect-it-easy-bin` package); 3.x is not supported.  Without it the
   evidence records `Detect It Easy not available` and the other backends
   decide.
2. **PDB** (`llvm-pdbutil`), when a sibling `.pdb` exists: the `S_COMPILE3`
   record carries the compiler version and can include symbolic CodeView
   flags, which describe compilation attributes. A `.zig-cache`
   module path identifies Zig builds.
3. **PE metadata** (Rich header / linker version / CRT imports): the
   strongest **per-version** MSVC fingerprint, no external tool: LINK.EXE's
   Rich header records the compiler front/back-end build, which combined
   with the optional-header linker version pins the exact compiler (e.g.
   linker 6.0 + C1 9782 = `12.00.9782` = `msvc-6.0-sp6`; the VC 6.0 SP
   builds are distinct C1 builds: 8168 RTM, 8447 SP3, 8966 SP5, 9782 SP6).
   VC 2.0-4.2 linkers write no Rich header; the linker version alone
   names the version (2.50 -> VC 2.0, 3.0 -> 4.0, 3.10 -> 4.1, 4.20 ->
   4.2; a bare 2.x is ambiguous with MinGW).  The msvcpX.dll import
   (msvcp60/70/71/80/90/100) is a secondary binder.  It runs after PDB so a
   PDB-reported family wins, but before the codegen heuristics so a
   version-exact answer beats a family guess.  The detector then
   suggests the **version-exact** rebrew profile (`suggested_profiles`,
   e.g. `msvc-6.0-sp6`) and `profile_matches_detection` flags a configured
   profile that cannot byte-match (different MSVC version = different
   codegen) before the first compile. When the exact profile is withdrawn,
   detection falls back to the linker era, as it does for an unknown build.
   For C1 30729 (VC 2008 SP1), it suggests the offered `msvc-9.0` profile.
   This is a compiler candidate and does not establish a byte match.
4. **Structural heuristics**: `.buildid` section, GNU `0f 1f` nops vs
   MSVC alignment nops / int3 padding, imports, Delphi RTL strings, and
   GCC-arg-passing era (pre-8 push style vs modern accumulate style).
5. **MSVC optimization fingerprint**: wrapper-call codegen in `.text`
   identifies the optimization level the binary was built with: `/O2`
   (load-first `mov eax,[esp+4]; push eax` + `add esp,N`) vs `/O1`
   (push-[mem] `push dword [esp+4]` + `pop ecx`), or `mixed` when both
   styles appear (per-file /O overrides; common in MS products, e.g.
   Win2K's mspaint).  `/O1` vs `/O2` change wrapper codegen, so compiling
   with the wrong level silently breaks byte-matching at every wrapper
   call site.  The fingerprint feeds `rebrew binary analyze` (Optimization
   line), `rebrew init` (seeds the compiler cflags), and a `rebrew
   doctor` "Optimization level" check that warns on mismatch and points
   mixed builds at per-function flag sweeps.

   **Pre-6.0 constant-caching fingerprint**: a second codegen signal separates
   the MSVC compiler era.  MSVC 4.x/5.0 hoist a small loop-invariant constant
   into a callee-saved register and store it via that register (mov ebx,imm32
   then mov [mem],ebx); MSVC 6.0 folds the constant and emits mov [mem],imm32
   immediates instead.  `src/rebrew/toolchain_detect/` counts store-via-reg sites and
   appends "(pre-6.0 constant-caching codegen; compiler may be MSVC 4.x/5.0)"
   to the version hint when the signal is strong: even when DIE names the
   era 12.00 (MSVC 6.0), because the compiler and the CRT/linker eras are
   independent fingerprints.  This was the missing signal for the Europa 1400
   server (guild-rebrew): its player-init loop caches 1000 in ebx, which
   neither vendored 6.0 compiler (RTM, C1 8168, or SP6, C1 9782) produces;
   only MSVC 4.2/5.0 codegen does, so per-function matching of such loops
   needs the pre-6.0 toolchain (msvc-5.0/msvc-4.2), not msvc-6.0.

   **Codegen fingerprint catalog**: the full set of byte-level fingerprints
   the detector uses (VC 7.0+ `lea esp,[esp]` loop-alignment nops, rep
   movs/stos string-op inlining, magic-number division, SSE2 vs x87 FPU,
   `rep ret` GCC idiom, stack-probe symbol names `__chkstk` /
   `___chkstk_ms` / `__aNchkstk` / `__CHK`, 16-bit MZ entry-code scan) is
   documented per compiler version (with verified byte patterns,
   cross-version deltas and "100% unique" markers) in
   [codegen/](codegen/README.md).  Add new fingerprints to the per-version
   file there first, then wire them into `src/rebrew/toolchain_detect/`.


### Per-Function Toolchain Override

A target built with a **mix** of MSVC versions (e.g. the Europa 1400 server:
mostly 6.0 code, with scattered 4.2/5.0-compiled files) cannot be byte-
matched by any single compiler.  `rebrew test`/`verify`/`diff`/`match` all
honor a per-function toolchain:

- `rebrew test <va> --toolchain msvc-5.0` compiles that one function with
  MSVC 5.0 (the `rebrew/msvc:5.0-win32` image) and can persist the choice
  to `rebrew-functions.toml` (the `toolchain` field, same lifecycle as
  `cflags`). Use `--no-promote` while comparing candidates. A saved
  override lets `verify` and `test --all` reuse the selected profile.
- The metadata value is read through the normal annotation pipeline
  (`merge_into_binding` overlays it onto the parsed function), so any
  tool that compiles a function (test, verify, diff, prove, match, the
  GA, flag sweeps) transparently uses the overridden compiler.
- CLI `--toolchain`/`--cflags` still take precedence over the metadata
  value; the override fills the fallback chain (per-function metadata →
  nearest `rebrew-libraries.toml` → project defaults).
- The compile cache keys on the admitted image id (the tag stays display
  metadata) plus flags and the include-dir closure, so functions compiled
  under different images never share cache entries. A compile whose image
  id cannot be read is not cached.
- **Execution stays image-backed.** The override selects a different image;
  the configured backend and its profile restrictions still apply. An
  msvc-5.0 override uses `rebrew/msvc:5.0-win32`, whose compiler loads its own
  matching C1.DLL/C2.DLL. The old host-Wine machinery that retargeted
  `WINEPATH`/`INCLUDE`/`LIB`/`PATH` per override (`vendored_msvc_env`) is gone.
  ADR-008 records the original Docker standardization.

Compare toolchains with `rebrew test <va> --toolchain <name> --no-promote --json` on each
function and compare match counts; the vendored names are the registry
ids (`msvc-5.0`, `msvc-4.2`, `msvc-6.0`, …) from `rebrew toolchain list`.  The
pre-6.0 constant-caching fingerprint above is the quick triage signal: a
loop that caches a small constant in ebx, esi, or edi is a reason to try
MSVC 4.x or 5.0.

The check fails when the detected family has no compatible profile
(Delphi: document blockers) and passes with a warning for families that may
only match structurally (Zig under `mingw-16.2.0`).  The check is **arch-aware**:
a 16-bit NE/DOS binary (e.g. Windows 3.x games) only accepts 16-bit-capable
profiles whose registry entry has `bits = 16` (e.g. `msvc-1.52`,
`borland-3.1`, `delphi-1.0`, while `watcom-2.0-win32`'s wcc386 is a 32-bit
compiler); configuring `msvc-6.0` on an NE
project passes the family check but would silently produce
`COMPILE_ERROR` for every function, so the arch check catches it with a
concrete fix hint ("switch to msvc-1.52 / borland-3.1 / borland-2.0 or document as
blockers").  See `profile_matches_detection` in
[`rebrew.toolchain_detect`](../src/rebrew/toolchain_detect/__init__.py).

### Extending the registry (third-party / project-local toolchains)

The toolchain registry is not closed: `rebrew.toolchains` is a setuptools
entry-point group whose members are zero-arg callables returning
`dict[str, ToolchainSpec]`; an installed package can add compilers without
editing rebrew source.  The packaged profiles are the base registry; a
duplicate name between any two sources raises `RegistryError`
(`src/rebrew/registry.py`).

Project-local toolchains that are not packaged declare themselves as TOML
files in the directory named by `REBREW_TOOLCHAIN_OVERLAY_DIR`: each file
is one or more `name = { … }` tables of `ToolchainSpec` fields:

```toml
# /path/to/overlay/mytc.toml
[mytc]
image = "rebrew/custom:1.0-win32"
binary = "mycc"
flags_style = "posix"
obj_ext = ".o"
```

Unknown spec fields are a declaration error, as is a `flags_style` outside
`msvc`/`posix` or an `arg_style` outside `msvc`/`posix`/`dos`/`borland`/`watcom`;
a name colliding with a packaged toolchain raises
`RegistryError`.  `arg_style` is the compiler's input/output argument dialect
(`msvc` = `/Fo`, `posix` = `-c -o`, `dos` = source first, `borland` = `-c` +
source-stem object, `watcom` = `-fo=`/`-zq`) and defaults to what
`flags_style` implies, so a plugin only declares it when its call differs from
its flag syntax.  Once registered (by either
mechanism) the toolchain is a first-class profile: usable in
`rebrew-libraries.toml`, per-function metadata, and `rebrew test --toolchain`.
`rebrew toolchain list` reports each toolchain's provenance (`origin`:
`packaged`, `entry-point:<module>`, or `data-file <path>`; the human table
shows the column only when a non-packaged toolchain exists), and `rebrew
doctor`'s Cache check reports an unregistered `[cache] backend` before the
first compile.

The following extension points complete a plugin toolchain's integration:

- **`rebrew.flag_sets`**: sweep axes for the GA.  A zero-arg callable
  returning `dict[profile, (Flags, tiers)]` (tiers = `{tier: [axis ids]}`
  with `"full": None` meaning all axes).  Without one, `rebrew match flags`
  refuses a posix-style profile rather than compiling invalid combinations,
  and an MSVC-style profile falls back to the `msvc-6.0` axes.
- **`rebrew.toolchain_detectors`**: detection-family alignment.  A zero-arg
  callable returning `dict[family, list[profile]]`; the profile is then
  accepted by `rebrew doctor`'s family check and `rebrew init
  --guess-compiler` for that family (e.g. an MSVC-derivative plugin
  declaring `{"msvc": ["mytc"]}`), and a family the packaged table marks
  un-matchable becomes matchable when a plugin declares profiles for it.
- **`rebrew.binary_detectors`**: recognition of genuinely novel compiler
  families.  A callable `(path) -> ToolchainInfo | None` runs when every
  packaged backend (DIE/PDB/PE metadata/heuristics) leaves the family
  unknown; the first non-None result supplies the family, which then flows
  through the alignment table above.  Together the two groups make a novel
  compiler detectable end-to-end: `rebrew toolchain detect` names it and
  doctor/init accept its profiles.
- **`rebrew.library_presets`**: known-library build settings.  A zero-arg
  callable returning `dict[name, {toolchain, cflags}]`; `library = "<name>"`
  in a `rebrew-libraries.toml` then fills missing fields from it.
- **`rebrew.msvc_versions`**: version-exact MSVC matching.  A zero-arg
  callable returning `dict["build:<n>" | "linker:<M>.<m>", list[profile]]`
  (e.g. `{"build:8168": ["mytc"]}`); the profiles join the version-exact
  `suggested_profiles` for that build/linker era, so the doctor's
  "different compiler build" check accepts an MSVC-derivative plugin for
  the exact build it matches (union per key: a build number is evidence,
  not an identity).
- **`rebrew.binary_loaders`**: parsing of novel container formats.  A
  callable `(path, fmt) -> BinaryInfo | None` runs when LIEF cannot parse
  the file (NE/MZ are already native); the first `BinaryInfo` result is used.
  A loader or detector that raises, or returns another type, is skipped
  with a warning.

A registered toolchain may declare `bits = 16` in its spec (entry-point or
overlay TOML) to join the 16-bit arch-alignment set: it is then accepted on
x86_16 DOS/NE targets and flagged on 32/64-bit binaries, exactly like the
packaged 16-bit profiles.  Plugin CLI commands (entry-point groups
`rebrew.commands` / `rebrew.multicommands`) group under a dedicated
`Plugins` help panel, separate from the packaged command panels.

`rebrew.flag_sets` and `rebrew.library_presets` are tuning data: a provider
may override a packaged name.  `rebrew.toolchain_detectors` extends the
packaged family sets (union).

#### Local Borland 5.0 through Wine

To use your own Borland 5.0 install on Linux, create an executable launcher
at `/absolute/project/tools/bcc32-wine`. Adjust the paths for your install.

```sh
#!/bin/sh
exec /usr/bin/wine /absolute/project/tools/BC5/BIN/bcc32.exe "$@"
```

Save `borland.toml` in the directory selected by `REBREW_TOOLCHAIN_OVERLAY_DIR`.
Omitting `image` selects the native runner. The packaged `borland-5.0` profile
uses a container.

```toml
["borland-5.0-local"]
binary = "bcc32-wine"
host_path = "/absolute/project/tools"
flags_style = "posix"
arg_style = "borland"
bits = 32
```

Set these fields in `rebrew-project.toml` and keep your project's other
compiler settings.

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
per compiler version, from VC 2.0 through VC 10.0 (every VC 6.0 SP level,
VC 5.0 + SPs, VC 7.0/7.1, VC 8.0/9.0/10.0). `rebrew toolchain vendor <name>`
fetches and verifies the pinned tree for a profile (repo names in the matrix
below).

### The MSVC 1.0–11.0 matrix

This table covers selected MSVC profiles through 11.0. Each row names a `ToolchainSpec` + pinned sha256 source
(`rebrew toolchain vendor <name>` assembles the host tree; `rebrew toolchain
build <name>` builds `rebrew/msvc:<version>-<arch>` from the same tarball), a
config/init/detect profile, and a smoke-gate golden.

**Standalone use**: the docker build source lives in
[`maci0/recompile-toolchains`](https://github.com/maci0/recompile-toolchains);
Dockerfiles, wrappers, the shared `base` image and the pinned-source
manifest (`sources.json`). The images download SHA-256-pinned sources. The six
classic 16-bit profiles use the `archaic-toolchains` archives described under
[reproducible builds](#reproducible-self-contained-builds). Rebrew
sources its `toolchain build`/`vendor` from a checkout of that repo: the
sibling directory by default, overridable via `REBREW_TOOLCHAINS_DIR` (a
missing checkout errors with
`git clone https://github.com/maci0/recompile-toolchains ../recompile-toolchains`;
a git checkout not at the vendored release tag `v<TOOLCHAINS_RELEASE>` is
refused until checked out at that tag).
Any tool (e.g. a `recompile`-style compiler-as-a-service) can build or
pull these images without rebrew itself.

| Profile | Version | CL.EXE | Compiler | Source | Runtime |
|---|---|---|---|---|---|
| `msvc-1.0` | 1.0 (1992, 16-bit) | n/a | 16-bit Phar Lap | `archaic-toolchains/msvc10` | DOSBox |
| `msvc-1.5` | 1.5 (1993, 16-bit) | n/a | 16-bit Phar Lap | `archaic-toolchains/msvc15` | DOSBox |
| `msvc-1.52` | 1.52 (1995, 16-bit) | n/a | 16-bit Phar Lap | `archaic-toolchains/msvc152` | DOSBox |
| `msvc-2.0` | 2.0 (1994) | 9.00 | first 32-bit | archaic-msvc `msvc200` | docker |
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
  image wrappers (DOSBox inside the image); objects are 16-bit
  OMF decoded by `rebrew.formats.omf16`: verified end-to-end (VC 1.5
  produces a parseable `push bp`-style function object).
- **`msvc-1.0` (VC 1.0)** compiles end-to-end: the tree was assembled from
  the WinWorld 3.5" floppy set (SZDD payload decompressed, pinned tarball);
  CL.EXE is a Phar Lap TNT DOS-extender (PE32) that runs headless under
  DOSBox in the image (`cl10` wrapper), producing 16-bit OMF decoded
  by `rebrew.formats.omf16`; smoke-gated and verified (the object for the
  smoke source is byte-identical to 1.5/1.52's, the shared 16-bit codegen).
- **Service packs share compiler binaries**: the real VC 6.0 compiler line is
  **12.00.8168 through SP3** (the RTM..SP3 driver is byte-identical; sha
  `c2eed74a…` in the pinned `msvc600` tarball; the legacy vendored tree
  carries the `91ca0dde…` build of the same 12.00.8168 version) and
  **12.00.8804 from SP4 on**; verified against the official Microsoft
  **Visual Studio 6 SP4 CD** (archive.org item
  `microsoft-visual-studio-6-sp4-x05-78387-x05-78367d1-2000-microsoft-cd`,
  part numbers X05-78387 / X05-78367D1): its `vc98/bin/cl.exe` is exactly
  12.00.8804, the same binary SP4/SP5/SP6 carry (sha `1bf99f20…`).
- **SP1/SP2/SP3 profiles**: SP1/SP2/SP3 changed no compiler binaries and no
  include headers (verified from the official SP2 disc payload); the delta
  is CRT/MFC sources+libs and the runtime DLLs.  `msvc-6.0-sp1` and
  `msvc-6.0-sp2` thus share msvc-6.0's byte-identical smoke object; the
  `msvc-6.0-sp1` tree is a reconstruction (RTM + the SP1-fixed files from the
  cumulative SP2 payload) because the standalone SP1 payload
  (`VSE600SP1.EXE`) is not preserved in any public archive: see the repo
  README.  `msvc-6.0-sp4` carries the SP4 headers/libs + the 8804 compiler
  (decomp.me `msvc6.4` Bin, sha-verified byte-identical to the SP4 CD).
- **VC 2008 SP1 withdrawn**: the inspected `VC/bin/cl.exe` reported
  15.00.30729.01 and wrote IA-64 objects (COFF machine `0x0200`). The profile
  needs the x86 SP1 compiler before it can be offered again. See
  [withdrawn compilers](#withdrawn-and-uninstalled-compilers) for CLI behavior.
- **VC 11.0**: `msvc-11.0` is VS 2012 (cl.exe 17.00.50522).
  The registry also includes `msvc-12.0-u4` for Visual Studio 2013 Update 4.
- **Retired names**: the old `msvc6.3` / `msvc6.6` aliases are gone; the
  registry names are `msvc-6.0-sp3` / `msvc-6.0-sp6`, and a config naming the
  old aliases is an unknown profile and fails to load.
  The `msvc6.3` string still appears in doctor's legacy-path download hints,
  where it names the decomp.me tarball, not a profile.  `msvc-7.0` and
  `msvc-7.0-rtm` both build the VC 7.0 RTM compiler (13.00.9466) from
  `msvc700`, into the `7.0-win32` and `7.0-rtm-win32` dirs; the 13.10.3077
  build is `msvc-7.1`.

#### Historical decomp.me compiler mirrors

Vendored MSVC trees use `bin/cl.exe`, `include/`, and `lib/`, with casing
that varies by version. Earlier `msvc-5.0` (11.00.7022) checks used Microsoft
VC5.0 product binaries such as `BIND.EXE`.

The recorded decomp.me Win32 compiler collection came from
`github.com/decompme/compilers` (`platforms/win32/`) and OmniBlade's `msvcwin9x`
release. The preservation release at
`github.com/archaic-toolchains/msvc600-win9x/releases/download/2026-11-10/`
copied a subset byte for byte: msvc6.0/6.3/6.4/6.5/6.5pp/6.6/7.0, without
`Lib` directories. The table describes those archives:

| Version | File | CL version | Notes |
|---------|------|------------|-------|
| msvc6.0 | `msvc6.0.tar.gz` (6.2 MB) | 12.00.x | same SP line as the local master |
| msvc-6.0-sp3-win32 | `msvc6.3.tar.gz` (6.6 MB) | 12.00.8168 | SP3 C1 build 8447. In the [corpus probes](codegen/msvc/msvc-6.md), SP3 generated the same bytes as SP6. |
| msvc-6.0-sp6-win32 | `msvc6.6.tar.gz` (6.6 MB) | 12.00.8804 | **SP4+ driver: distinct from `msvc-6.0`'s RTM..SP3 8168** |
| msvc-7.0-win32 | `msvc7.0.tar.gz` (33 MB) | 13.10.3077 | The mirror contains a 7.1 build. `rebrew toolchain vendor msvc-7.0` assembles the `Vc7/` tree for 13.00.9466 from the current pin. |
| msvc4.x/7.1/8.0 | Absent from this mirror snapshot | n/a | |

These archives have flat paths. The base profile's vendored tree uses
`recompile-toolchains/msvc/6.0-win32/source/VC98/`.

- msvc-6.0-sp3-win32/6.6: `Bin/CL.EXE`, `Include/`, **no `Lib/`** (compile-only; link with
  a full toolchain's Lib, e.g. the master's).
- msvc-7.0-win32: `Bin/cl.exe` (lowercase!), `Include/`, `MFC/`, **no `Lib/`**.

To use the base profile, install its image with `rebrew toolchain pull msvc-6.0`
or build it with `rebrew toolchain build msvc-6.0`. Select SP3 or SP6 with
`rebrew init --toolchain msvc-6.0-sp3` or `rebrew init --toolchain msvc-6.0-sp6`.
`tests/test_toolchain_roundtrip.py` checks `EXACT` against each profile's own
image and skips when that image is unavailable. For a manual round trip,
compile a snippet, link it against a full toolchain's `Lib`, intake the
result, and use `rebrew test` to check for `EXACT`.

#### Service packs: what differs, and how to tell which one a target used

The seven `6.0` through `6.0-sp6` images use two CL.EXE driver versions and
different include and library trees. `6.0-sp5-pp` reuses the SP5 12.00.8804
driver under `/opt/msvc6.0-sp5-pp/VC98/Bin`. `6.0-win9x` ships its own 12.00.8168
build under `/opt/msvc6.0-win9x/Bin`. The root column is each profile's
registry `tool_root`, including the image's `Bin` or `bin` casing. The wrapper
and `LIBCMT.LIB` columns record earlier local image measurements.

| Image | CL.EXE | Container toolchain root | Wrapper exports INCLUDE/LIB | LIBCMT.LIB sha256 |
|---|---|---|---|---|
| `rebrew/msvc:6.0-win32` | 12.00.8168 | `/opt/msvc6.0/VC98/Bin` | yes | `1ef9c27b4f76…` |
| `rebrew/msvc:6.0-sp1-win32` | 12.00.8168 | `/opt/msvc6.0-sp1/VC98/bin` | **no** | `1ef9c27b4f76…` |
| `rebrew/msvc:6.0-sp2-win32` | 12.00.8168 | `/opt/msvc6.0-sp2/VC98/bin` | **no** | `1ef9c27b4f76…` |
| `rebrew/msvc:6.0-sp3-win32` | 12.00.8168 | `/opt/msvc6.0-sp3/VC98/Bin` | **no** | No `Lib` in the measured image |
| `rebrew/msvc:6.0-sp4-win32` | 12.00.8804 | `/opt/msvc6.0-sp4/VC98/bin` | **no** | `5dc8e4bc5377…` |
| `rebrew/msvc:6.0-sp5-win32` | 12.00.8804 | `/opt/msvc6.0-sp5/VC98/Bin` | **no** | `28b9f0496237…` |
| `rebrew/msvc:6.0-sp6-win32` | 12.00.8804 | `/opt/msvc6.0-sp6/VC98/Bin` | yes | `a541c95e5ffd…` |

Two consequences:

- **Include and library paths.** `run_toolchain` derives `INCLUDE` and `LIB`
  from each profile's `tool_root` through `rebrew.compiler.toolchain.image_msvc_env`,
  as the CMake bridge does. In the earlier builds, only the base and SP6
  wrappers set both paths. Without the derived environment, SP1 through SP5
  failed with `C1083` (`score: Infinity`, `0/0`).
  `rebrew match toolchains <seed.c> --toolchains 6.0` also selects
  `msvc-6.0-sp5-crt`, `msvc-6.0-sp5-pp`, and `msvc-6.0-win9x`. To check
  just the seven table rows, add
  `--exclude-toolchains msvc-6.0-sp5-crt,msvc-6.0-sp5-pp,msvc-6.0-win9x`
  and compare their reported `bytes` counts for the same seed.
- **CRT and code generation.** In those builds, the 8168 (RTM..SP3) profiles
  with a `LIBCMT.LIB` shared one copy. SP4, SP5, and SP6 each had a different one,
  including differences in the CRT small-block-heap family (`___sbh_*`,
  `___old_sbh_*`). In a sweep of a target's near-miss functions, the seven
  builds produced byte-identical objects for all but one function,
  whose only cross-build difference was `obj 2055` versus `obj 2030` between
  `{SP3, SP4}` and the rest (neither matching the target).  Sweep the
  near-misses, but do not expect the SP level to close a layout or register
  mismatch.

To identify which service pack built a given target, compare the target's own
CRT function bodies against each candidate `LIBCMT.LIB` with the member's
relocation slots zero-filled: linked-in library code is byte-identical to the
member outside its own relocations, and the variant that covers the most
target functions built the binary.  `docker cp
<container>:/opt/msvc6.0-spN/VC98/Lib .` extracts a candidate from a container
created from that profile's image. `rebrew.formats.archives.parse_archive`
reads the archive and `rebrew.library.gen_flirt_pat.parse_coff_obj` parses
member function bodies. A body that matches only one variant
pins the pack: for the Guild's `server.dll` the sbh family matched SP4/SP5/SP6
and not the 8168 builds, and `___old_sbh_resize_block` (169 B at `0x1001e638`)
matched SP5 alone.

Update the registry's `tool_root` in the same change as any Dockerfile
install-path change.

### Provenance & checksums (official releases only)

The [vendored manifest](../src/rebrew/compiler/toolchains.json) records the
current sources and full SHA-256 values. `rebrew.compiler.toolchain_data.pinned_sources`
reads the same pins that the Dockerfiles verify. `rebrew toolchain vendor`
refuses a hash mismatch. Use `rebrew toolchain smoke` to compare eligible
builds with their golden object hashes, including the 16-bit `msvc-1.0` profile.

Prefer original Microsoft compiler binaries from `archaic-msvc` where
available. Use preservation sources for gaps. Some pinned trees combine
official payloads or reconstruct service-pack layouts:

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

The `archaic-toolchains` preservation repositories also document the Borland,
Turbo C, Open Watcom, and Delphi media and checksums.

## 16-bit Windows NE Binaries (native parsing + disassembly + byte matching)

Rebrew parses 16-bit Windows 3.x NE executables natively, including games
and Delphi 1.0 applications with an MZ stub and `NE` header.

1. **NE parsing** (`src/rebrew/formats/ne_loader.py`): MZ `e_lfanew` → NE
   header (segment table with sector math, resident name table = exports,
   module reference + imported names = Win16 imports).  Segments become
   `BinaryInfo` sections with synthetic flat VAs `(segment << 16 | offset)`,
   so `load_binary`, `extract_raw_bytes`, `rebrew binary strings`, and `rebrew
   binary analyze` work on NE targets.  The segment table's DATA bit (0x0001)
   classifies code vs data segments.  A segment table whose on-disk segments
   share file bytes is refused (`NeParseError`): every per-segment pass would
   read those bytes once per entry.  Borland segments carry a `[index\x00][name-string][content]`
   marker (detected conditionally; MSVC 16-bit segments start directly with
   code; function enumeration does not skip bytes for them).  `is_ne` reads the
   signature at `e_lfanew` (Borland puts it at 0x40; the MSVC 16-bit linker
   places it at 0x400, past a fixed stub read).
2. **16-bit disassembly.** The `x86_16` arch preset (`CS_MODE_16`, 2-byte
   pointers) supplies segmented x86 decoding, including far calls and
   segment registers, to `rebrew binary asm show`,
   `rebrew similarity function`, and `rebrew source graph --cu-map`.
3. **Function enumeration.** `rebrew.formats.ne_loader.enumerate_ne_functions`
   runs a 16-bit linear sweep (`push bp` / `enter` prologs, `ret`/`retf`
   epilogs) that handles both conventions; Borland (skip marker+name) and
   MSVC (code from offset 0, with the segment entry forced as a function
   start since MSVC entry code opens `push ds/pop ax/nop/inc bp`).  Each
   segment may decode `SWEEP_DECODE_PER_BYTE` bytes per byte of its length, at
   most `SWEEP_DECODE_BUDGET` (1 MiB); entry-table seeds are decoded first and
   charged like guessed prologs.
   Recorded runs found 1783 functions in `holiday.exe` (Borland) and 137
   in `ski16.exe`, the original 1991 16-bit SkiFree (MSVC).
4. **Strings.** NE targets scan data segments and recognize
   Pascal (length-prefixed) strings in addition to ASCII/UTF-16 runs.
5. **Toolchain detection.** `detect_toolchain` identifies NE targets
   by their segment markers; Borland markers → `delphi` (high confidence),
   markerless segments with content → `msvc` (16-bit MSVC-style); falling
   back to RTL string evidence when segments are absent.
6. **16-bit compilation and byte matching.** `msvc-1.52` runs the Phar Lap
   TNT DOS-extender compiler under DOSBox in `rebrew/msvc:1.52-win16`. The
   `cl16` wrapper accepts a source argument and supplies `/nologo /c`.
   `rebrew test`, `rebrew verify`, and `rebrew match flags` support the C89
   objects it emits. The flag sweep covers 75 targeted combinations,
   including memory models `/AS /AM /AC /AL`. `msvc-4.2` emits i386 COFF
   for 32-bit matching.

`rebrew.formats.omf16` decodes MSVC 1.52 unoptimized code from `0xA0` records
with `PUBDEF` (`0x90`) publics and `/O`-optimized code from `0xC2` records
with `0x96`/`0xCA` name lists. `parse_obj_symbol_and_relocs` extracts
rel16 (`e8`/`e9`), absolute disp16, and far16 (`9a`/`ea`) slots. If native
extraction fails, it can fall back to objconv-to-COFF conversion. Stock
objconv can crash on these 16-bit objects. The fixed `tools/objconv/objconv`
build adds 16-bit relocation methods and COMDAT-to-COFF section support
(see its `PR-16BIT-OMF.md`). See [OMF notes](OMF_NOTES.md) for format details.

The workflow for a 16-bit target is: `rebrew intake <ne.exe>` (enumerates +
documents every function as a STUB blocker; Delphi functions are marked
audit-only in `rebrew todo --category documented`), `rebrew binary analyze <ne.exe>` for the
intelligence dossier (format, toolchain family, imports, strings),
`rebrew binary asm show <va>` for disassembly.  For byte matching, set `compiler.profile`
to a `bits = 16` profile that emits a per-function object (for this MSVC
16-bit line, `msvc-1.52`, `msvc-1.5`, or `msvc-1.0`; also `borland-2.0`,
`borland-3.1`, `watcom-2.0-win16`), or `delphi-1.0` for a Pascal program.
`rebrew verify` then runs the full compile/compare loop.  A 32-bit profile
short-circuits with a notice and exits 2. In the recorded SkiFree
run, the `msvc-1.52` image compiled all 137 functions with zero `COMPILE_ERROR`
results.

For Delphi application targets such as `holiday.exe`, see
[Delphi 1.0 builds](#delphi-10-16-bit-ne-whole-program-builds) for the Pascal
whole-program workflow and C comparison limits.

---

## Disassemblers & Decompilers

### Ghidra

With ReVa MCP configured, Rebrew can request decompilation and caller
references, and read live data labels. Function creation and bookmarks also
support the Ghidra CLI backend. Field exchange, including names, comments,
and types, goes through a BinSync state directory. See
[Ghidra and BinSync integration](BINSYNC_INTEGRATION.md).

### radare2 / rizin

Rebrew invokes `rizin` for function discovery. The `r2ghidra` and `r2dec`
backends use Rizin's `rz-ghidra` and `rz-dec` plugins or their radare2
counterparts. See [skeleton options](CLI.md#rebrew-skeleton) for the backend list.
Inspect and correct questionable extents before using them as byte-match
inputs. See [function discovery](#function-discovery).

### IDA / Binary Ninja

Exchange supported fields with their BinSync plugins using a state directory.
Use [FLIRT signatures](FLIRT_SIGNATURES.md) to check library attribution.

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

See the [package manifest](../pyproject.toml) for runtime dependencies and
optional extras. For installation and build prerequisites, see
[Quick Start](../README.md#quick-start) and [contributor setup](../CONTRIBUTING.md#bootstrap-clean-clone).

## Function Discovery

`rebrew binary functions` combines format-specific discovery backends into
an inventory of `{va, size, name}` records. Use `--output` to save that
inventory. See [discovery and extent rules](CLI.md#rebrew-binary-functions)
and [name normalization](NAME_NORMALIZATION.md) for results from other tools.

## Usage Recommendations

Use [compiler detection](#toolchain-detection-doctor-alignment-check) to select
a profile and [flag sweep tiers](FLAG_SWEEP_TIERS.md) to choose the search
breadth. See the [workflow guide](WORKFLOW.md) for comparing, diagnosing, and
matching functions.

## Native build timestamps

For local Docker builds, `SOURCE_DATE_EPOCH` is decimal UTC seconds. Native
Linux compilers receive the standard variable. Wine-based CMake drivers and
compiler wrappers use the pinned base-image clock, so native CL/LIB/LINK
produce their own dated output. There is no object or PE timestamp patch.
Wine clock support is limited to `0..2147483647`; other values fail before
the native tool runs. Monotonic clocks and file mtimes remain real, and
Wineprefix initialization happens before clock control. The wibo runner is
unsupported for this clock because its static executable bypasses preloading.
Images with Zine clock support use its guest clock. Object and verification
cache identities include the epoch.

Rebuild existing images with `rebrew toolchain build <profile>` to install
the clock helper and its pinned 32-bit/64-bit libfaketime 0.9.13 libraries.
The build resolves the Dockerfile's `ARG BASE_IMAGE` default and builds that
base first. Setting the epoch on an old image fails instead of silently
using real time. The clock dependency and its complete source/license live
in the sibling recompile-toolchains base recipe.

```sh
SOURCE_DATE_EPOCH=1071482016 rebrew build driver lib -- /nologo /MACHINE:IX86 /DEF:src/server.def /OUT:build/server.lib
SOURCE_DATE_EPOCH=1771046057 rebrew build driver link -- <ordinary link arguments> build/server.exp
```

An EXP generated by native LIB retains its export timestamp through LINK;
the later native LINK invocation supplies the COFF timestamp. Use separate
build phases when the reference carries different stamps. This controls
timestamps only; it does not establish data, import, relocation or header
layout equality. Remote recompile services do not inherit this local clock.

## Rebrew executable selection in generated CMake toolchains

`rebrew build cmake-toolchain` resolves Rebrew again on each configure, discarding
an old `_REBREW_EXECUTABLE` cache entry. Set the `REBREW_EXECUTABLE` environment
variable to an existing absolute executable path to select a specific install;
without it the toolchain takes the first `rebrew` on `PATH` and refuses a
resolution that is not an existing absolute file. Regenerate older toolchain
files and reconfigure after moving a uv environment; already-generated build
recipes retain their configured executable until then.
