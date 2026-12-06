# RFC-001: Supervised subprocesses for tenant parsers

- **Status**: Accepted (2026-11-30).
  Stages [(a)](#fork-server-stage-a), [(b)](#stage-b) and [(d)](#stage-d)
  shipped in this checkout. [(c)](#stage-c) is partial.
- **Date**: 2026-12-01 (proposal recorded)

## Problem

The original proposal counted 28 of 47 `rebrew ops serve` operations
running in the worker. Other operations still parsed uploads in the worker
before starting a child command. One worker process serves every tenant of an engine. In
process, `timeout_seconds` is only how long a caller waits: nothing stops the
work (`Op` docstring), a regex or a C extension holds the GIL, and memory is
the pod's, so one request can stall or kill every other tenant's calls.

Each bug of this kind has been fixed where it was found, by bounding the one
input that reached it. The fixes are correct, but each needed a reviewer to
find the input first, and the class is open: any parser, pattern or count
that a tenant's bytes can drive is the next instance.

## Evidence

Three critical defects found by review in November 2026, all in the shared
worker process, all reached through `rebrew.dispatch` with tenant data:

| Defect | Input | Cost | Fixed by |
| --- | --- | --- | --- |
| A tenant regex | `[project.address_comments] regex` in an imported project | exponential backtracking per source comment; GIL held for hours | built-in pattern only for worker projects, 4,096-character comment cap (6.96.0) |
| A fixed regex | `__declspec(` plus about forty bytes in a source | exponential backtracking in a fixed pattern; GIL held for hours | linear attribute scan (6.96.0) |
| A count | `f@4000000000` as a name in an imported inventory | one parameter per four bytes: 1 million took 23 s and 1.1 GiB; a billion cannot finish | `MAX_DECORATED_ARG_BYTES`, inventory name validation (6.96.2) |

Three more have the same shape: a tar header's declared size buffered whole
(2 MB of upload for 4 GiB; 6.96.0), a 1 MiB FLIRT `.sig` inflating to 2.1 GiB
in the worker and again in its child (6.96.2), and an imported project's
`[project] jobs` starting one thread and one hosted compile per source (6.96.2).
The rebrew pod's memory limit is 4 GiB.

## Proposal

The proposal below records the original design. The shipped worker returns
504 `deadline-exceeded` for elapsed wall time and 422 `resource-limit` for a
child that hits its CPU ceiling. The resident-memory estimate also changed
during [stage (d)](#stage-d).

Run each op that parses tenant data in a supervised child process with three
ceilings, and keep the worker process free of tenant parsing.

- **Process.** The worker keeps a fork server: a process that has imported
  `rebrew.ops` and the parsers, and forks one child per call. The child runs
  the op's handler and writes the reply to a pipe; the worker relays it. Ops
  that already run a `rebrew` child command keep it, and their in-process
  pre-checks (the FLIRT parse, the archive unpack) move into the forked child.
- **Ceilings**, per op, published in the dispatch schema beside
  `timeout_seconds`:
  - wall time: the op's existing `timeout_seconds`, now enforced: at the
    deadline the worker kills the child's process group and answers 504
    `deadline-exceeded`, as it does for child commands today;
  - CPU time: `RLIMIT_CPU` set in the child before the handler runs, a
    multiple of the op's measured CPU time on the largest real inputs; the
    proposal originally assigned `deadline-exceeded` to `SIGXCPU`. The
    shipped classification is `resource-limit`;
  - address space: `RLIMIT_AS` set in the child, sized per op from measured
    peaks with room (most in-process ops stay under 256 MiB; analysis and
    decompilation need more). An allocation past it raises `MemoryError` in
    Python or aborts a C extension; either way only the child ends.
- **Classification.** A child that dies by signal or by a ceiling is a
  refusal of that call (`resource-limit`, 422, with the ceiling named), not an
  engine error: the input was too large for the published bound. A child that
  exits with an unexpected status is 500 `engine-error`, as now.
- **Concurrency.** `serve --concurrency` (default `DEFAULT_CONCURRENCY`, 4)
  and `MAX_CONNECTIONS` (64) stay; a slot now holds a child, so the pod's
  memory is at most the worker plus one child per slot at its address-space
  ceiling. The chart's memory limit is
  then a sum the configuration can check, not a hope.

## Cost per call

Measured on the 6.96.1 tree (2026-12-01, CPU time, on a development host):

- a cold `rebrew --version` child: 113 ms CPU, 31 MiB peak RSS;
- importing `rebrew.ops` once: 75 ms CPU, 27 MiB;
- a fork and exit of a process that holds that import: 0.52 ms CPU.

A fork server thus adds about half a millisecond of CPU per call plus the
reply's copy through a pipe (replies are at most `MAX_REPLY_BYTES`, 64 MiB).
Not measured: copy-on-write faults of a child that touches much of the
parent's heap, and the cost of re-opening per-process caches (the inventory
JSON cache, the registry snapshot), which a forked child inherits warm but
cannot write back to the parent.

## Accounting and retries

- A compiling op's child and its commands append to the call's remote
  compile ledger, which the worker owns: each recompile call's begin line is
  written before the request is sent, and its end line when it is answered.
  A child killed by a ceiling writes nothing more, and the worker answers
  from the ledger: its `resource-limit` counts every recompile call in flight at the kill as unsettled, so
  the backend records an unsettled compile, never a zero. A call that never
  left the worker has no begin line and is not reported.
- A `resource-limit` refusal is not retryable: the same input hits the same
  ceiling. `deadline-exceeded` keeps its current retry semantics. Busy (503
  with `Retry-After`) is unchanged.
- A child that dies part way must leave the project as it was.
  `import_archive` already unpacks and captures in scratch and replaces the
  project with one rename at the end; every other op that writes in process
  needs the same check before it moves into a child.

## Left out

- Seccomp, namespaces or a separate user for the child. They answer a
  different threat (code execution), and nothing tenant-supplied executes.
- Per-tenant quotas or fairness between tenants. The ceilings bound one call;
  admission across tenants stays the backend's.
- Making every handler interruptible. Ceilings make a stuck handler cheap
  without rewriting it.
- Replacing the input bounds the findings added. They stay: a ceiling turns a
  denial of service into a refused call, a bound gives the tenant an exact
  reason.

## Decision (2026-11-30)

The accepted plan called for four independently gated stages:
(a) the mechanism with `rebrew.skeleton`; (b) the ops of the defects in the
evidence table; (c) every other op that parses tenant data; (d) the ceilings
published per op in the dispatch schema, measured on the corpus's largest real
inputs, and the chart's memory limit checked against the worker's concurrency
times the largest ceiling. The input bounds already added stay: the ceilings are
the second line, not a replacement. The open questions were answered:

1. **A fork server**, not a fresh child per call. The product's latency target
   is 20 ms per call.
2. **A new problem code**, `resource-limit` (422, not retryable, the ceiling
   named in the detail). The backend maps it to its own declared refusal; a
   compiling op's refusal counts every recompile call in flight at the kill as unsettled.
3. **No op that parses tenant data stays in process.** An op that cannot move
   is named in the schema as in-process, and its inputs carry explicit bounds
   with tests. A new op is supervised by default, and a test over the op
   registry fails for an op that declares neither.

## Fork server (stage a)

`rebrew.ops.supervise` uses `multiprocessing`'s `forkserver` start method. The
fork server is its own interpreter. It imports `supervise.PRELOAD`: the
caller's `__main__`, and `rebrew.ops.preload`, which imports every rebrew
module with its lazy imports resolved and acts on nothing else. It then only
accepts fork requests and forks. It never serves a request. It starts no
thread, so no other thread can hold a lock at the moment it forks. A test reads
the server's `/proc/<pid>/task` from a supervised child and holds it to one
thread. The same test holds a real skeleton call to importing no rebrew module
past the preload.

`multiprocessing` keeps one fork server per process, and a preload set after it
started is silently ignored: a default `ProcessPoolExecutor` starts it on Python
3.15. Owning a separate server would mean copying `popen_forkserver.Popen._launch`
and the private pieces it uses, so the supervisor keeps the shared one and
verifies it: `supervise.start()` starts the server with the preload, or forks a
probe child that reports whether `rebrew.ops.preload` is there. `rebrew ops
serve` runs it at startup and refuses to start without the
preload (`ops call` answers one op, and checks at that call). In any other process, the first supervised call runs it, and a server
something else started answers every supervised call 500 `engine-error`, with
the reason logged once. Rebrew's own code starts no process pool; the libraries
it calls were not all checked, and the probe makes that safe either way.

A child sets `RLIMIT_CPU` (with one second of grace before the kernel's
`SIGKILL`) and `RLIMIT_AS` from the op's `Ceilings`. It then answers through
the dispatcher's own `run_parsed`, so its reply and refusals are the ones the
worker process would give. A `MemoryError` ends the child with exit status
`ADDRESS_SPACE_EXIT`, without allocating an answer. The worker kills the child
at the call's deadline or cancellation, and answers `resource-limit` for that
exit status, for `SIGXCPU`/`SIGKILL`, or for any other signal. Supervised ops
need a POSIX worker.

Measured in stage (a) on a development host (CPU time):

- a forkserver child that answers through a pipe: 0.17 ms CPU in the worker,
  about 2 ms CPU in the child, 2.5 ms wall; the fork server holds 67 MB;
- one `rebrew.skeleton` call in a child, with the preload: 16 ms CPU, 139 MiB
  peak address space (137 MiB of it the fork server's preloaded modules).
  Without the preload it was 230 ms CPU, from 307 imports per call.

`SKELETON_CEILINGS` is 30 s of CPU and 512 MiB of address space until stage
(d) measures it. With the decoration bound removed in a test double, a
twelve-character name ends as `resource-limit` in about three seconds. A second
call made while that child runs is answered, and the worker answers the next
call.

## Stage (b)

`rebrew.import_archive`, `rebrew.reference_flirt`, `rebrew.identify_library`
and `rebrew.rename_identifier` run supervised, with `rebrew.skeleton`: the ops
the evidence table's defects were reached through. Their ceilings are
provisional until stage (d).

- **Preload.** The fork server imports `rebrew.ops.preload`, which walks every
  rebrew module with the lazy-import filter set to eager and resets the filter
  afterwards: 1,073 modules, 0.9 s of CPU once, about 250 MiB of address space.
  A module whose optional extra is not installed is left out. A test holds a
  child to finding every rebrew module already loaded, for every op at once.
- **Ending a call.** The worker answers its own end of a call (the deadline, a
  caller gone) with that refusal and stops the child with `SIGTERM`, then
  `SIGKILL` two seconds later. The child gets the call's deadline two seconds
  early as its own cancellation and cancels itself on `SIGTERM`, so
  `run_rebrew` stops a command it started. A child that ends on its own without
  an answer: its address-space exit status names that ceiling, `SIGXCPU` names
  the CPU ceiling, and any other signal (the kernel's `SIGKILL` may be the CPU
  hard limit or the memory controller) names both ceilings without claiming one.
- **Environment.** A child keeps only `supervise.CHILD_ENVIRONMENT` (and
  `LC_*`) before its op runs, so neither it nor a command it runs holds
  `REBREW_OPS_TOKEN`, an API key or a job token; an op that needs a credential
  (the compiling ops, stage (c)) is handed it per call. A test reads a child's
  environment through `rebrew.dispatch`. The fork server keeps the worker's
  environment: `multiprocessing` has no hook that runs only in the server, and
  a module-level scrub in the preload would also run in any process that
  imports every rebrew module (a test did, and lost its terminal settings). The
  server runs no op and starts no command. The kernel's copy of a process's
  start-time environment (`/proc/<pid>/environ`) is not rewritten.
- **A directory per call.** The worker makes `<workspace>/.scratch/call-*` for
  each supervised call and passes it as `WorkerConfig.scratch`. The child's
  stage directories go there, and its `TMPDIR` (with `TEMP` and `TMP`, which a
  command it runs inherits) is `tmp` inside it. The worker removes the directory
  after the child has ended, however it ended: a child killed by a ceiling runs
  no `TemporaryDirectory` cleanup of its own. A test kills a real
  `rebrew.import_archive` once its archive is unpacked and it has made a
  temporary file; the workspace and the worker's temporary directory hold what
  they held before.
- **Cost per call, measured.** 300 warm `rebrew.skeleton` calls each way on a
  development host at load average 42 to 45 over 32 CPUs. Supervised: wall p50
  17.1 ms, p90 25.2 ms, p99 34.2 ms, max 35.5 ms; the child's own CPU is 14.5 ms
  per call. In process: wall p50 1.5 ms, p90 2.4 ms. The fork itself is not
  the cost: a child that does no work takes about 2 ms. A fresh child redoes
  what the worker process caches across calls (the project's configuration,
  the binary's parse, the inventory). `gc.freeze()` in the server took the
  child's CPU to 13.2 ms, but it too would act on any importer, so it is not
  done. The first call, which starts the fork server, took 0.8 to 1.9 s.
- **What the child produced.** Its log records, taken at the worker's level,
  and the function records it skipped travel with its answer; the worker emits
  the records through its own handlers and notes the skipped records in the
  call's collectors.

## Stage (c)

The six compiling ops and the `rebrew.call_references` scan run supervised
(`COMPILE_CEILINGS`: one hour of CPU and 8 GiB of address space, which the
commands and local toolchains inherit; `CALL_REFERENCES_CEILINGS`), both
initially provisional until stage (d). The registry still runs other parsers
in process. Moving those parsers and enforcing decision item 3 by default
remain open.

- **The scan cache.** `rebrew ops serve` keeps `call_references` answers in
  its `CallScans` (`WorkerConfig.call_scans`), keyed by project root and the
  binary's sha256 and held as JSON, bounded by `CALL_SCANS_MAX_ENTRIES` and
  `CALL_SCANS_MAX_BYTES`. The worker hashes the binary; only
  the scan, which parses it, runs in a child, and a child gets no cache.
- **The ledger.** The worker makes the call's remote compile ledger and hands
  it to the child, which counts its own compiles and hands it to its
  commands. Only a compiling op's child gets `supervise.COMPILE_ENVIRONMENT`
  (the recompile URL and API key, or the job owner's compile socket).
- **The sweep.** A command runs in its own session and outlives a child the
  kernel killed. Once a child has ended without an answer, the worker walks
  `/proc` for processes whose environment holds the call's `TMPDIR`, re-checks
  each through a pidfd, kills it and waits for it to exit, for at most
  `SWEEP_ROUNDS` rounds; a survivor is logged with its pid and the call is
  answered. No other call's process and not the worker holds that `TMPDIR`.
- **Closed for appends.** Only then does the worker read the ledger, renaming
  it first (`RemoteCompiles.close`): an append opens it by name without
  creating it, so a late writer fails instead of adding a line nobody reads.
  A line cut short is never dropped nor counted twice.
- **Progress.** A child sends its commands' progress counts to the worker over
  its answer pipe, and the worker hands them to the call's progress sink.
- **Concurrency.** A compiling op's in-process compiles now hold their own
  per-service gate per call, as commands always did: a worker sends at most
  `--concurrency` × `--max-jobs` compiles to one service at once.
- **Tests.** A child killed with one call ended and one in flight answers
  `count 1, unsettled 1`; a child killed while its command has a call in
  flight answers `unsettled 1`, its command is gone and the ledger refuses an
  append; a killed call leaves another call's command running to its normal
  answer; only a compiling op's child holds the recompile credential.

## Stage (d)

Measured on the largest inputs at hand: `tcmd1100x32.exe` (5.6 MB PE), the recondb
`v4.0.0` checkout, and `bench-rebrew` compiled locally through `unshare`.

- **Published.** Each supervised op's `ceilings` and measured `peak_rss_bytes`, and
  `memory` (worker, fork server and the sum) are in the dispatch schema
  (`supervise.PEAK_RSS_BYTES`, `WORKER_RSS_BYTES`, `FORK_SERVER_RSS_BYTES`).
  `apply_candidate`, `flag_search` and `retained_source_operation` are not measured;
  their address-space ceiling is their bound.
- **Address space is not resident memory.** Wine reserves its address space: MSVC
  6.0 compiled under 3.5 GiB and did not under 3 GiB, at 121 MiB resident
  (`LOCAL_COMPILE_ADDRESS_SPACE_BYTES`; `serve` refuses to start below it when it
  compiles locally). Ceilings cannot be summed against a pod's memory limit; the
  measured peaks inform sizing. The dispatch schema's resident-memory
  estimate includes the worker, fork server, supervised children and their
  applicable commands and local compiler processes. Its inputs include
  `--concurrency` and `--max-jobs`.
- **Who dies.** Every supervised child sets `oom_score_adj` to 1000: when the pod
  runs out of memory the kernel kills a child, which the worker answers
  `resource-limit`, not the worker.
- **The largest peak.** `identify_library` read every signature file into one
  matcher: 10,080 MiB over the full x86 set. It now compiles them in batches
  of 8 MiB, at 1,033 MiB, with the same identifications.
