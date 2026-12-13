# RFC-001: Supervised subprocesses for tenant parsers

- **Status**: Accepted as ADR-036 (2026-11-30), recorded in [ADR-036](../adr/036-supervised-tenant-parsers.md).
  Stages [(a)](#fork-server-stage-a), [(b)](#stage-b) and [(d)](#stage-d) shipped in this checkout; [(c)](#stage-c) is partial.
- **Date**: 2026-11-30 (accepted); 2026-12-01 (proposal as committed to this
  checkout — the decision predates this record)

## Problem

The original proposal counted 28 of 47 `rebrew ops serve` operations in the worker; the others parsed uploads there before starting child commands. One worker serves every engine tenant. In-process `timeout_seconds` bounds only caller wait (`Op` docstring). A regex or C extension can hold the GIL and pod memory is shared, so one request can stall or kill other tenants' calls.

Each fix bounded the input a reviewer found; any parser, pattern, or count driven by tenant bytes can still expose another instance.

## Evidence

Three critical defects found by review in November 2026, all in the shared worker process, all reached through `rebrew.ops` (`dispatch`) with tenant data:

| Defect | Input | Cost | Fixed by |
| --- | --- | --- | --- |
| A tenant regex | `[project.address_comments] regex` in an imported project | exponential backtracking per source comment; GIL held for hours | built-in pattern only for worker projects, 4,096-character comment cap (6.96.0) |
| A fixed regex | `__declspec(` plus about forty bytes in a source | exponential backtracking in a fixed pattern; GIL held for hours | linear attribute scan (6.96.0) |
| A count | `f@4000000000` as a name in an imported inventory | one parameter per four bytes: 1 million took 23 s and 1.1 GiB; a billion cannot finish | `MAX_DECORATED_ARG_BYTES`, inventory name validation (6.96.2) |

Three more share the shape: a tar header's declared size buffered whole (2 MB of upload for 4 GiB; 6.96.0), a 1 MiB FLIRT `.sig` inflating to 2.1 GiB in the worker and again in its child (6.96.2), and an imported project's `[project] jobs` starting one thread and one hosted compile per source (6.96.2). The rebrew pod's memory limit is 4 GiB.

## Proposal

This records the original design. The shipped worker returns 504 `deadline-exceeded` for elapsed wall time and 422 `resource-limit` for a child hitting its CPU ceiling; the resident-memory estimate also changed during [stage (d)](#stage-d).

Run each op that parses tenant data in a supervised child process with three ceilings, keeping tenant parsing out of the worker process.

- **Process.** The worker keeps a fork server: a process that has imported `rebrew.ops` and the parsers and forks one child per call. The child runs the op's handler and writes the reply to a pipe; the worker relays it. Ops already running a `rebrew` child command keep it, and their in-process pre-checks (the FLIRT parse, the archive unpack) move into the forked child.
- **Ceilings**, per op, published in the dispatch schema beside `timeout_seconds`:
  - wall time: the op's existing `timeout_seconds`, now enforced: at the deadline the worker kills the child's process group and answers 504 `deadline-exceeded`, as it already does for child commands;
  - CPU time: `RLIMIT_CPU` set in the child before the handler runs, a multiple of the op's measured CPU time on the largest real inputs. The proposal assigned `deadline-exceeded` to `SIGXCPU`; the shipped classification is `resource-limit`;
  - address space: `RLIMIT_AS` set in the child, sized per op from measured peaks with headroom (most in-process ops stay under 256 MiB; analysis and decompilation need more). An allocation past it raises `MemoryError` in Python or aborts a C extension; either way only the child ends.
- **Classification.** A child dying by signal or ceiling is a refusal of that call (`resource-limit`, 422, ceiling named), not an engine error: the input exceeded the published bound. A child exiting with an unexpected status is 500 `engine-error`, as now.
- **Concurrency.** `serve --concurrency` (default `DEFAULT_CONCURRENCY`, 4) and `MAX_CONNECTIONS` (64) stay; a slot now holds a child, so pod memory is at most the worker plus one child per slot at its address-space ceiling. The chart's memory limit becomes a sum the configuration can check, not a hope.

## Cost per call

Measured on the 6.96.1 tree (2026-12-01, CPU time, development host):

- a cold `rebrew --version` child: 113 ms CPU, 31 MiB peak RSS;
- importing `rebrew.ops` once: 75 ms CPU, 27 MiB;
- fork and exit of a process holding that import: 0.52 ms CPU.

A fork server thus adds about half a millisecond of CPU per call plus the reply's pipe copy (replies are at most `MAX_REPLY_BYTES`, 64 MiB). Not measured: copy-on-write faults of a child touching much of the parent's heap, and re-opening per-process caches (the inventory JSON cache, the registry snapshot), which a forked child inherits warm but cannot write back to the parent.

## Accounting and retries

- A compiling op's child and its commands append to the call's remote compile ledger, owned by the worker: each recompile call writes its begin line before the request is sent and its end line when answered. A child killed by a ceiling writes nothing more, and the worker answers from the ledger: its `resource-limit` counts every recompile call in flight at the kill as unsettled, so the backend records an unsettled compile, never a zero. A call that never left the worker has no begin line and is not reported.
- A `resource-limit` refusal is not retryable: the same input hits the same ceiling. `deadline-exceeded` keeps its current retry semantics. Busy (503 with `Retry-After`) is unchanged.
- A child dying part way must leave the project unchanged. `import_archive` already unpacks and captures in scratch and replaces the project with one final rename; every other op writing in process needs the same check before moving into a child.

## Left out

- Seccomp, namespaces or a separate user for the child: they address a different threat (code execution), and nothing tenant-supplied executes.
- Per-tenant quotas or fairness between tenants. Ceilings bound one call; cross-tenant admission stays the backend's.
- Making every handler interruptible. Ceilings make a stuck handler cheap without rewriting it.
- Replacing the input bounds the findings added. They stay: a ceiling turns a denial of service into a refused call; a bound gives the tenant an exact reason.

## Decision (2026-11-30)

The accepted plan has four independently gated stages: (a) the mechanism with `rebrew.skeleton`; (b) the ops of the defects in the evidence table; (c) every other op parsing tenant data; (d) ceilings published per op in the dispatch schema, measured on the corpus's largest real inputs, with the chart's memory limit checked against worker concurrency times the largest ceiling. Existing input bounds stay: ceilings are the second line, not a replacement. The open questions were answered:

1. **A fork server**, not a fresh child per call. The product's latency target is 20 ms per call.
2. **A new problem code**, `resource-limit` (422, not retryable, ceiling named in the detail). The backend maps it to its own declared refusal; a compiling op's refusal counts every recompile call in flight at the kill as unsettled.
3. **No op that parses tenant data stays in process.** An op that cannot move is named in-process, and its inputs carry explicit bounds with tests. An op with no ceilings runs in process; the schema publishes none for it, so absence of `ceilings` is the in-process marker. New ops are supervised by default, and a test over the op registry holds each supervised op (ceilings plus `PARTLY_SUPERVISED`) to its declaration.

## Fork server (stage a)

`rebrew.ops.supervise` uses `multiprocessing`'s `forkserver` start method. The fork server is its own interpreter. It imports `supervise.PRELOAD`: the caller's `__main__`, and `rebrew.ops.preload`, which imports every rebrew module with lazy imports resolved and does nothing else. After that it only accepts fork requests and forks; it never serves a request and starts no thread, so no other thread can hold a lock when it forks. A test reads the server's `/proc/<pid>/task` from a supervised child and holds it to one thread; the same test holds a real skeleton call to importing no rebrew module past the preload.

`multiprocessing` keeps one fork server per process and silently ignores a preload set after it started; a default `ProcessPoolExecutor` starts it on Python 3.15. Owning a separate server would mean copying `popen_forkserver.Popen._launch` and the private pieces it uses, so the supervisor keeps the shared one and verifies it: `supervise.start()` starts the server with the preload, or forks a probe child reporting whether `rebrew.ops.preload` is present. `rebrew ops serve` runs it at startup and refuses to start without the preload (`ops call` answers one op and checks at that call). In any other process the first supervised call runs it, and a server something else started answers every supervised call 500 `engine-error`, logging the reason once. Rebrew's own code starts no process pool; not all libraries it calls were checked, and the probe makes that safe either way.

A child sets `RLIMIT_CPU` (with one second of grace before the kernel's `SIGKILL`) and `RLIMIT_AS` from the op's `Ceilings`, then answers through the dispatcher's own `run_parsed`, so its reply and refusals match what the worker process would give. A `MemoryError` ends the child with exit status `ADDRESS_SPACE_EXIT`, without allocating an answer. The worker kills the child at the call's deadline or cancellation, and answers `resource-limit` for that exit status, for `SIGXCPU`/`SIGKILL`, or any other signal. Supervised ops need a POSIX worker.

Measured in stage (a) on a development host (CPU time):

- a forkserver child answering through a pipe: 0.17 ms CPU in the worker, about 2 ms CPU in the child, 2.5 ms wall; the fork server holds 67 MB;
- one `rebrew.skeleton` call in a child, with the preload: 16 ms CPU, 139 MiB peak address space (137 MiB of it the fork server's preloaded modules). Without the preload: 230 ms CPU, from 307 imports per call.

`SKELETON_CEILINGS` is 30 s of CPU and 512 MiB of address space until stage (d) measures it. With the decoration bound removed in a test double, a twelve-character name ends as `resource-limit` in about three seconds. A second call made while that child runs is answered, and the worker answers the next call.

## Stage (b)

`rebrew.import_archive`, `rebrew.reference_flirt`, `rebrew.identify_library` and `rebrew.rename_identifier` run supervised, with `rebrew.skeleton`: the ops through which the evidence table's defects were reached. Their ceilings are provisional until stage (d).

- **Preload.** The fork server imports `rebrew.ops.preload`, which walks every rebrew module with the lazy-import filter set to eager, then resets the filter: 1,073 modules, 0.9 s of CPU once, about 250 MiB of address space. Modules whose optional extra is not installed are left out. A test holds a child to finding every rebrew module already loaded, for every op at once.
- **Ending a call.** The worker answers its own end of a call (deadline, caller gone) with that refusal and stops the child with `SIGTERM`, then `SIGKILL` two seconds later. The child gets the call's deadline two seconds early as its own cancellation and cancels itself on `SIGTERM`, so `run_rebrew` stops a command it started. For a child ending on its own without an answer: its address-space exit status names that ceiling, `SIGXCPU` names the CPU ceiling, and any other signal (the kernel's `SIGKILL` may be the CPU hard limit or the memory controller) names both ceilings without claiming one.
- **Environment.** Before its op runs, a child keeps only `supervise.CHILD_ENVIRONMENT` (and `LC_*`), so neither it nor its commands hold `REBREW_OPS_TOKEN`, an API key or a job token; an op needing a credential (the compiling ops, stage (c)) receives it per call. A test reads a child's environment through `rebrew.ops`. The fork server keeps the worker's environment: `multiprocessing` has no server-only hook, and a module-level scrub in the preload would also run in any process importing every rebrew module (a test did, and lost its terminal settings). The server runs no op and starts no command. The kernel's copy of a process's start-time environment (`/proc/<pid>/environ`) is not rewritten.
- **A directory per call.** The worker makes `<workspace>/.scratch/call-*` per supervised call and passes it as `WorkerConfig.scratch`. The child's stage directories go there, and its `TMPDIR` (with `TEMP` and `TMP`, inherited by its commands) is `tmp` inside it. The worker removes the directory after the child ends, however it ended: a child killed by a ceiling runs no `TemporaryDirectory` cleanup of its own. A test kills a real `rebrew.import_archive` once its archive is unpacked and it has made a temporary file; the workspace and the worker's temporary directory hold what they held before.
- **Cost per call, measured.** 300 warm `rebrew.skeleton` calls each way on a development host at load average 42 to 45 over 32 CPUs. Supervised: wall p50 17.1 ms, p90 25.2 ms, p99 34.2 ms, max 35.5 ms; the child's own CPU is 14.5 ms per call. In process: wall p50 1.5 ms, p90 2.4 ms. The fork is not the cost (an idle child takes about 2 ms): a fresh child redoes what the worker process caches across calls (project configuration, binary parse, inventory). `gc.freeze()` in the server cut the child's CPU to 13.2 ms, but would also act on any importer, so it is not done. The first call, which starts the fork server, took 0.8 to 1.9 s.
- **What the child produced.** Its log records (taken at the worker's level) and the function records it skipped travel with its answer; the worker emits the records through its own handlers and notes the skipped records in the call's collectors.

## Stage (c)

The six compiling ops and the `rebrew.call_references` scan run supervised (`COMPILE_CEILINGS`: one hour of CPU and 8 GiB of address space, inherited by commands and local toolchains; `CALL_REFERENCES_CEILINGS`), both initially provisional until stage (d). The registry still runs other parsers in process; moving them and enforcing decision item 3 by default remain open.

- **The scan cache.** `rebrew ops serve` keeps `call_references` answers in its `CallScans` (`WorkerConfig.call_scans`), keyed by project root and the binary's sha256, held as JSON, bounded by `CALL_SCANS_MAX_ENTRIES` and `CALL_SCANS_MAX_BYTES`. The worker hashes the binary; only the scan, which parses it, runs in a child, and children get no cache.
- **The ledger.** The worker makes the call's remote compile ledger and hands it to the child, which counts its own compiles and hands it to its commands. Only a compiling op's child gets `supervise.COMPILE_ENVIRONMENT` (the recompile URL and API key, or the job owner's compile socket).
- **The sweep.** A command runs in its own session and outlives a child the kernel killed. Once a child ends without an answer, the worker walks `/proc` for processes whose environment holds the call's `TMPDIR`, re-checks each through a pidfd, kills it and waits for exit, for at most `SWEEP_ROUNDS` rounds; a survivor is logged with its pid and the call is answered. No other call's process, and not the worker, holds that `TMPDIR`.
- **Closed for appends.** Only then does the worker read the ledger, renaming it first (`RemoteCompiles.close`): an append opens it by name without creating it, so a late writer fails instead of adding an unread line. A truncated line is never dropped or counted twice.
- **Progress.** A child sends its commands' progress counts to the worker over its answer pipe; the worker passes them to the call's progress sink.
- **Concurrency.** A compiling op's in-process compiles now hold their own per-service gate per call, as commands always did: a worker sends at most `--concurrency` × `--max-jobs` compiles to one service at once.
- **Tests.** A child killed with one call ended and one in flight answers `count 1, unsettled 1`; a child killed while its command has a call in flight answers `unsettled 1`, its command is gone and the ledger refuses an append; a killed call leaves another call's command running to its normal answer; only a compiling op's child holds the recompile credential.

## Stage (d)

Measured on the largest inputs at hand: `tcmd1100x32.exe` (5.6 MB PE), the shared signature collection `v4.0.0` checkout, and `bench-rebrew` compiled locally through `unshare`.

- **Published.** Each supervised op's `ceilings` and measured `peak_rss_bytes`, and `memory` (worker, fork server and the sum), are in the dispatch schema (`supervise.PEAK_RSS_BYTES`, `WORKER_RSS_BYTES`, `FORK_SERVER_RSS_BYTES`). `apply_candidate`, `flag_search` and `retained_source_operation` are unmeasured; their address-space ceiling is their bound.
- **Address space is not resident memory.** Wine reserves its address space: MSVC 6.0 compiled under 3.5 GiB but not under 3 GiB, at 121 MiB resident (`LOCAL_COMPILE_ADDRESS_SPACE_BYTES`; `serve` refuses to start below it when compiling locally). Ceilings cannot be summed against a pod's memory limit; measured peaks inform sizing. The dispatch schema's resident-memory estimate covers the worker, fork server, supervised children and their applicable commands and local compiler processes; its inputs include `--concurrency` and `--max-jobs`.
- **Who dies.** Every supervised child sets `oom_score_adj` to 1000: when the pod runs out of memory the kernel kills a child (answered `resource-limit`), not the worker.
- **The largest peak.** `identify_library` read every signature file into one matcher: 10,080 MiB over the full x86 set. It now compiles them in 8 MiB batches, at 1,033 MiB, with the same identifications.
