# RFC-001: Supervised subprocesses for tenant parsers

- **Status**: Open for comment
- **Date**: 2026-12-01

## Problem

`rebrew ops serve` answers 28 of its 47 ops in the worker process itself
(`Op(..., IN_PROCESS_TIMEOUT_SECONDS)` in `src/rebrew/ops/__init__.py`), and
the interruptible ops still parse uploaded files in process before their child
command starts. One worker process serves every tenant of an engine. In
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
    kernel's `SIGXCPU` ends the call as `deadline-exceeded`;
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

A fork server therefore adds about half a millisecond of CPU per call plus the
reply's copy through a pipe (replies are at most `MAX_REPLY_BYTES`, 64 MiB).
Not measured: copy-on-write faults of a child that touches much of the
parent's heap, and the cost of re-opening per-process caches (the inventory
JSON cache, the registry snapshot), which a forked child inherits warm but
cannot write back to the parent.

## Accounting and retries

- A compiling op's child reports its remote compile totals on every outcome
  it can still write, as child commands do now. A child killed by a ceiling
  writes nothing, so the child would also stream its running totals to the
  worker after each remote compile (new), and the worker answers with the
  last totals it received. A call with compiles and no totals is reported as
  billing unknown, so the backend records an unsettled compile, never a zero.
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

## Open questions

1. Fork server or a fresh `rebrew` child per call: 0.5 ms against 113 ms of
   CPU, but a fork server must not hold locks or threads at fork time.
2. Whether `resource-limit` is a new problem code (a contract change for the
   backend) or an existing one.
3. Which ops stay in process: the light, fixed-cost reads (`rebrew.release`,
   schema reads) gain nothing from a child.
