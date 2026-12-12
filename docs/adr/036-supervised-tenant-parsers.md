# ADR-036: Supervised subprocesses for tenant parsers

- **Status**: Accepted. Stage (c) is partial: other tenant parsers still run in process, named in-process under the Decision's coverage rule.
- **Date**: 2026-11-30

## Context

One `rebrew ops serve` worker serves every tenant. In-process
`timeout_seconds` bounds only caller wait. A tenant-driven regex, parser or
count can hold the GIL or consume shared pod memory, stalling or killing
other tenants' calls. In November 2026, three critical defects and three
more of the same shape reached the worker through `rebrew.ops` (`dispatch`) with
tenant data. Per-finding input bounds bound each instance, not the next
parser. [RFC-001](../rfc/001-supervised-tenant-parsers.md) has the evidence,
measured costs and stage notes.

## Decision

Run each op that parses tenant data in a supervised child process; the
worker does no tenant parsing. This records the decision of
[RFC-001](../rfc/001-supervised-tenant-parsers.md) (accepted 2026-11-30),
which remains the detailed design and implementation record.

- **Process.** The worker keeps a fork server that imported `rebrew.ops`
  and the parsers once and forks one child per call. The child runs the
  op's handler through the dispatcher's own `run_parsed` and answers over
  a pipe. Ops already running a `rebrew` child command keep it; their
  in-process pre-checks move into the forked child.
- **Ceilings.** Per op, published in the dispatch schema beside
  `timeout_seconds`: the existing wall-time `timeout_seconds`, enforced at
  the deadline (504 `deadline-exceeded`); `RLIMIT_CPU` set in the child;
  `RLIMIT_AS` sized per op from measured peaks. Existing input bounds stay
  as a second line, not a replacement.
- **Classification.** A child killed by signal or ceiling is a refusal of
  that call (`resource-limit`, 422, not retryable, ceiling named), not an
  engine error. An unexpected exit status is 500 `engine-error`. A
  compiling op's refusal counts every recompile call in flight at the kill
  as unsettled in the worker-owned ledger.
- **Coverage.** No op parsing tenant data stays in process; an op
  that cannot move is named in the schema as in-process with explicit input
  bounds and tests. An op with no ceilings runs in process; the schema
  publishes none for it, so absence is the in-process marker. A registry
  test fails when a supervised op declares neither an op ceiling nor a
  `PARTLY_SUPERVISED` entry in `rebrew.ops.supervise`; the supervised set
  is ops with ceilings plus `PARTLY_SUPERVISED`, and the test holds each
  supervised op's schema entry, commands and measured peaks to that
  declaration.

Implementation landed in four independently gated stages: (a) the
fork-server mechanism with `rebrew.skeleton`; (b) the ops of the
evidence-table defects; (c) the compiling ops and the
`rebrew.call_references` scan (still partly supervised: only the scan runs
in a child); (d) ceilings and resident-memory peaks measured on the largest
real inputs and published per op. Stage (c) is partial: other parsers still
run in process, named in-process under the coverage rule.

## Consequences

- A stuck or over-large tenant parse ends one child and refuses one call;
  the worker and other tenants continue. Pod memory is bounded by the
  worker plus one child per concurrency slot at its ceiling, checkable
  against the chart limit.
- Supervised ops need a POSIX worker able to fork a server with the
  preload; elsewhere they answer 501 `supervision-unavailable` naming what
  is missing.
- Each supervised call pays fork, pipe and cold-cache cost (measured in
  RFC-001 stage (b)); the fork server keeps it near the worker's latency
  target.
- Every new supervised op must declare ceilings (or a `PARTLY_SUPERVISED`
  entry); the registry tests hold its schema entry, commands and measured
  peaks to that declaration.
