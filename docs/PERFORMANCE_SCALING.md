# Scaling review after Rebrew 6.158.0

See the [Guild action sweep and 100 billion byte benchmarks](PERFORMANCE_ACTIONS.md) for the follow-up study.

The biggest gains were in recovery paths. Many stale names in one source file
triggered a full string search per miss. Many calling-convention changes in
one COFF object triggered a public-symbol scan per function. Direct matches
serve as controls. These synthetic workloads do not estimate how often a
project takes either fallback.

## Reproduce

[Raw samples and folded CPU profiles](PERFORMANCE_SCALING.json) are for Linux
on AMD EPYC 7763, five logical CPUs available, four CPU equivalents of quota,
16 GiB memory and a 32 GB filesystem. The JSON records the kernel, libc and
Python build. The checkout started at `6e0d92d62` and was fast-forwarded to
`470f6e4a9` before taking the source baseline. The candidate series measures
the code in `50928f237` (coverage), `8feeced8f` (bindings and rename) and
`8005a84b5` (COFF). Each group compares with the same archive. Earlier
changes in this series did not change the implementation under test for
the following group. The study does not contain a separate timing run
against every intermediate commit.

From a configured checkout with `make doctor` and `make setup` complete
(uv 0.13.15, frozen dependencies, CPython 3.15.2, assertions enabled),
regenerate the offline report from the saved data with one command.

```sh
.venv/bin/python tools/plot_scaling.py docs/PERFORMANCE_SCALING.json scaling.html
```

To repeat the study, run the following at the repository root. The runner
accepts `--cases` followed by one or more names from the table. The original
runs grouped coverage, bindings, then rename and objects. Each worker has
180 seconds for setup, validation, measurements and profiling. The parent
alternates the order of the two source trees at each power of ten.

```sh
base=$(mktemp -d)
git archive 470f6e4a9 src | tar -x -C "$base"
.venv/bin/python tools/bench_scaling.py --base "$base" --revision 470f6e4a9 > scaling.json
.venv/bin/python tools/plot_scaling.py scaling.json scaling.html
```

## Results

The table includes the largest point per workload and every other point
where [the project comparison rule](../tools/bench_hotpaths.py) made a
decision. Each time is the median of nine warm calls in milliseconds.
Parentheses show the full CPU range. Changes are candidate minus baseline,
percentages use baseline CPU and speedups divide baseline CPU by candidate
CPU. Heap is peak traced memory in decimal MB. A speedup requires both CPU
and wall improvements above 5% and beyond each side's relative spread
after trimming one sample at each end. The nine samples do not support
tail percentiles. Short runs on this shared host were especially noisy.

| Case | Input | CPU before | CPU after | Δ ms | Δ CPU | Ratio | Wall ms | Peak MB | Verdict |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| grid | 10,000 | 0.52 (0.43–0.70) | 0.21 (0.19–0.89) | -0.31 | -59.4% | 2.46× | 0.52 → 0.21 | 0.259 → 0.177 | speedup |
| grid | 1,000,000 | 70.58 (61.90–83.97) | 32.99 (27.84–39.16) | -37.59 | -53.3% | 2.14× | 70.60 → 32.99 | 26.123 → 17.564 | speedup |
| document | 1 | 0.06 (0.04–0.09) | 0.24 (0.08–0.42) | +0.17 | +266.3% | 0.27× | 0.07 → 0.25 | 0.002 → 0.002 | regression |
| document | 100,000 | 15.72 (13.86–21.72) | 7.80 (6.27–10.26) | -7.92 | -50.4% | 2.02× | 15.73 → 7.80 | 2.907 → 2.907 | speedup |
| document | 1,000,000 | 180.40 (142.59–246.84) | 114.60 (95.40–161.06) | -65.80 | -36.5% | 1.57× | 181.11 → 114.61 | 29.126 → 29.126 | inconclusive |
| snapshot | 1,000,000 | 810.84 (683.32–1221.54) | 466.80 (449.19–521.08) | -344.04 | -42.4% | 1.74× | 810.95 → 467.38 | 48.686 → 46.688 | speedup |
| missing | 10,000 | 4820.13 (4019.93–6171.03) | 203.93 (165.54–263.96) | -4616.20 | -95.8% | 23.64× | 4826.41 → 204.00 | 25.824 → 27.412 | speedup |
| conflict | 1,000 | 106.13 (84.72–193.66) | 13.84 (10.42–17.40) | -92.29 | -87.0% | 7.67× | 109.13 → 13.85 | 2.407 → 2.553 | speedup |
| aligned | 10 | 0.25 (0.23–0.34) | 0.55 (0.20–1.67) | +0.30 | +119.2% | 0.46× | 0.26 → 0.69 | 0.025 → 0.025 | regression |
| aligned | 10,000 | 184.20 (120.14–250.10) | 385.45 (192.86–841.23) | +201.25 | +109.3% | 0.48× | 184.21 → 385.48 | 25.289 → 25.289 | regression |
| rename | 1,000 | 833.35 (710.63–1153.47) | 416.24 (334.62–516.22) | -417.11 | -50.1% | 2.00× | 836.25 → 416.73 | 5.613 → 5.607 | speedup |
| direct | 1,000 | 58.10 (48.01–87.48) | 56.38 (43.33–74.61) | -1.72 | -3.0% | 1.03× | 58.11 → 56.39 | 0.017 → 0.017 | inconclusive |
| decorated | 100 | 44.26 (38.22–101.39) | 7.41 (5.99–8.58) | -36.85 | -83.3% | 5.97× | 44.27 → 7.42 | 0.139 → 0.012 | speedup |
| decorated | 1,000 | 3562.43 (2350.49–5823.08) | 83.07 (71.31–117.10) | -3479.36 | -97.7% | 42.88× | 3580.53 → 83.08 | 0.147 → 0.017 | inconclusive |

## What changed

- **Grid, document, snapshot** use a sparse file-backed `.rdata` section
  of 1 to 1,000,000 bytes. Grid generation now keeps one segment per
  empty interval, down from one per 16 bytes. Output still needs one
  mutable row and independent list per unit. At 62,500 cells, peak traced
  memory fell 8.56 MB. Document conversion uses the normalized column
  order and avoids decoding an empty JSON list for every cell. Snapshot
  includes grid generation, conversion and validation into typed cells.
  Validation reuses allowed keys and handles valid integers directly.
  The remaining cost scales with emitted rows, particularly normalization
  and cell construction. Skipping validation or sharing mutable cells
  would break the input or ownership contract.
- **Missing, aligned** synthesize one C file with up to 10,000 definitions
  plus metadata. Missing names give the first absent prototype one cheap
  probe, then index the candidate lines once. This trades 1.59 MB at the
  largest size for removing repeated file-wide searches. Repeated tokens
  can still need multiple line checks. Aligned uses the matching definitions
  and avoids the fallback. Metadata application and signature collection
  dominate the remaining work.
- **Conflict** binds up to 1,000 mismatched anchors in reverse order with
  warning output suppressed. One identity filter replaces repeated linear
  removal from the list. It preserves the original order before the final
  sort and uses space proportional to the number of conflicts. Strict
  refusal is unchanged.
- **Rename** previews a function rename with up to 1,000 callers, another
  owner in a separate module and 20 unrelated metadata records per caller.
  The locked index builder now reads each project snapshot directly. This
  removes copies proportional to files times store size. Public callers
  still receive their own mappings. The remaining work includes resolving
  reference spans and checking name collisions. The test checks the count
  and that the owner files remain unchanged.
- **Decorated, direct** compare every function in a synthetic precompiled
  COFF object of up to 1,000 symbols and require an EXACT verdict each
  time. Decorated requests `_fN` for `@fN@4`. Direct requests `@fN@4`.
  With distinct base names, indexing public spellings once replaces
  quadratic enumeration with linear construction and expected constant
  lookup plus the matching candidates. The index lives with the parsed
  object in the eight-entry cache and follows its replacement checks.
  A stable old mtime exercises reuse. Concurrent first misses may duplicate
  work, and empty symbol lists still take the uncached path. No compiler
  or image startup is included.

## Measurement boundaries

The charts reserve all twelve powers of ten through 100 billion. M marks
direct observations. N/A above each case limit means the in-memory output,
fixture population or baseline runtime exceeded the planned study scope.
For example, each additional decade of sparse coverage requires ten times
as many returned cells, and the old symbol search scans all names for every
miss. No projections or fitted curves were used. Input size varies within
a case. Concurrency is fixed at one worker and one native math thread,
with `PYTHONHASHSEED=0`. The wall clock uses `perf_counter_ns` and CPU
uses `process_time_ns`. Fixture creation, collection, result checks and
teardown are outside timing. The first call includes lazy initialization.
It does not imply a cold OS page cache.

Process peak RSS includes imports, setup and the first call. Faults, block
operations and context switches cover the whole nine-call loop, including
validation and collection. A separate warm call measures traced live bytes,
live blocks and peak heap with the result still held. It excludes previously
allocated caches, including the COFF index, and does not measure cumulative
allocation traffic. At the largest sizes, the COFF workers peaked around
85 MiB RSS. RSS differences this small cannot establish a retained-memory gain.

A separate deterministic Python call profile at each largest point charges
exclusive process CPU between events to the active Python frame, including
its native callees. The flamegraphs retain 40 heaviest stacks per run and
group the remainder as `other`. A missing stack may fall below that cutoff.
The differential view uses the larger exclusive time for width and the
signed difference for color. Instrumentation affects call-heavy paths.
Only the uninstrumented timings decide the verdicts. Hardware counters were
denied by the Linux perf subsystem, and the container had no effective capabilities for
kernel tracing. Off-CPU stacks, scheduler latency, cache misses, cycles,
instructions and bandwidth remain unmeasured. No host security settings
were changed.

## Follow-up checks

The raw data keeps the first sweep intact. For `pinned`, repeat the worker
command below in candidate, baseline, baseline, candidate order, taking
18 samples per side. Use `document 1`, `aligned 10`, `aligned 10000` and
`decorated 100`. The first three are the apparent regressions in the table.
The first portion of this check overlapped the fixture sweep on the shared
host. An earlier unpinned repeat of the 10,000-name case is recorded
separately under `aligned_recheck`.

```sh
export PYTHONHASHSEED=0 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
tree="$PWD"   # use tree="$base" for the baseline
PYTHONPATH="$tree/src:$PWD/tests" taskset -c 1 .venv/bin/python tools/bench_scaling.py --worker aligned 10000
PYTHONPATH="$tree/src:$PWD/tests" strace -f -c -e trace=openat,read,newfstatat,statx,close .venv/bin/python tools/bench_scaling.py --worker decorated 100
PYTHONPATH="$tree/src:$PWD/tests:$PWD/tools" taskset -c 1 .venv/bin/python -m rebrew --version
PYTHONPATH="$tree/src:$PWD/tests:$PWD/tools" taskset -c 1 .venv/bin/python -c 'from bench_hotpaths import bench_catalog_grid; print(bench_catalog_grid())'
```

| Recheck | Baseline CPU ms | Candidate CPU ms | Baseline wall ms | Candidate wall ms |
| --- | ---: | ---: | ---: | ---: |
| Document, 1 byte | 0.136 | 0.121 | 0.145 | 0.140 |
| Aligned, 10 | 0.491 | 0.349 | 0.635 | 0.360 |
| Aligned, 10,000 | 268.44 | 263.20 | 332.99 | 300.35 |
| Decorated, 100 | 44.92 | 9.06 | 44.93 | 9.07 |

None of these repeats clears the spread rule. The three slowdowns did
not reproduce. The decorated lookup improvement recurred in median time,
with independent evidence of less I/O. Linux strace counted 2,560 → 359
openat calls and 2,618 → 420 reads at 100 symbols. The trace includes
imports, warm-up, nine calls, validation and the separate heap call.
No timing conclusions use instrumentation. The 42.88× median ratio at
1,000 symbols remains an inconclusive estimate.

The `workflow` entries cover five cold-cache in-process fixture catalog
runs per tree. The pinned two-function, 113-byte text JSON was identical.
Median CPU was 73.41 → 96.10 ms with overlapping ranges of 42–97 and
36–125 ms. Nine alternating fresh-process version checks after a warm-up
returned identical output. Wall medians were 693 → 377 ms with ranges of
171–3,201 and 155–1,338 ms. Neither supports a general CLI speed claim.

### Measurement fixes

The full suite exposed two measurement errors on this host. The kernel
provides task directories without per-task child lists. Use parent IDs from
the Linux process table in that case, avoiding the walk when a non-reaping
wait confirms there are no children. A second problem was counting the
measuring thread's own wakeup as a background worker. An idle 250-slice
probe reached 0.94 CPU cores in one slice, all attributable to the caller.
Subtract the caller's thread clock during the settle probe. The timed clocks,
refusal thresholds and work checks stay in place. The catalog recheck used
these fixes for both trees. The main scaling measurements use separate
single-process clocks.

### Remaining work and limits

A second directory walk on live coverage rebuilds is a possible saving.
The `directory` probe compared warm `scan_globals` on 1,000 one-function
files in 100 directories with and without an existing `scan_files` list.
Nine alternating calls yielded medians of 34.54 → 31.71 ms within ranges
of 25–73 and 15–49 ms. Sharing paths would need to preserve symlink spelling
and retry freshness. The measurements do not justify that change. Further
compiler batching, NE image reuse and cross-process caches would need
representative compiler images, invalidation checks and downstream projects.
No external toolchain, remote service, platform matrix or production traffic
was benchmarked. The review establishes results only for the listed cases.

### Verification

Focused tests covered sparse sections, normalized coverage, bindings,
concurrent rename access, COFF replacement, symbol ordering and the
benchmark tools. Reproduce with `make test-one T=tests/test_bench_scaling.py`
and the other test files changed in this series. The report was rendered
offline in Chromium and checked against the recorded medians. Ruff, ty,
import cycles, layering and idempotency checks passed. The clean production
commit passed Clang 18 formatting and analysis, unoptimized, optimized and
sanitizer C checks with GCC 14. The C cost comparison was inconclusive.
`make pr-check` stopped at the dependency audit because this environment
could not connect to the OSV endpoint. The later packaging, platform and
coverage gates remain unverified.

At `e70a1f125`, the full pre-push suite passed 21,165 tests and skipped
123, followed by a separate passing idempotency sweep. The run used
`umask 022`, Xvfb, local build tools and CPU affinity 0,2–4. The initial
run exposed the measurement issues above, missing host tools, permission
assumptions and a noisy startup measurement. The startup test passed
with its original 0.8 CPU-second limit. No performance threshold changed.
The follow-up handles missing per-thread clocks, hidden child records
and Darwin RSS units. Only Linux was exercised here.

## Follow-up on consolidated source and coverage memory

[Follow-up samples and profiles](PERFORMANCE_FOLLOWUP.json) compare the
changes in `1d0d5b812` and `b235ae5f8` against `c6a766aac`, the last verified revision. The commands
below use the same environment, sample counts, clocks, thresholds and
output checks as above. Each graph reserves all twelve decades and marks
unmeasured sizes N/A. The table gives the largest measured cases, coverage
at 100,000 bytes and all other points where the timing rule gave a verdict.

| Case | Input | CPU before | CPU after | Δ ms | Δ CPU | Ratio | Wall ms | Peak MB | Verdict |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| document | 100,000 | 14.93 (7.49–76.26) | 15.52 (6.55–26.14) | +0.59 | +4.0% | 0.96× | 14.94 → 15.53 | 2.907 → 2.105 | inconclusive |
| document | 1,000,000 | 135.18 (121.66–1,247.15) | 110.82 (86.83–198.85) | -24.36 | -18.0% | 1.22× | 135.24 → 110.82 | 29.126 → 21.064 | inconclusive |
| snapshot | 100,000 | 41.58 (31.46–46.77) | 30.83 (28.22–61.60) | -10.75 | -25.8% | 1.35× | 41.70 → 31.09 | 4.660 → 3.858 | inconclusive |
| snapshot | 1,000,000 | 476.45 (395.63–547.78) | 457.61 (368.98–741.79) | -18.84 | -4.0% | 1.04× | 477.35 → 457.65 | 46.688 → 38.627 | inconclusive |
| globals | 10,000 | 6,290.76 (5,940.38–8,943.68) | 429.28 (356.77–793.71) | -5,861.48 | -93.2% | 14.65× | 6,338.33 → 429.29 | 4.584 → 4.584 | inconclusive |
| calls | 10,000 | 279.64 (235.82–480.60) | 236.02 (207.25–312.16) | -43.62 | -15.6% | 1.18× | 279.67 → 236.04 | 4.547 → 4.547 | inconclusive |

The independent largest-input runs below are stored in `confirmation`.
The reference probes preceded the main sweep. The peak-memory repeats
ran afterward with the order reversed. The document CPU shift reversed
direction across runs. No CPU regression cleared the spread rule.

| Case | Input | CPU before | CPU after | Δ ms | Δ CPU | Ratio | Wall ms | Peak MB | Verdict |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| document | 1,000,000 | 107.79 (82.14–126.69) | 140.98 (105.04–304.48) | +33.20 | +30.8% | 0.76× | 107.83 → 141.07 | 29.126 → 21.064 | inconclusive |
| snapshot | 1,000,000 | 496.76 (435.91–2,003.29) | 452.67 (395.87–538.39) | -44.09 | -8.9% | 1.10× | 506.62 → 452.79 | 46.688 → 38.627 | inconclusive |
| globals | 10,000 | 6,192.96 (5,051.51–10,047.50) | 308.95 (306.07–401.35) | -5,884.01 | -95.0% | 20.05× | 6,195.45 → 308.97 | 4.584 → 4.584 | speedup |
| calls | 10,000 | 306.90 (263.33–507.32) | 319.16 (245.81–458.64) | +12.26 | +4.0% | 0.96× | 307.17 → 319.20 | 4.547 → 4.547 | inconclusive |

### Why these changes help

**Consolidated source.** The earlier rename case varied files. This time
`globals` varies functions in one parsed C file, with one unrelated
file-scope variable per function. `calls` omits the globals. Setup parses
the file once. Each timed call to `function_reference_occurrences` must
return the declaration and one call per function in source order.
This is the lookup inside rename, without file discovery, parsing or writes.

The binding walk copied all visible names for every function and nested
scope, although only one name could hide the requested function. With
G globals and F functions this copied at least G × F entries. The walk
now records just the requested name in each scope, keeping declaration
order, loop scope and parameter shadowing. The original `470f6e4a9` and
`c6a766aac` have the same implementation here. The first 10,000-function
probe dropped from 6,193 to 309 ms of CPU. Its profile attributed
5.55 seconds to the binding walk itself before the change. Across both
runs the slowest new sample (794 ms) was faster than the fastest old
sample (5,052 ms). Only the first batch cleared the relative spread
rule, so the exact gain remains uncertain. The corresponding control
was inconclusive at 307 → 319 ms. The result still needs one entry for
each occurrence. The largest traced heap peaks were effectively unchanged.

**Coverage.** A million-byte section emits 62,500 cells. The document
previously held every normalized tuple while allocating the complete list
of output dictionaries. Strictly increasing nonnegative integer starts
cannot collide under normalization. For these lists, a linear check lets
the writer consume one normalized tuple at a time. Other inputs keep the
existing sort, last-wins rule and duplicate warning. Valid cell coordinates
avoid redundant clamping. The returned cells still take linear space.

Peak traced memory fell by 8.06 MB in both the document and full snapshot
cases. Document peaks were 29.13 MB at the original revision, 29.13 MB at
the previous revision and 21.06 MB after streaming. Corresponding snapshot
peaks were 48.69, 46.69 and 38.63 MB. Memory is the reason for keeping this
change. The measurements do not establish a CPU gain for the document.

The `experiments` rows preserve preliminary million-byte document trials
with two nine-sample batches per side. Reversing and popping tuples used
21.30 MB but increased median CPU from 123 to 157 ms. Overwriting tuples
in place complicated the list's element type. Streaming alone had higher
CPU medians in both batches. The retained version also avoids redundant
integer work. Separate input checks compared 512 generated cell lists
and 512 generated C scopes against the previous code. The resulting
cell values and reference locations agreed in all cases.

### Reproduce the follow-up

Use the same frozen environment as the first study. The main sweep ran
one case per invocation on logical CPU 3. The runner also accepts all
four in one invocation. For `confirmation`, repeat the largest worker
commands with `--worker CASE N` as above, using the two source trees for
this comparison. The reference probes ran on CPU 3, then the coverage
checks on CPU 2. All 409 focused coverage, rename and
benchmark tests passed.

```sh
prior=$(mktemp -d)
git archive c6a766aac src | tar -x -C "$prior"
taskset -c 3 .venv/bin/python tools/bench_scaling.py --base "$prior" --revision c6a766aac --cases document snapshot globals calls > followup.json
for study in PERFORMANCE_SCALING PERFORMANCE_FOLLOWUP; do
    .venv/bin/python tools/plot_scaling.py "docs/$study.json" "$study.html"
done
```
