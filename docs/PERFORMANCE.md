# Rebrew Performance Notes

Rebrew hot-path measurements, retained optimizations, and rejected experiments.

- [Whole-repository review of 6.99.0](#whole-repository-review-of-6990)
- [Whole-repository review of 6.95.0](#whole-repository-review-of-6950)
- [Guild command measurements](#guild-command-review-post-6940)
- [Report rendering and status](#report-rendering-status-and-the-release-api-check-post-6940)
- [Test feedback and regression gates](#test-feedback-after-6940-2026-11-30)
- [Whole-repository review](#whole-repository-review-2026-11-29)
- [Twenty command and workload profiling rounds](#twenty-command-and-workload-profiling-rounds-2026-11-30)
- [Source rename batch](#source-rename-batch)
- [Earlier CLI and source measurements](#rebrew-status-on-guild-rebrew-2026-11-24)
- [Ten CPU-time microbenchmarks](#ten-cpu-time-microbenchmarks-2026-10-29)
- [6.7.0 review follow-ups](#hot-path-review-follow-ups-670)
- [6.6.0 independent load reviews](#independent-hot-path-load-reviews-2026-10-28-660)
- [6.5.0 source and rename review](#source-and-rename-review-2026-10-28-650)
- [Dashboard wire measurements](#dashboard-first-paint-bootstrap--apifunctions)
- [Idempotency](#idempotency)

## Whole-repository review of 6.99.0

Baseline `c3b9b936`. Paths were exercised or inspected. Sample sizes come from
fixtures and prior local runs. Project size distribution, device mix, traffic
and production cache hit rates are unknown.

| Surface | Entry points and scale |
| --- | --- |
| CLI, Python libraries, and plugins | At `c3b9b936`, the CLI reference records 217 leaf commands and 34 groups, including the root. The [Guild ledger](PERFORMANCE_GUILD_COMMANDS.tsv) covers the earlier command set. This pass sampled fresh CLI startup, status, Win16 comparison, metadata storage, format parsing and coverage. It inspected the discovery, source, catalog, build, verification, matching, proof and Ghidra/BinSync boundaries. |
| Dashboard and report delivery | `coverage serve` HTML, deferred JS, favicon, bootstrap, summary, paging, filters, history, globals and health. `coverage report` renders portable, script-free HTML and compressed sidecars. The portable fixture has 6,335 functions and 8,000 globals. Browser runs start with 40 rows and append 500. |
| Python operations | `ops call` and `ops serve` share 47 operations. Local handler replay drives `call_references` on the checked-in 129,350-byte PE and checks 198 results. The Go jobs service moved out of this repo in 6.98.0. |
| Compilation and integrations | CMake and objdiff drivers, local compiler profiles, Docker/Podman/unshare, remote compile, metadata TOML/SQLite and optional PostgreSQL, Ghidra/BinSync, and optional model seeding. The Linux C namespace helper was built with the host compiler. There is no native GUI. |
| Developer and release | `make test-one`, `test`, `coverage`, `pr-check`, wheel, sdist, SBOM and provenance targets. Inspected lint, tests, platforms, pre-commit, packaging, CLI contract and toolchain sync in the two workflow files. |

Run conditions were Linux 7.3.6-2-cachyos, Ryzen 9 9950X (16 cores, 32 threads),
123 GiB RAM and Btrfs on NVMe. Rebrew supports Python 3.15 and up. Local and
CI pin CPython 3.15.2, built locally with Clang 23.1.3. Tools and libraries
used include pytest 9.2.0, xdist 3.8.0, SlipCover 1.1.0, Typer 0.29.3,
LIEF 1.0.0, Capstone 5.0.9, SQLite 3.53.1, rtoml 0.14.0, uv 0.13.10,
setuptools 84.2.1, GNU Make 4.4.1, GCC 16.2.1, json-c 0.19, Chromium
158.0.8127.88, Node 26.13.1 and Bun 1.4.5. Profiling used cProfile, perf
7.3.7, `wait4`, process CPU clocks, and Chromium DevTools. Local release
notes cover newly shipped Win16 commands, the jobs-service move, and the CI
dependency retry change. The results require no runtime or compiler upgrade.

### Bottlenecks found

Times with two values are p50 / p95. Each warm scenario drops the warm-ups
listed below. Severity reflects the delay on the measured workflow.

| Rank | Severity and confidence | Scenario and evidence | Opportunity and effort |
| --- | --- | --- | --- |
| 1 | High, confirmed in Chromium | Dashboard keyboard append from 40 to 540 rows took 40.5 / 59.7 ms on desktop, 200 / 241.6 ms at 390 px and 4× CPU throttling. All 41 narrow samples contained a long task. The final narrow trace had 88.9 ms layout, 96.7 ms paint and 4.3 ms JS function calls inside a 224 ms click-to-frame-marker interval. | Reduce nodes touched per interaction while retaining results and keyboard access. Dashboard owner. Medium to high effort. |
| 2 | High, confirmed locally | The historical local coverage run spent 290–626 s per shard on a busy host. Earlier instrumented full-suite file totals were 37.2 s in `test_ops.py`, 36.1 s in `test_apply_candidate.py` and 18.5 s in `test_reanalysis_name_binding.py`. Earlier hosted coverage took 143–191 s, dependency sync 1–98 s. | Improve time to required PR signal using current phase data and identical test membership. CI and test owners. Medium effort. |
| 3 | High, confirmed on Guild | Fresh `status --json` first run 3.292 s with 42,744 filesystem input blocks. The initial warm-file sample was 2.367 / 2.982 s (25), with a 2.355 s CPU median and about 489 MiB peak RSS. cProfile puts 1.616 of 3.031 s (53%) in the replication view, including 1.518 s normalizing JSON input for the semantic digest. Warm files recorded zero input blocks. | The retained normalizer saves 43 ms at p50 in the paired CLI scenario. Further gains require profiling allocation and digest input reuse. Metadata owner. Medium effort. |
| 4 | High, likely on compiler misses | The earlier MSVC replay recorded 1,638 / 3,788 ms on misses and 359 / 727 ms on hits. Current isolated helper build took 202.5 ms median (200.0–209.8 ms), a helper cache hit 0.825 ms (0.794–0.956), nine runs each. The helper is 38,992 B. | Separate preparation, compiler, object I/O, queue and cancellation time. Compiler and reliability owners. Medium effort. |
| 5 | Medium, confirmed on a Holiday pair | `binary ne-compare` invoked `covered_bytes` 37 times, hashing the same original windows for whole-file, segment and tail totals. Content accounting took 0.387 of 0.735 s inside the comparison under cProfile. | The retained reuse saves 69 ms at p50 on the paired CLI scenario. Low effort. |
| 6 | Medium, confirmed locally | `coverage report` renders 6,335 rows in 27.9 / 43.1 ms (41 samples). Publishing 26 pages and 52 sidecars took 871 ms median (837–1,062 ms), CPU 600 ms. Repeating with identical pages took 571 ms median (561–596 ms), CPU 568 ms, nine samples each. A first-write profile spent 559 ms in zstd and 280 ms across 156 file/directory syncs. | Reuse equivalent sidecars only with a repair and invalidation contract. Report and cache owners. Medium effort. |
| 7 | Medium, confirmed on warm files | Fresh `--version` took 122 / 167 ms, root `--help` 335 / 406 ms, and `status --help` 149 / 175 ms (41 each). Median CPU was 122, 334 and 149 ms, with peak RSS 34.5, 65.6 and 44.8 MiB. The first version/root-help calls took 163/863 ms with 936/11,768 filesystem output blocks. | Compare startup with and without installed plugins, then attribute mount, help formatting and imports. CLI owner. Medium effort. |
| 8 | Medium, confirmed historically | BinSync overlay preview at 811 destinations and 2,773 donors previously took 117.82 task-clock seconds after batched scoring. Current BinSync/Ghidra transport wait is unmeasured. | Record parse, indexing, scoring, serialization and sync I/O separately. Integration owner. Medium effort. |

### Dashboard, operations, build and test measurements

- Chromium loaded the actual static shell and script over `file:` with
  controlled bootstrap and page responses. At 1280 × 900, FCP was 28 / 40 ms
  and the first 40 rows reached their post-layout frame marker at 25.3 / 41.1
  ms. At 390 × 844 with 4× CPU throttling those times were 52 / 84 and
  61 / 85.4 ms. Focus stayed on Show More in all 82 measured runs. Click
  dispatch delay was 0.3 / 0.6 ms desktop and 1.8 / 4.3 ms narrow, from
  37 and 34 qualifying Event Timing samples (entries below 16 ms total
  event duration are censored). The append misses the 16 ms target even
  on desktop. The final desktop trace had 14.9 ms layout, 2.7 ms paint,
  and 1.7 ms incremental GC inside a 46.6 ms append interval. Frame
  markers approximate paint. Physical-device, GPU and precise heap/GC
  measurements are unavailable.
- Single-character search with a ten-row response kept focus in the search
  field. From keydown to the next frame marker took 6.0 / 8.5 ms on desktop
  and 11.1 / 19.0 ms narrow. The request started at 202.1 / 202.6 and
  208.2 / 211.1 ms with the existing 200 ms debounce. The results marker
  arrived at 207 / 220 and 225 / 234 ms (41 samples per viewport, three
  warm-ups). This separates field feedback from the intentional wait for
  a stable query.
- In-process handler replay selected identity, gzip, br and zstd with explicit
  request headers (121 samples per response and encoding after ten
  warm-ups). Shell, app and bootstrap bodies total 56,354 B raw, 13,459 B
  gzip, 12,772 B zstd. Gzip/zstd bodies fit 14 KiB before HTTP/TLS overhead
  and the favicon. The shell renders structure with inline CSS and system
  fonts, preloads bootstrap and defers the hashed script. The separate
  low-priority SVG favicon declares 16 × 16. The dashboard has busy,
  empty and retry states. No external fonts, client analytics, service
  worker or redirects are needed for this entry path. The file replay
  stubbed the two JSON fetches and omitted the preload and favicon,
  so it supplies no HTTP waterfall,
  socket wait, connect/reuse, real concurrency or first-flight timings.
- Handler warm CPU was 6–7 µs for the shell and app. Bootstrap gzip was
  730 B at 78 / 84 µs, zstd 642 B at 332 / 396 µs. At offset 2,040 the
  500-row response was 40,366 B identity, 4,764 B gzip at 582 / 641 µs
  CPU, or 4,059 B zstd at 561 / 892 µs. The tested representations carry
  `Vary: Accept-Encoding` and validated to 304 with empty bodies. Hashed
  script is private and immutable for one year. Shell and dynamic JSON
  are private and revalidate. Static reports provide useful HTML without
  script. The 250-row first page measured 67,005 B raw, 5,691 gzip, 4,458
  zstd and 36 / 56 ms static FCP (41 samples). First-time compressed-asset
  preparation and HTTP buffering were outside the warmed handler timing.
- Local ops replay called the real dispatcher and scanned inline in place
  of the supervised child. Single-caller cold scan wall was 11.03 / 11.86
  ms, CPU 11.01 / 11.84, and warm hit wall 1.19 / 1.45 ms, CPU 1.19 / 1.44
  (41 each). Four callers (160 samples per mode) saw cold wall 12.13 /
  13.51 ms, per-thread CPU 1.11 / 11.57, and warm wall 1.09 / 2.18 ms, CPU
  1.09 / 1.11. Cold callers share the scan and wait for its result. The
  reply was 13,084 B in both cases. Cache keys include the project root and
  binary digest, publication rechecks the binary, and entries are bounded
  by count and bytes. IPC, worker startup probes, draining, descriptor
  occupancy and HTTP admission require transport traces.
- Installed-runtime kernel checks used `.venv/bin/python tools/bench_perf10_<name>.py --json`,
  nine CPU samples with fixture setup and imports outside the timed region.
  `formats` measured a three-parse batch of 6,000-member archives at 29.7 ms
  median (21.4–38.1) and a two-parse OMF relocation batch at 13.2 ms
  (13.0–13.4). `analysis` measured 120 source files and 480 functions at
  39.6 ms (37.9–43.3), and 400 structs plus 300 decompilations at 48.9 ms
  (48.1–50.0). `workflow` ranked 24,000 function records in 123 ms
  (107–208) and summarized 12,000 globals in 45.5 ms (38.0–81.0) with its
  type-size memo cleared. `matcher` scored 360 candidates in 45.7 ms
  (45.0–48.1) and 1,506,880 function pairs in 26.7 ms (24.2–28.4). These
  are local kernels with checked results. The compilation and integration
  paths have additional I/O and child work.
- Five warm `pytest --collect-only -q` runs collected 17,154 items, median
  3.72 s (3.47–3.95 s; separate perf runs median 4.27 CPU-s, 3.96–4.51).
  The first collection took 28.63 s under other local load. Earlier
  eight-worker timing in this ledger recorded 18.0 s for the slowest
  collection worker and 26.7 s setup, 335.0 s calls and 5.7 s teardown
  summed across workers. The four final gate cases before the extra
  boundary test took 0.533 / 0.816 s wall per fresh invocation (21 runs,
  three warm-ups). This pass used scoped correctness tests and existing
  full-suite traces.
- `UV_OFFLINE=1 make dist/rebrew.buildinfo` in a disposable archive (seven
  runs each, warm dependency cache) took 2.894 s clean (2.412–3.948 s),
  0.053 s no-op (0.045–0.057 s) and 2.479 s after a one-file comment edit
  (2.334–3.232 s). CPU medians were 2.827, 0.052 and 2.439 s. Clean/edit
  invocations recorded about 2,408 input and 119,000 output block
  operations, compared with 0/8 for the no-op. Baseline wheel 3,083,350 B,
  sdist 3,384,943 B. Clean removes the disposable build results and keeps
  cached dependencies. Install cold misses and artifact upload need
  existing hosted logs. Final `make build verify-dist sdist-check sbom`
  passed offline. The sdist reproduced all 421 wheel members byte for
  byte and the SBOM contained 118 components. Two independent archives
  built with a fixed epoch and different outer timezone and locale yielded
  identical wheel, sdist, SBOM and provenance files.

### Changes made and deterministic gates

| Path | Baseline → retained build | Counter and coverage |
| --- | --- | --- |
| `rebrew status --json` through `metadata/replication.py::_normalized` | Wall **1,857 / 2,410 → 1,814 / 2,367 ms** (25 alternating pairs, three warm-ups on CPU 11). Median CPU 1,849 → 1,807 ms, ranges 1,623–2,685 → 1,496–2,386 ms. Peak RSS median 500,592 → 500,548 KiB. Both runs had zero filesystem input/output blocks. With cached parsing, isolated normalization CPU was 404 / 556 → 362 / 507 ms. Clearing parse and normalization caches gave 874 / 1,060 → 797 / 946 ms CPU (11 pairs per mode). | Dispatch on parsed TOML types and reuse string values. The 64-record, 18,117-byte fixture keeps its frozen SHA and changes `isinstance` calls from the normalizer from **1,827 to 0**, with zero tolerance. Existing tests check edits, order independence and replica conflicts. The timed CLI produced equivalent 2,562-byte JSON. |
| `rebrew binary ne-compare` through `formats/ne_analysis.py::comparison_content` | Wall **417 / 539 → 349 / 494 ms** (41 alternating pairs, three warm-ups on CPU 9). Median CPU 416 → 347 ms, ranges 314–556 → 267–588 ms. Peak RSS median 103,168 → 103,700 KiB. Both runs had zero filesystem input/output blocks. Peak descheduling outliers reached 2.42 s before and 1.58 s after. | Reuse a byte marker per possible start across the file, segments and tail. The 372-byte fixture changes set memberships **408 → 372** at width 1 and **402 → 370** at width 3. Width 1,024 allows zero lookups. The exact ceiling is `max(0, len(original) - window + 1)` with one rebuilt index. Tests compare independent totals and exercise short and long gaps, virtual segments and boundary clipping. The timed CLI produced equivalent 4,646-byte JSON and preserved exit 1. |

Guild fixture `.scratch/guild-command-review/project` contains 5,166 C files,
a 31,203,863-byte function store, 888,631 bytes of data metadata and a
2,850,888-byte PE. The Holiday benchmark uses the 672,992-byte reference and
819,456-byte rebuild from `original/holiday.exe` and `bin/main/HOLIDAY.EXE`
in the local `holiday-rebrew-migration` fixtures. For CLI replay,
set `PYTHONHASHSEED=0`, compare the same executable with `PYTHONPATH` pointing
to the baseline archive or current `src`, and alternate order. Profile a
separate run in the shipped standard mode with
`env -u PYTHONOPTIMIZE python -m cProfile -o /tmp/status.prof` or `/tmp/ne.prof` before the CLI
script, with `PYTHONOPTIMIZE` unset (`python -O` strips asserts repo-wide,
so an `-O` profile measures a different program than the shipped standard
interpreter; the `tools/bench_*` runners refuse it outright). Record wall with a monotonic clock
and child CPU, peak RSS, filesystem blocks and context switches with
`os.wait4`.

```sh
# In the Guild fixture directory, invoke the checkout's .venv/bin/rebrew:
rebrew status --json
# ORIGINAL and REBUILT are the Holiday NE fixture paths described above.
rebrew binary ne-compare "$REBUILT" --original "$ORIGINAL" --window 16 --range 25:0x6b:72 --json

# From the Rebrew checkout (CPU affinity is optional for these work counters).
PYTHONHASHSEED=0 .venv/bin/pytest -q \
  tests/test_metadata_replication.py::TestRecordWiseDigest::test_a_large_store_keeps_the_stored_digest \
  tests/test_ne_analysis.py::TestNeComparison::test_combined_content_reuses_windows_and_matches_helpers \
  tests/test_ne_analysis.py::TestNeComparison::test_combined_content_counts_gaps_and_clips_windows_at_segment_ends
```

The deterministic gates count work without a timer. Applying the tests to the
baseline made the metadata and two NE work ceilings fail, while the
oversized-window and scope-boundary behavior cases passed. The final scoped
run passed 1,041 tests and skipped 12, covering storage, status/history,
NE/DFM, dashboard and local model doubles. A separate seeded check matched
the independent NE counts across 2,500 synthetic scope layouts. Ruff, mypy,
import cycle, layer and CLI contract checks passed for the changes. Existing
tests and telemetry were retained.

### Cleanup decisions and experiments declined

- Revised the two existing work gates and added a boundary case covering
  content across a segment end. Kept parser refusal, invalid inputs, digest
  semantics, payloads and mismatch exit coverage.
- Kept the current test membership, independent writable fixture copies,
  bounded timeout tests, coverage shards and CI retry policy. The local
  phase samples and previous hosted data do not establish equivalent
  tests or a faster schedule with equal line coverage on current CI.
- Replaced the first NE prototype after seeing an alternating-match
  slowdown. At 670,000 bytes and width 1, CPU median was 50.9 ms baseline,
  91.9 ms for the prototype and 23.3 ms retained (11 pairs). Width 16 on
  the same input was 73.2, 103.1 and 41.5 ms. A sparse width-4,095 workload
  was 783, 404 and 406 ms. The retained pattern checks only the start
  of each missing run to bound work when misses are long. The marker
  array adds up to one byte per original byte. Peak RSS at larger inputs
  remains unmeasured.
- Kept route-specific encoding settings and report durability. The measured
  zstd CPU cost and wire savings vary by route. Lower compression, fewer
  syncs or sidecar reuse need paired payload, reload, corruption and
  interrupted-write evidence. Kept CSS layout and table semantics pending
  keyboard, address-wrap and assistive-technology checks at realistic sizes.

### Remaining measurements and owners

| Owner | Exact input or trace needed |
| --- | --- |
| Dashboard and hosting | CDP trace or HAR from an already-running representative local dashboard with the 6,335-function fixture at 1280 × 900 and a physical narrow device, plus a 4,540-row loaded case. Record first HTTP/QUIC flight, headers, revalidation, loading/error states, find-in-page, scroll, focus and assistive navigation. Capture layout/shifts, GC and compositor/GPU frames. Compare cold navigation and repeat navigation under a known RTT. |
| Metadata, cache and database | Allocation and fault profile at the Guild fixture's scale, exact-text hit, single-record edit and conflicting replica profiles, plus matching TOML, SQLite and PostgreSQL inputs. Obtain query counts, `EXPLAIN (ANALYZE, BUFFERS)`, pool wait and transaction lock timings from the database owner before deciding on indexes or schema. Inspect byte limits and invalidation before expanding digest caches. |
| Ops, compiler and reliability | Existing worker startup/probe and IPC phase logs; concurrency at 1, 4 and the configured admission cap, with queue depth, descriptors, memory, timeouts and cancellation. For compile hit/miss, capture include count/bytes, image/runner preparation, wait, compile CPU, upload/download and compare, including retry disposition. |
| BinSync and model integrations | Overlay preview phase trace using the 811/2,773 donor fixture and a Ghidra round-trip. For model seeding, an existing hashed `SeedUsage` trace with token totals, cache hits, cap/retry events, first useful result and completion latency, provider duration and cost. Local doubles establish cap and recovery behavior. Live model latency and spend remain unmeasured. |
| CI, build and distribution | Current per-step logs for lint, tests, platforms, package, CLI contract and toolchain sync, plus a four-core runner or saved trace. Record queue, dependency cache hit/miss, checkout, native prerequisites, instrumented versus plain test time, per-file phases and artifact upload. Compare worker counts and timing-weighted shards against the same executed-line set. |

## Whole-repository review of 6.95.0

Baseline `65485d66` (6.95.0, before the Go jobs service moved to the
Relumea repository in 6.98.0; jobs measurements below describe that
baseline, not this tree). The CLI schema at that revision listed 211 leaf commands. The
[Guild command ledger](PERFORMANCE_GUILD_COMMANDS.tsv) covers the leaf and
group routes, including previews, refusals, and dependencies that prevented
execution. This pass used its disposable Guild project at `3505929c0`, with
5,166 C files, a 2,850,888-byte PE target and a 31,203,863-byte function store.
The [earlier entry-point map](#entry-points-and-scale) also covers the Python
library and plugin hooks, build drivers, dashboard and static reports, the
Python exec and HTTP worker, the Go loopback jobs service and compiler
mediator, and external integrations. There is no native graphical client in
this repository. Native code consists of the Linux namespace helper and
compiler inputs. Windows is a Go build target.

The measurements used a Ryzen 9 9950X (16 cores, 32 threads), 123 GiB RAM,
Btrfs on NVMe, Linux 7.3.6-2-cachyos, CPython 3.15.2 with Clang 23.1.3,
pytest 9.2.0, xdist 3.8.0, SlipCover 1.1.0, Typer 0.29.3, SQLite 3.53.1,
Capstone 5.0.9 and LIEF 1.0.0. Builds used uv 0.13.10, setuptools 84.2.1,
GNU Make 4.4.1, Go 1.27.4 (local nodwarf5 build), GCC 16.2.1 and json-c 0.19.
The supported Python floor is 3.15. CI pins 3.15.2, Go 1.27.4 and Bun 1.4.5.
Profiling used cProfile, perf 7.3.6, Hyperfine 2.0.0, process CPU and
`wait4` resource counters, Chromium 158.0.8127.88 with Node 26.13.1, and Go
pprof. Python subprocess comparisons used `PYTHONHASHSEED=0`. Runs used
fixtures and installed tools offline. Actual project, device, network, and
concurrent-user distributions remain unknown.

### Bottlenecks by impact

| Rank | Severity and confidence | Scenario and measured cost | Next measurement and owner |
| --- | --- | --- | --- |
| 1 | High, confirmed in Chromium | Appending 500 rows to the first 40 took 42.6 / 50.2 ms on desktop and 230.6 / 325.6 ms at 390 px with 4× CPU throttling. All 41 narrow runs had a long task. On the last narrow trace, layout took 103 ms and paint 111 ms in the 252 ms click-to-frame interval. JS function calls took 3 ms. | Dashboard owner. Prototype a bounded live table and measure append, scroll, search and focus at 540 and 4,540 loaded rows. Verify readable address columns, find-in-page, keyboard navigation and screen-reader access before accepting a table change. Medium to high effort. |
| 2 | High, confirmed on Guild | Fresh `status --json` took 2.85 s median (2.65–2.86 s, three warm-filesystem runs after the first run at 5.19 s). Median child CPU was 2.80 s and peak RSS 485 MiB. One profile attributed 1.76 of 2.99 s to replica digests, including 1.69 s of TOML value normalization. A separate run counted 19.62 billion user-mode instructions. Warm runs recorded zero filesystem input blocks. | Metadata owner. Compare first digest, exact-text hit, single-record edit and conflicting replica on the same 31.2 MB store. Work in digest encoding and normalization is the opportunity. Keep conflict detection, durable receipts and invalidation contracts. Medium effort. |
| 3 | High, confirmed locally, likely hosted | Four serial SlipCover shards took 120–235 s each. The whole local coverage step took 238.47 s (381 CPU-s) and passed at 90.01% against an 85% floor. The shard split uses file size. Earlier hosted coverage took 143–191 s and dependency install 1–98 s. Current hosted phase and queue logs are unavailable. | CI and test owners. Record per-file phases on a CI-matched four-core runner and compare timing-weighted and byte-weighted schedules with the same test membership and merged executed-line sets. Measure per-job cache misses, checkout, native prerequisites, dependency install and upload before restructuring. Medium effort. |
| 4 | High, likely on misses | Compiler execution is the principal unmatched cost after candidate scoring. The current 400-candidate scoring fixture took 43 ms median CPU for the batch. Earlier MSVC replay had miss latency of 1,638 / 3,788 ms and hit latency of 359 / 727 ms. | Compiler and reliability owners. Collect paired cache-hit and cache-miss traces for CMake/objdiff, `test`, `verify` and matching. Separate include hashing, queue age, image preparation, compiler, download and comparison. Also capture cancellations, retries, and container and connection occupancy. Medium effort. |
| 5 | Medium, confirmed in earlier isolated Guild runs | BinSync overlay preview over 811 destinations and 2,773 donors still took 117.82 task-clock seconds after batched scoring. The 6.95.0 suite exercises local merge and provenance contracts. Ghidra and the installed compiler workloads lack live timings in this pass. | Integration owner. Profile the actual overlay and import separately for source indexing, C parse, scoring, serialization and sync I/O. Medium effort. |
| 6 | Medium, confirmed on warm files | CLI fresh-process p50 / p95 was 121 / 324 ms for `--version`, 319 / 373 ms for root `--help`, 145 / 182 ms for `status --help` (41 each). Root help used 64.4 MiB peak RSS and 2.12 billion instructions at the median. Version used 34.6 MiB and 0.56 billion. Concurrent local work widened the wall tails. | CLI owner. Profile command help and entry-point enumeration separately with and without installed plugins. Keep parse failures, help output and plugin discovery covered. Medium effort. |
| 7 | Medium, confirmed locally | On a 2,000-file, 3.4 MB digest-only Go workspace, median batch cost was 55.5 ms/op (34.5–61.8 ms/op, six batches), 2.39 MB allocated and 36,450 allocations per operation. Syscall CPU was 70% of sampled time, including fixture setup. Receipt-read p95 rose from 9 to 510 µs from one to eight workers, with 512 ms of aggregate mutex delay attributed to `Owner.Get`. | Jobs and concurrency owners. Measure syscall counts separately for digest and sealed admission at 2,000 and 10,000 files. Use a mixed receipt-read, durable-write, SSE and output replay before changing lock granularity. Keep the directory bounds and file identity checks. Medium effort. |
| 8 | Low, confirmed locally | Dashboard bootstrap walked the same 40-row response twice for invisible-text scrubbing. A serial profile attributes 38 of 46 ms across 50 handler replays to the two walks. | Removed the duplicate walk. Low effort. |

### Delivery, developer feedback and build measurements

- The browser replay used `file:` static assets and in-memory API responses,
  1280 × 900 desktop and 390 × 844 at 4× CPU throttling. First contentful
  paint was 24 / 32 ms and 60 / 92 ms respectively. The first 40 rows hit
  the post-layout frame marker at 26.7 / 38.9 ms and 93.2 / 139.1 ms.
  There were 41 samples per setup after three warm-ups. The keyboard append
  finished with 540 rows and retained focus on the labeled button in
  every sample. The click Event Timing entries recorded a p50 / p95 delay
  of 0.2 / 0.6 ms on desktop (38 qualifying entries) and 3.2 / 5.4 ms on
  narrow (35 entries). The observer's 16 ms event-duration threshold censors
  these input-delay samples. Headless frame markers, compositor/GPU timing
  and physical-device paint are separate measurements.
- The shell and deferred versioned script measured 52,692 B raw, 12,729 B
  gzip or 12,130 B zstd. With the fixture bootstrap added, body totals were
  13,459 B gzip or 12,772 B zstd, before HTTP/TLS headers. The shell preloads
  the single bootstrap request. System fonts, low-priority hashed
  favicon, the boot guard and retry UI avoid a blocking external connection.
  The replay replaced bootstrap fetch and favicon handling, so deployed
  RTT, compression negotiation through proxies, first flight and connection
  reuse still need an HTTP trace. Existing handler tests cover encoding and
  `Vary`, validators, zero-body 304, HEAD and immutable asset caching.
  Static reports deliver useful HTML without script. Earlier report
  measurements verified a 250-row first page at 32 / 36 ms FCP, and a
  first-write profile attributed 1.24 s of 2.40 s to 102 filesystem syncs.
- The patched eight-worker suite passed 16,819 with 59 skips in 70.79 s
  (72.64 s invocation wall, 392 CPU-s). One instrumented run measured
  collection at 18.0 s on the slowest worker (142.9 s summed), setup
  26.7 s, calls 335.0 s and teardown 5.7 s summed across workers.
  Per-item total p50 / p95 was 0.84 / 75.3 ms. The largest file totals were
  `test_ops.py` 37.2 s, `test_apply_candidate.py` 36.1 s and
  `test_reanalysis_name_binding.py` 18.5 s. Three clean baseline runs in a
  disposable clone passed 16,805 with 72 skips. Invocation wall median
  was 47.22 s (47.10–107.57) and child CPU median was 240.12 s.
  Fixture availability, host load and instrumentation differ between the
  baseline clone and patched worktree. Local
  `make test-one` for the new gate took 0.73 / 2.64 s and
  `make cli-contract` 0.52 / 0.56 s (21 each). At that baseline,
  `make jobs-check` passed, including Windows cross-vet/build and Linux
  race tests; the target no longer exists in this tree. Three warmed Go
  race invocations took 4.92–8.13 s, median 8.12 s including the Go driver.
- The in-process Go HTTP replay used four logical CPUs, a discarded log
  sink and 1,536 requests per route and concurrency, after 32 warm-ups.
  Health was 0.63 / 1.01 µs at one worker and 0.64 / 2.14 µs at eight.
  Receipt reads were 6.92 / 9.07 and 7.05 / 510.18 µs. Reading a complete
  1 MiB output into a recorder took 0.15 / 0.21 and 0.85 / 2.19 ms.
  The output case includes allocation and copying inside the recorder. Real sockets,
  admission and upstream waits need separate traces.
- The package gate sequence took 8.14 s wall and 7.60 CPU-s once in a
  clean checkout with cached dependencies. Wheel/sdist reproducibility,
  archival member parity, smoke import, manifest and SBOM all passed.
  Wheel and sdist were 3,010,815 B and 3,341,862 B. In three runs each,
  `make dist/rebrew.buildinfo` wall medians were 2.68 s for a clean
  source tree with warm dependency cache, 0.15 s for a no-op and 9.67 s
  for a one-file mtime change during concurrent audit runs. CPU medians
  were 2.63 s, 0.10 s and 4.52 s. The mtime change triggers a full
  distribution rebuild. The overlap prevents a clean wall comparison
  between those build modes. Go builds on two CPUs took 11.29 s with a
  private empty build cache, 0.20 s for the next build and 0.25 s after a
  one-comment edit (three runs each). The 29,540-byte native helper built
  in 322 ms median and validated a cache hit in 1.32 ms median (nine runs).
  Fresh dependency downloads, CI runner setup and hosted cache restoration
  require existing job logs.
- In-process `rebrew.call_references` dispatch on the 129,350-byte PE
  fixture took 11.66 / 13.77 ms with the scan cache cleared and
  1.45 / 2.23 ms with it warm (41 each). The reply was identical at
  13,084 B and 198 references. This includes validation and serialization,
  without socket transport or upstream waits. The existing concurrency test
  counts one scan across four cold callers. For real model seeding, use
  sanitized `SeedUsage` records for tokens, first result time, retries and
  settlement. Local doubles cover request caps, coalescing and usage
  accounting. PostgreSQL query plans and lock waits, remote compiler and
  model latency, Ghidra scheduling and long-lived service resource
  counts require owner-provided traces.

### Change, deterministic gate and cleanup decisions

The HTTP path now builds the pinned bootstrap payload and sanitizes it in
the shared JSON encoder. Direct callers of `Dashboard.bootstrap()` still
receive the same dictionary. On the 6,335-row dashboard fixture, the
handler returned the same 3,662-byte body in all 241 alternating pairs
after 20 warm-up pairs on CPU 19.

| Bootstrap handler | Before p50 / p95 | After p50 / p95 |
| --- | ---: | ---: |
| Wall time | 119.4 / 134.0 µs | 80.7 / 94.2 µs |
| Process CPU | 117.6 / 132.0 µs | 79.7 / 91.5 µs |
| Peak traced allocation, median of seven | 15,173 B | 14,617 B |
| Recursive scrub calls across 50 requests | 36,200 | 18,100 |

A second replay through the in-process HTTP responder included validators
and compression, with 121 pairs per encoding after 20 warm-ups.
Identity was 91.0 / 164.3 µs before and 68.1 / 124.2 µs after.
Gzip was 114.0 / 199.7 µs before and 88.0 / 158.0 µs after.
Zstd was 394.1 / 671.5 µs before and 363.2 / 637.4 µs after.
The 3,662-, 730- and 642-byte bodies matched for every pair.

The fixed-input gate counts one complete payload scrub, with zero tolerance
for an extra walk. A fixture injects controls in both a key and a value, and
the test compares compact wire JSON against the direct result. The old
handler fails at two walks. The new gate passes on the pinned Python
release and all 412 dashboard tests passed. The measured saving applies
to handler CPU. Browser frame time was measured separately.

```sh
.venv/bin/python -m pytest -q \
  tests/test_dashboard.py::TestInvisibleControlScrub::test_bootstrap_scrubs_once
PYTHONHASHSEED=0 .venv/bin/python tools/bench_hotpaths.py --json
.venv/bin/python tools/coverage_shards.py --shards 4 --fail-under 85
UV_OFFLINE=1 make build verify-dist sdist-check smoke-wheel build-repro sbom
```

- Keep the dashboard paging and cancellation, focus, loading and error tests.
  Earlier fixed-width and border/containment experiments either lost
  readable address width or had mixed append and scrolling results.
  A windowed implementation needs an accessibility and keyboard replay
  before it can replace the current table.
- Keep the real exec, HTTP, compiler, cancellation and metadata recovery
  cases. The slow modules check different transport, mutation and durability
  outcomes. The earlier candidate refusal consolidation already removed
  duplicate dispatch while keeping its exact response, retry and billing
  assertions. There is insufficient phase evidence to retire another case.
- Keep independent source-tree and sdist wheel builds, provenance and
  reproducibility checks. Keep coverage and the hosted lint, pre-commit,
  Python test, package, CLI contract and scheduled toolchain-sync jobs.
  Their distinct gates give a way to validate future cache or schedule
  changes. The local review used historical hosted data.
- Discarded root-mapped namespace runs because permission tests and
  uid-sensitive Go doubles failed. Retried as the normal user with only
  isolated loopback. Excluded two baseline runs that collected the new gate
  during its deliberate failure check. Package reproducibility was rerun
  in a separate clean checkout after a shared environment link made the
  first checkout dirty. No runtime upgrade was tested. Local Go runtime
  notes and Chromium package metadata provide no measured reason to
  change the current floor or pins.

## Guild command review (post-6.94.0)

The [historical Guild command ledger](PERFORMANCE_GUILD_COMMANDS.tsv) covers
all 245 schema routes at `65485d66`. The root and 33 other groups ran their help pages. Of 211
leaf commands, 202 exercised a callback. In the recorded scenarios 150
exited zero, 14 returned exit 1, and 38 refused the input or failed. Nine
leaves ran help only. Their tool installation, upstream service, listener,
watcher or persistent compiler requirements are recorded individually.
An exit-zero preview measures planning, and an exit-1 comparison or
conflict measures the path to that outcome. Neither certifies a successful
write or compile. A failed compile produced a non-finite score that the JSON
encoder rejected in the [`match toolchains --json` run](PERFORMANCE_GUILD_COMMANDS.tsv#L165).

The disposable local clone was at `3505929c08b81b794a38fb8581d2d4d462d9b8ee`.
Its default target was the 2,850,888-byte `Europa1400Gold_TL.exe`, with
5,166 C files under `src` and a 31,203,863-byte function store. Local
original binaries, build outputs, signatures and a BinSync checkout supplied
the ignored inputs. The untracked working database was excluded. Each command
started in a separate writable overlay of this clone with networking disabled
and host service sockets hidden. The ledger identifies supplemental scenarios,
including a backup and restore on a TOML-only copy of the Guild configuration.
Keep the recorded paths when interpreting the results. For a rerun that
measures storage, put temporary outputs on the same kind of filesystem as
the workload under test.

### Measured changes

The unit is **billions of retired user-mode instructions**. Each row gives
paired medians from fresh processes after discarding the warm-up pair.
Implementations alternated on a pinned core with a fixed Python hash seed.
Every pair produced identical stdout. The route census uses individual
observations for triage and its counts include child processes.

| Guild scenario | Pairs | Before | After | Work removed |
| --- | ---: | ---: | ---: | --- |
| `status --json` | 5 | 50.242 | 40.053 | Repeated construction of the same stateless SQLite and TOML handles. Each probe still checks the current document and replica receipts. |
| `binary imports list --json` | 7 | 17.219 | 16.350 | Materializing every value line to split the function store during config validation. The splitter copies top-level record spans. |
| `coverage catalog --json` | 5 | 141.380 | 138.057 | Walking the same C syntax tree again for definition locations already encountered during signature extraction. |
| BinSync enum and typedef collection on 256 Guild files | 5 | 17.381 | 16.380 | Checking C scope in files that yielded no usable enum or typedef. |
| BinSync struct collection on the same 256 files | 5 | 16.903 | 16.583 | Re-reading struct-bearing files to collect the typedefs needed for their fields. |

The type collectors used paths at offsets `i * len(paths) // 256` from all
sorted C and header paths under the configured source directory. Their
output checks covered names, fields, member values and underlying types.
Median task-clock seconds were 6.60 to 5.48 for status and 3.19 to 2.93 for
imports. Catalog task-clock rose from 17.42 to 19.33 despite the reduction
in instructions. The enum/typedef sample rose from 2.14 to 2.20 seconds.
These measurements support a reduction in work. They do not establish lower
latency for those last two scenarios.

The measurements used Linux and perf 7.3.6, CPython 3.15.2 and a Ryzen 9
9950X. From the Guild clone, the corresponding counter command for status
is `PYTHONHASHSEED=0 PYTHONOPTIMIZE=0 taskset -c 22 perf stat -e instructions:u,task-clock -- rebrew status --json`.
The full command line for each route is in the ledger. Work-count gates
use fixed local fixtures and run without Guild or perf:

```sh
.venv/bin/python -m pytest -q tests/test_metadata_replication.py::TestReplicationHotPaths::test_repeated_fingerprint_resolves_the_view_once tests/test_metadata_lazydoc.py::test_segment_copies_records_without_materializing_value_lines tests/test_c_parser.py::test_function_signatures_walk_each_source_once tests/test_binsync_state.py::TestDefinitionFileScan::test_type_records_walk_the_tree_once
```

The gates allow zero new warm SQLite handles, zero materialized value lines,
one syntax-tree walk for signatures and definition locations together, zero
scope checks for a C file without type definitions, and at most three block
scans for a header contributing to all three BinSync projections. Mutation
and invalidation assertions still run. An alternative TOML scanner that
matched line boundaries before looking for brackets took 571 ms of median
process CPU on the Guild store versus 372 ms for the original in that
experiment. The retained scanner searches for brackets first and verified
the same sections on the store and on 10,000 seeded mixed-line-ending inputs.

### Initial profile

BinSync overlay preview retired 1.914 trillion instructions, summary 1.106
trillion and import preview 834 billion. Profiles showed time in both local
source indexing and type collection. Those counts include work beyond the
type collectors sampled above. Binary function discovery retired 632 billion
instructions including its child processes. A profile of binary analysis
also reached more than 823,000 disassembled instructions in one reference
scan. The dashboard URL preview retired 410 billion instructions while
validating its coverage source. Skipping that validation would change its
documented failure behavior. Live compiler throughput, server request
latency and upstream waits need measurements on provisioned services.

### Normal Guild workflows

The follow-up used the same Guild revision and CPU, CPython 3.15.2 and Linux
perf 7.3.6. Each comparison used fresh processes, a disposable project overlay
and a fixed CPU affinity for both variants. The table gives medians in billions
of retired user-mode instructions. Warm-ups are excluded. The comparison checks
both the exit code and the SHA-256 of stdout.

| Guild workload | Measured pairs | Before | After |
| --- | ---: | ---: | ---: |
| `status --json` | 5 | 38.945 | 23.334 |
| `status --json`, incremental metadata normalization change | 4 | 23.355 | 22.660 |
| `todo --json`, including stale-score and extern lookup changes | 3 | 68.845 | 45.905 |
| `binsync diff` on the existing conflict | 3 | 386.897 | 307.617 |
| `binsync import --dry-run` on the existing conflict, reusing typedefs | 3 | 546.809 | 521.162 |
| `binsync overlay --dry-run`, 811 destinations against 2,773 source functions | 3 | 1,751.444 | 756.266 |
| Cold relocation name map | 4 | 137.518 | 128.430 |
| Single-file `test --no-promote` through compiler refusal | 3 | 137.603 | 128.762 |
| Overlay scoring, 14 destination signatures against all 2,773 source signatures | 5 | 20.235 | 2.899 |

Status used to resolve overrides 5,246 times while inspecting saved scores.
A stale compiler fingerprint now rejects a score before per-file work. A
current fingerprint still requires validation of source, headers and flags.
Status also normalizes 914,180 TOML values when checking the replica digests.
Sorting a table's keys before normalizing its values preserves the stored
digest and avoids a generator call per field. On the existing digest fixture,
Python calls in the replication module fell from 2,086 to 1,142.
Todo used 2.87 million recursive Python calls to find extern declarations.
It now locates keyword positions in the source bytes and asks tree-sitter
whether each token belongs to a declaration. Ordered names matched across
all 5,166 Guild C files and 616 generated syntax cases. A whole-tree query
took 36.458 billion instructions for the Guild extern scan, compared with
34.489 billion for the original traversal, so it was discarded.
The relocation scan takes one snapshot of the metadata tables. BinSync skips
type parsing in 3,372 of 5,302 Guild sources and headers that have none of the
three relevant C keywords. Import reuses typedefs collected for the local
snapshot. Overlay scores all candidates, including the runner-up, in batches
of at most 256 per destination. The 38,822 sampled scores were identical at
all six decimal places.

For the complete overlay preview, median task-clock fell from 253.37 to
117.82 seconds. The single-file comparison stopped when it needed a compiler
in the isolated environment. Its numbers cover the path up to that refusal.
The largest remaining measured costs include reading and validating the
31.2 MB function store on a fresh process, scanning source declarations, and
building the inventories used by BinSync.

Run the fixed-input work-count tests from the repository root.

```sh
.venv/bin/python -m pytest -q \
  tests/test_similarity_metadata.py::test_stale_compiler_score_skips_file_work \
  tests/test_single_file_name_map.py::TestSingleFileNameMap::test_cold_map_resolves_metadata_directory_once_per_batch \
  tests/test_struct_parser.py::TestExtractStructsFromFile::test_no_struct_in_file \
  tests/test_binsync_import.py::TestBinsyncRoundTrip::test_prototype_round_trip \
  tests/test_cross_import.py::TestCrossMatch::test_candidate_batches_preserve_scores_and_ties \
  tests/test_c_parser.py::TestFindExternFunctionNames::test_large_function_body_leaves_extern_work_bounded \
  tests/test_metadata_replication.py::TestRecordWiseDigest::test_a_large_store_keeps_the_stored_digest
```

The respective ceilings are zero per-file lookups for a stale score, six
metadata-directory lookups across 43 translation units, zero parses for a
type-free source, zero additional typedef walks during import, six matrix
calls for three passes over 257 candidates, 100 Python parser calls for
extern lookup in a function with a 512-term expression, and 1,500 Python
replication calls for the digest fixture. The extern test checks declaration
order and excludes declarations nested in initializers.

## Report rendering, status and the release API check (post-6.94.0)

The CLI schema at `ce6d26a5` accounted for all 245 routes in the
[offline command and help ledger](PERFORMANCE_COMMANDS.tsv).
Every route's help exited successfully in a fresh process without networking.
The 20 workloads in `tools/bench_hotpaths.py` and ten workloads in the five
`tools/bench_perf10_*.py` runners exercised the Python command kernels.
The existing [entry-point inventory](#entry-points-and-scale) covers CLI,
SDK, jobs, compiler providers, dashboard, build and CI ownership.

| Local scenario | Wall p50 / p95 before | Wall p50 / p95 after | Median process CPU before / after |
| --- | ---: | ---: | ---: |
| Render 2,500 strings into 10 pages | 38.71 / 44.72 ms | 17.07 / 25.85 ms | 36.30 / 15.89 ms |
| Render 2,500 imports and 1,250 stubs into 15 pages | 27.61 / 32.13 ms | 10.65 / 12.85 ms | 26.85 / 9.26 ms |
| Collect status from 500 files with explicit target module | 62.41 / 91.42 ms | 55.64 / 80.62 ms | 39.94 / 35.45 ms |

The report timings cover rendering from decoded rows, before compression and
disk writes. Inputs included long strings, HTML metacharacters, and zero,
one or eight references. In the baseline, cProfile counted 2,550 template renders for strings
and 3,825 for imports and stubs. The final renderer shares one context per
row template per page and sorts the import rows once. The ordered list of
filenames and HTML had the same SHA-256 digest
before and after for each workload. An intermediate version
called a Jinja macro per row. It took 24.36 and 16.23 ms median respectively.
Status used the existing `bench_status_aggregation` input. Its profile showed
500 dialect lookups, each probing the config file twice and resolving a source
path even when the module selected its dialect. A warm lookup now stats the
config once. Path-based shared-source selection and the config file identity
check remain in use.

The complete `rebrew coverage report --output <site> --json` command
showed no elapsed-time gain. The PE fixture was 67,584 bytes with 2,500 strings and 250
imports. All 51 output files, including the compressed sidecars, matched
byte for byte. Across 21 alternating pairs of fresh processes regenerating
the same site after three warm-ups on CPU 11, elapsed p50 / p95 rose from
1.676 / 2.417 s to 1.765 / 2.696 s. Median child CPU rose from 1.111 to
1.138 s. A separate `perf stat -e instructions:u,task-clock` run on CPU 12
counted 8.677 billion user instructions before and 8.426 billion after
(seven paired regenerations after one warm-up).

On the first write, cProfile attributed 1.243 s to 102 filesystem syncs in a
2.399 s run. On regeneration, checking and writing the same 51 files took
4 ms, while Zstandard compression took 206 ms and the strings page,
including cross-reference discovery, took 451 ms. These are individual
profiles for attribution. The before/after figures above use repeated runs.

The release API checker parses function bodies for syntax, then discards
their statements before retaining the module for cross-module resolution.
Over 361 modules, median elapsed time with normal GC fell from 2.304 to
1.372 seconds. Median process CPU fell from 2.287 to 1.366 seconds and peak
RSS from 324 to 113 MiB. All descriptors had the same digest at a fixed hash
seed. With cyclic GC disabled as in the pytest release gate, elapsed medians
were 0.936 and 0.932 seconds. The memory saving applied in both modes.

Measurements used CPython 3.15.2 (Clang 23.1.3), Jinja 3.1.6 and Linux
7.3.6 on a Ryzen 9 9950X. Report and status used 31 samples after warm-up
on CPUs 10 and 12 respectively, with alternating implementations for
status. The API scan used seven paired fresh processes on CPU 13 after one
discarded pair, with warm filesystem caches and `PYTHONHASHSEED=0`.
Host load varied. The gates count retained statements, filesystem probes
and Jinja contexts, so their budgets apply on busy CI workers.

```sh
.venv/bin/python -m pytest -q tests/test_report.py tests/test_address_comment_formats.py tests/test_public_surface.py
.venv/bin/python tools/bench_hotpaths.py --bench status_aggregation
PYTHONHASHSEED=0 .venv/bin/python tools/public_surface.py > /dev/null
```

The two-page report tests allow eight contexts per output page, including
page chrome. `test_explicit_module_checks_only_project_identity` allows one config stat
and zero source resolution calls on a warm explicit-module lookup.
`test_each_module_is_parsed_once_and_bodies_are_released` checks that zero
function-body statements from the first module remain attached
when parsing the second, including an async class method.

The fresh-process help path for `rebrew coverage report` no longer loads
Jinja or renders CSS. Across 21 alternating pairs after three warm-ups on
CPU 12, median elapsed time fell from 191.84 to 178.34 ms and median child
CPU from 180.34 to 167.28 ms. Elapsed p95 rose from 222.93 to 251.55 ms on
the busy host. Help output was identical. The fresh-interpreter gate
`test_report_help_leaves_templates_unloaded` checks that Jinja stays unloaded
while rendering help.

Three experiments did not justify changes. Reusing one level-19 Zstandard
compressor for all 25 pages kept wire bytes identical but raised median CPU
from 258 to 263 ms over 15 paired samples. On a static Chromium replay at
390 by 844 with fourfold CPU throttling, appending 500 rows to 4,040 existing
rows took 774 / 1,096 ms. Splitting the table into row groups with CSS
containment took 766 / 1,037 ms across 21 pairs after three warm-ups. Row
count, address-cell width and button focus matched. This replay measured
DOM insertion through the second animation frame. Real-device input delay,
screen-reader behavior, provider queues and hosted CI queue times still need
field traces. Hoisting an invariant tuple in the 24,000-row todo fixture
reduced retired instructions by 1.1% (three perf runs). Its elapsed p95
rose from 641 to 669 ms over 31 pairs. The ranking path was left unchanged.

## Test feedback after 6.94.0 (2026-11-30)

The baseline was `3e0839ed`. The host ran Linux 7.3.6 on a Ryzen 9 9950X,
with CPython 3.15.2, pytest 9.2.0 and xdist 3.8.0. Each focused result is
the median of five runs after one warm-up. `getrusage` recorded child CPU
and peak RSS. `perf stat -e instructions:u` counted retired instructions
for the layering command on CPU 13. The candidate tests ran on CPU 12
with local fixtures, real loopback HTTP, and external networking disabled.

| Scenario | Wall seconds before / after | CPU seconds before / after | Work before / after |
| --- | ---: | ---: | --- |
| Candidate refusal and error detail | 4.66 / 3.28 | 3.12 / 2.50 | 4 / 3 child commands |
| Entire layering pytest module | 3.50 / 2.07 | 3.47 / 2.02 | One additional regression case |
| `python tools/check_layering.py` | 3.47 / 1.49 | 3.16 / 1.33 | 20.37 / 9.84 billion instructions, 294 / 32 MiB peak RSS |

Two tests submitted the same candidate and lost all three compile replies.
One dispatch now checks the HTTP status, error
code, exact detail, absence of a service address, attempt count and billing.
The 409 and withdrawn-compiler responses have their own cases.

In the original layering check, `ast.walk` accounted for 2.75 of 4.44
cProfile seconds. The checker now walks statement suites and saves only the
import edges needed once all commands are known. Across 361 package modules
the narrower walk found every statement that the full walk found.

Two pytest work budgets run on every PR. On a 512-element literal the old
checker traversed the children of 1,025 constants. The ceiling is nine.
The nested undeclared import must still be reported at the correct line.
The six-module fixture allows two live module trees at once, down from six,
and requires exactly one parse per file. This command runs both gates.

```sh
.venv/bin/python -m pytest -q tests/test_check_layering.py -k 'nested_import_check or parses_each_module_once'
```

To check the child-process budget on Linux, run the following with an
installed test environment. Each of the three responses exercises the real
child command once. The HTTP server binds only to loopback.

```sh
(
  set -eu
  trace=$(mktemp)
  trap 'rm -f "$trace"' EXIT
  strace -f -qq -s 256 -e trace=execve -o "$trace" .venv/bin/python -m pytest -q -n 0 \
    tests/test_apply_candidate.py -k 'refusal_after_an_unsettled_compile_reports_it or refusal_detail_is_a_fixed_sentence'
  test "$(grep -c '"rebrew.app.main", "test".*= 0$' "$trace")" -eq 3
)
```

### Full-suite measurements

Three offline runs per version used `taskset -c 0-7 .venv/bin/python -m
pytest -q -n 8 --dist worksteal --hypothesis-seed=481 tests` inside
disposable checkout overlays. Each run passed 16,811 tests and skipped 60.
A pytest hook recorded setup, call and teardown per item and collection per
worker. Worker times overlap. The shared host load varied enough that the
full-suite wall ranges overlap as well.

| Median | Before | After |
| --- | ---: | ---: |
| Wall seconds (range) | 133.62 (56.04 to 140.27) | 87.08 (67.29 to 103.57) |
| CPU-minutes | 9.75 | 8.45 |
| Per-test p50 / p95, ms | 1.49 / 78.68 | 0.86 / 43.84 |
| Worker setup / call / teardown, summed seconds | 50.22 / 595.05 / 8.43 | 28.53 / 377.54 / 6.05 |
| Collection, longest worker / sum, seconds | 22.58 / 180.04 | 21.50 / 171.10 |

The slowest baseline tests by median item time were reanalysis repair and
rerun (10.08 s), public symbol compatibility (5.92 s), development dependency
declarations (5.78 s), analysis through HTTP (5.44 s), and reanalysis
preserving an identifier (5.14 s). Candidate application, ops and reanalysis
remained the three largest files by summed worker time. They retain the real
child, transport and metadata boundaries those tests exercise.

Four-shard SlipCover passed the 85% floor on both versions (90.0224% and
90.0227%). The file-size partitioner changed shard membership. The merged
executed-line sets differed in 25 files. Running just the refusal scenarios
under SlipCover gave identical executed-line sets across all 361 reported
package files. The warmed local CLI contract took 1.00 s and the Go race
suite took 4.07 s, medians of three runs. Hosted PR queue, install and
end-to-end timings were unavailable.

## Twenty command and workload profiling rounds (2026-11-30)

This pass used the working tree at `ce6d26a5`, including the earlier
performance changes. All 245 registered routes, including the root, printed
help and exited successfully in fresh processes with networking disabled.
The [command ledger](PERFORMANCE_COMMANDS.tsv) covers every route. Of these,
31 are group landing pages. This ledger counts callbacks for `rebrew`,
`rebrew binary extract`, and `rebrew metadata`. The Guild ledger classifies
those three routes as group help. Python monitoring recorded 6,053 completed calls
to 200 distinct callback bodies during pytest. The remaining 14 completed
successfully through the CLI on disposable local projects. Those fixtures
included PE/COFF inputs, a locally built PDB, a source tree, inventory,
metadata, and layout. Mutations ran in preview mode where available.
The flag sweep counted 1,153 prospective compiles.

Ledger medians cover time inside the Python callback under instrumentation.
The pytest cases have different inputs, may call a callback directly and may
use doubles. Thread CPU excludes subprocess and background-thread work.
In the TSV, `observations` counts completed callback invocations for pytest
rows and fresh-process runs for CLI fixture rows (seven, after one discarded
run). Landing pages have zero callback observations.
Use the ledger to locate paths to investigate. Use fixed-input benchmarks
for speed comparisons.

### Retained changes

| Scenario | Before p50 / p95 | After p50 / p95 | Fixed-work check |
| --- | ---: | ---: | --- |
| Fresh CLI, `schema skills list` | 303.7 / 338.2 ms | 255.7 / 288.9 ms | Typer reflected 3 commands and 19 parameters, down from 212 and 1,275. |
| Fresh CLI, `schema data list` | 308.0 / 346.5 ms | 261.4 / 305.6 ms | Both CLI outputs were byte-identical to baseline. All 245 project route filters matched the corresponding complete schema document. |
| Recover structs across 300 C functions with 24 accesses each | 65.10 / 71.87 ms | 48.08 / 58.05 ms | Ordered evidence matched on all 300 inputs and on 900 additional complete, truncated and comment-mutated samples. |
| Score 360 nonidentical compiled candidates | 52.43 / 54.33 ms | 46.65 / 47.52 ms | All five score columns matched in every paired run. Redundant difflib index builds fell from 356 to zero. |
| Run the original schema contract tests | 1.407 s median, 1.364 to 1.517 s | 0.911 s median, 0.869 to 0.973 s | The read-only assertions share one generated JSON file per test session. Each test parses a private document. |

These are elapsed measurements on a Ryzen 9 9950X, Linux 7.3.6, CPython
3.15.2 (Clang 23.1.3), Typer 0.29.3, tree-sitter 0.27.0, RapidFuzz 3.14.6
and pytest 9.2.0. The changes use the installed dependency floors. The
installed packages had no recent release notes for comparing runtime upgrades.

The CLI comparison alternated old and new source on CPU 12 for 21 measured
pairs after two warm-ups, with warm filesystem caches. The full-schema
control was 291.2 / 307.7 ms before and 286.0 / 331.3 ms after.
In cProfile the filtered schema builder alone went from 101.4 to 3.8 ms.
The optimization retains unnamed Typer registrations for inferred names and
flattened plugins. It leaves the shared command tree intact.

Struct timings used 31 alternating pairs after four warm-ups on CPU 10.
Median process CPU fell from 64.99 to 47.91 ms. A native query selects
evidence nodes in source order. Parse errors take the original traversal so
incomplete decompiler output keeps its recovery behavior. On 1,000 unrelated
statements plus one member access, median peak Python allocation fell from
691,198 to 8,314 bytes across seven tracemalloc runs. The work gate allows
eight candidates for this input, which yielded three.

Scoring used 31 alternating pairs after four warm-ups on CPU 10 with one BLAS
thread. Median process CPU fell from 52.34 to 46.56 ms. The scorer uses LCS
matching blocks directly and counts a replacement once. The old benchmark
digest was reproduced by restoring the historical difflib alignment in an
isolated comparison. It differed from the already-shipped LCS result on the
mnemonic column of 76 candidates. An independent opcode walk agreed with
the shipped result on every column of all 360. The benchmark now pins that
verified LCS result. Exhaustive short sequences and randomized edits still
compare the new calculation with the previous opcode calculation. The two
private matcher state and selection tests retired with the index they tested.

The schema test comparison used seven fresh pytest processes after warm-up.
The CLI invocation, malformed inputs and filtered-schema cases still run
through the real dispatcher.

### Round results

CPU figures below are repeated-run medians unless marked otherwise. Grouped
figures in one row belong to separate workloads and do not add up to a
single end-to-end operation.

| Round | Scenario | Observation |
| ---: | --- | --- |
| 1 | CLI route inventory and startup | All 245 help invocations succeeded. Each had one cold process and warm local files. |
| 2 | Filtered and full machine schema | Removed reflection of unrelated named commands. See paired measurements above. |
| 3 | Schema tests and full pytest | Focused median fell 35%. Full suite passed offline in 38.80 s with eight workers (16,810 passed, 60 skipped). That full run is a correctness check. |
| 4 | Source evidence and struct recovery | Native selection removed a 73,182-node Python walk on valid fixtures. |
| 5 | Source scans and dependency graph | 480 functions and 2,874 edges took 31.44 ms. Source-purpose lookup took 1.30 ms and annotation parsing took 0.53 ms on their own fixtures. |
| 6 | Metadata cold parse and binding inventory | 7,200 stored rows took 33.43 ms to load and validate. The separate 500-source binding inventory took 21.23 ms. |
| 7 | Catalog and coverage | Grid generation took 33.94 ms and registry construction 2.32 ms. |
| 8 | Binary formats | Scanning 6,000 archive members took 18.30 ms. Checking 716 OMF relocations took 13.34 ms. |
| 9 | Binary similarity and signatures | Aggregating 1,506,880 signature pairs took 22.73 ms. A 192-span search took 1.83 ms. |
| 10 | Candidate scoring and mutations | Removed one redundant sequence index per nonidentical mnemonic pair. Mutation generation measured 6.75 ms on its own fixture. |
| 11 | Structural comparison and near diagnosis | Structural diff took 45.25 ms, near diagnosis 17.10 ms and CFG comparison 4.59 ms. |
| 12 | Status and todo | Ranking 19,173 items from 24,000 metadata rows took 82.69 ms. Status aggregation took 14.38 ms. |
| 13 | Data and storage layout | Inventory of 12,000 globals took 30.94 ms. CLI replays covered literal auditing, ownership previews and layout convergence. |
| 14 | Build and verify cache | Compile cache took 2.95 ms, verify cache 1.79 ms and cached verification 7.14 ms. Host and remote compiler service latency remain unmeasured. |
| 15 | Dashboard mobile page append | With 4,040 rows already loaded, appending 500 took 636 / 993 ms elapsed p50/p95. The resulting table held 36,320 descendants. |
| 16 | Dashboard scrolling and layout | Three jumps across 4,540 rows took 541 / 730 ms. The replay measured 205 / 394 ms of layout. Both browser rounds used current static assets, a 390 by 844 viewport, 4x throttling and 21 samples after three warm-ups. |
| 17 | Worker dispatch and Go jobs | A 198-reference reply took 10.72 / 11.18 ms elapsed with its scan cache cleared, and 1.17 / 1.18 ms warm. The Go 1.27.4 trace-header benchmark used 18.81 ns/op median and zero allocations across five runs of 500,000 iterations. |
| 18 | Static report generation and delivery | Rendering 6,335 functions took 28.83 ms elapsed median. Writing 26 pages with compressed variants took 516.34 ms median over nine runs. The first page was 66,428 bytes raw, 6,257 gzip and 4,470 Zstandard. |
| 19 | Packaging and local builds | Normalizing the existing 6.93.1 wheel and sdist took 188.11 and 287.19 ms CPU respectively over five runs, producing identical bytes on repeat. An offline wheel and sdist build from current source took 0.784 s elapsed median over five incremental builds. |
| 20 | Command bodies across the suite | All 214 distinct callbacks were observed. The largest cumulative time in mixed tests was `init` at 3.51 s across 91 calls, then `doctor` at 2.13 s across seven. These totals reflect the tests' workload and include child-process wait. |

### Reproduce and guard

Run from the project root with the existing development environment.

```sh
.venv/bin/python -m pytest -q tests/test_clispec.py tests/test_struct_recover.py tests/test_perf10_matcher.py
OPENBLAS_NUM_THREADS=1 .venv/bin/python tools/bench_perf10_matcher.py --json
.venv/bin/python tools/bench_perf10_analysis.py --json
.venv/bin/python tools/bench_hotpaths.py --json
PYTHONOPTIMIZE=0 hyperfine --warmup 2 --runs 21 '.venv/bin/rebrew schema skills list'
```

The regression tests allow zero unrelated explicitly named commands to be
reflected, at most eight selected syntax nodes on the fixed large fixture,
and zero difflib indexes on a repetitive scoring input. Wall time is
reported separately from these CI gates.

The largest remaining measured costs are large-table layout and static report
compression. A row-windowing change needs keyboard, focus, find-in-page and
screen-reader checks on long tables. A compression change needs encoded size
and reproducible artifact checks on the release workload. These local results
do not cover hosted CI queueing, real devices, remote compiler execution,
database round trips or live collaborator sessions.

## Twenty follow-up rounds (2026-11-30)

Two workloads improved. The dashboard still had the largest user-visible delay.
These runs used the working tree at `ce6d26a5`, including the preceding ten
rounds. Host and toolchain were Ryzen 9 9950X, Linux 7.3.6, CPython 3.15.2
(Clang 23.1.3), NumPy 2.5.5, Capstone 5.0.9 and Chromium 158.0.8127.88.
The fixes use APIs in the installed dependency floors. The installed NumPy
and Capstone packages supplied no release notes for a cross-version comparison.

### Measured changes

Elapsed times are p50/p95 in milliseconds on CPU 10 with one BLAS thread.
Signature runs used 41 samples after five warm-ups. Each of 192 inventory
rows describes a distinct 32-byte span starting at 0x401000 in the checked-in
worker PE fixture. These spans measure scan cost without assuming they are
real function boundaries. CFG runs used 31 samples after five warm-ups.

| Operation | Before | After | Work removed |
| --- | ---: | ---: | --- |
| Read one side of a binary similarity inventory | 4.71 / 4.74 | 1.30 / 1.32 | Binary loader lookups fell from 192 to 1 and path `lstat` calls from 1,920 to 10. |
| Rank the ten closest spans to the first | 5.32 / 5.36 | 1.89 / 1.91 | Lookups fell from 193 to 2, including registry construction. Both scans eliminated 1,731 Capstone instruction copies. |
| Compare two 512-block graphs | 10.42 / 10.68 | 5.08 / 5.14 | The greedy selection reads one winning scalar per target block. In-place normalization cut median peak traced allocation from 8,664,056 to 4,732,768 bytes over five runs. |
| Compare two 64-block graphs | 0.426 / 0.429 | 0.330 / 0.333 | First-candidate tie order and edge mapping are preserved. |
| Compare two 2-block graphs | 0.032 / 0.037 | 0.027 / 0.031 | Small-input control. |

cProfile attributed 11.78 of 19.63 ms to self time in `cfg_similarity` on
the large input. Changing greedy selection alone reached 5.64 ms wall p50.
For signature search, lightweight decoding alone reached 4.38 ms wall p50.
Reusing the parsed binary throughout one scan removed the remaining
path lookups. Output digests matched for both signature workloads. All fields
matched the previous implementation on 200 seeded pairs of unequal, repeated
and disjoint instruction sequences as well as on the fixed graph workloads.

### Round-by-round evidence

Rounds 1 through 18 used `tools/bench_hotpaths.py` with a warm-up, median
process CPU and a separate cProfile sample. The unit is milliseconds per
whole fixture run. Batches have different sizes, so ranking their totals
alone would misstate user impact.

| Round and workload | Input | Runs | CPU median | Decision |
| --- | --- | ---: | ---: | --- |
| 1. Structural diff | 200 mutated pairs | 5 | 45.19 | Detailed diff, disassembly and sequence alignment lead. Keep the detailed report. Measure a real batch requesting both detailed and summary scores before sharing more work. |
| 2. Catalog grid | One fixture CLI invocation | 5 | 33.71 | Option construction shows up in the CLI profile. Separate first-in-process construction from repeated CLI startup before changing registration. |
| 3. Genetic matcher scoring | 400 candidates | 5 | 24.88 | Lightweight disassembly already leads. Keep instruction normalization and scoring fidelity. |
| 4. Near-match diagnosis | 200 tiny pairs | 5 | 18.41 to 16.86 | Graph scoring showed up even on tiny inputs. Larger graph controls and the retained fix are above. |
| 5. Status aggregation | 500 files | 5 | 15.10 | Source bindings and path construction lead. Keep per-file evidence. |
| 6. Small binding inventory | 100 functions, 200 data rows | 7 | 9.67 | Path construction leads. |
| 7. Larger binding inventory | 100 functions, 2,000 data rows | 7 | 9.29 | Ten times the data rows did not increase scan time in this fixture. |
| 8. Cached verification | 500 sources | 5 | 7.45 | Header fingerprints and filesystem lookups establish whether results can be reused. |
| 9. Metadata-only binding inventory | 100 functions, 2,000 data rows | 7 | 7.29 | Preserve the anchor-free path. |
| 10. Mutation application | 200 attempts | 5 | 7.01 | AST validation and query matching lead. Keep grammar and scope checks. |
| 11. Similarity matrix | 600 by 600 signatures | 5 | 4.77 | Histogram filling and pair scoring dominate. Investigate extraction separately in round 19. |
| 12. Source binding parse and merge | 1,000 functions | 5 | 3.24 | Parsing and metadata application lead. Keep the existing merge. |
| 13. Compiler object cache | 1,000 keys | 5 | 2.92 | SQLite lookups lead. No bulk consumer established. |
| 14. Registry building | 2,000 entries | 5 | 2.16 | Entry construction leads. Keep validation. |
| 15. Verification cache I/O | 500 entries | 10 | 1.77 | Entry reconstruction and serialization lead. |
| 16. Source purposes | 100 reads | 7 | 1.30 | Path handling dominates an already cached read. |
| 17. Source annotation parsing | 200 functions | 10 | 0.53 | Binding extraction and regex search lead. |
| 18. Warm metadata loading | 500 entries | 10 | 0.36 | Keep isolated mutable return values. |
| 19. Signature extraction and search | 192 spans | 41 | See elapsed times above | Reused one image per scan and decoded only the mnemonic data needed. |
| 20. Dashboard page append and scrolling | 540 and 4,540 rendered rows | 25 and 11 | Browser elapsed time below | Kept row containment and collapsed borders. |

The dashboard replay used a 390 by 844 viewport, 4x CPU throttling, local
assets, fixture API responses and three warm-up navigations. Removing row
containment shortened click-to-frame on the 40-to-540-row append from
171.5/195.5 to 155.7/186.2 ms on the repeat run. With 4,040 rows already
present, the next 500 took 520.5/685.0 ms with containment and 523.6/604.2 ms
without it. Three scroll-to-row operations took 452.7/535.8 and 466.5/516.4 ms
respectively. Separate borders also failed to improve the small append.
All variants preserved the row count, address cell width and button focus.
The next UI experiment should bound live row count and verify keyboard
navigation, accessibility and scroll position across page boundaries.

### Running the benchmarks and regression gates

```sh
.venv/bin/python tools/bench_hotpaths.py --bench cfg_blocks --bench signature_search --json
.venv/bin/python -m pytest -q tests/test_cfg_ged.py tests/test_similar.py
```

The fixed gates allow at most one binary lookup per inventory scan, two for
search, zero full-instruction decodes in the mnemonic test, and 65 scalar
reads for a 64-block comparison. The 512-block peak allocation ceiling is
6 MiB, about 33% above the measured peak. The old implementation failed all
four gate tests. The offline suite passed 16,810 tests with 60 skipped. These measurements
cover warm local CPU and a throttled browser replay. Live service latency,
real device frame pacing, cold disk and CI queue time remain unmeasured.

## Ten follow-up rounds (2026-11-30)

This replay used the working tree at `ce6d26a5`, including the local changes
described in the November 29 review. The host was a Ryzen 9 9950X running
Linux 7.3.6, CPython 3.15.2 (Clang 23.1.3), NumPy 2.5.5, Chromium
158.0.8127.88, Go 1.27.4, pytest 9.2.0 and hyperfine 2.0.0. Python and
NumPy match the project's runtime floors at the minor version level.
CPU 10 ran serial kernels with one BLAS thread. Browser replays used CPUs
8, 9, 24 and 25, local assets, a debugging pipe and fixture responses.
The following are local workload measurements. Paired figures are wall
p50/p95 unless labeled CPU or range.

| Round | Workload and measurement | Decision |
| --- | --- | --- |
| 1. Dashboard interaction | Append 500 rows after the first 40, Chromium at 4x CPU throttling, 31 navigations after three warm-ups. At 1280 px the frame marker was 118.8/135.5 ms. At 390 px it was 393.7/463.9 ms with 170.3 ms median layout. | Rejected fixed table layout. On the narrow replay it took 446.1/1006.7 ms and squeezed 92 px of address content into a 49 px cell. All 31 baseline narrow navigations recorded a long task. The frame marker includes layout and frame scheduling. |
| 2. Coverage delivery | On a 6,335-row snapshot, in-process bootstrap took 0.078/0.083 ms and a module-filtered page took 0.314/0.323 ms (101 samples). Rendering 26 static index pages took 49.5/121.8 ms (41 samples). Writing the pages and 52 compressed sidecars took 878 ms median, range 739–1026 ms (nine runs). | Kept the handlers and compression policy. The module-key helper already caches normalization. A change to report encoding needs a transfer-size budget across page types. |
| 3. Binary similarity | At 2,048 functions per side, the whole aggregate moved from 86.68/117.57 to 56.88/63.11 ms. Kernel peak traced allocation fell from 104,837,163 to 39,843,003 bytes, including the returned matrix. | Kept row-block postprocessing. Every paired report matched, including best-match ties, buckets and weights. |
| 4. Catalog and compilation-unit gaps | Classifying 256 gaps with 2, 16, 64 or 256 pointer slots took 1.464/1.473 ms before and 0.145/0.147 ms after, 101 samples per side after seven warm-ups. cProfile counted 20,956 pointer decodes before and 248 pair decodes after. | Kept the two-slot probe. Existing prefix, alignment, endianness and section-boundary checks still decide eligibility. This fixture measures table-heavy input. Project-wide table frequency is unknown. |
| 5. Matcher | Scoring 400 fixed-seed mutated candidates took 24.90 ms median process CPU over five runs after warm-up. Capstone disassembly was the largest self-time in cProfile. | Kept scoring fidelity. This replay excludes compiler queues and execution. |
| 6. Status and source metadata | Aggregating 500 source files took 15.62 ms median CPU over five warm runs. Profiling recorded one source-binding lookup per file. | Kept the per-source checks. This fixture provides no evidence for another metadata cache. |
| 7. Compiler object cache | Reading 1,000 prepopulated keys took 3.03 ms median CPU over five warm runs. The profile recorded 1,000 SQLite executions. | Kept the single-key interface. A bulk interface would need a caller that requests the keys together. |
| 8. Workers | Python call-reference dispatch over a 129,350-byte PE returned the same 198 references in 19.05/21.14 ms with the scan cache cleared and 1.62/2.61 ms warm (41 samples each). Go served 1 MiB of output to an in-process writer in 44/97 µs with one worker and 47/896 µs with eight (median percentiles of three 512-request runs). | Kept cache and concurrency policy. The Go replay excludes socket transfer and concurrent durable writes. |
| 9. CLI startup | Fresh `rebrew --help` processes took 238/259 ms. `--version` took 76/87 ms. Each had 31 measured invocations after three warm-ups on CPU 4. | Kept root help and plugin discovery. Version already mounts zero command components. |
| 10. Developer feedback | Full serial pytest collection took 3.181 s median, range 3.078–3.261 s (seven fresh processes). The offline full run passed 16,806 tests and skipped 60. The longest test exercised the exec transport at 13.0 s in that run. | Kept the integration tests and PR signal. The suite run was a correctness check and cannot establish a feedback-time gain. |

### Regression workloads

The matrix benchmark used 120 mnemonic keys, 20 per signature, and single-threaded
NumPy. In 31 alternating before/after pairs with four warm-up pairs, the
2,048-function aggregate used 86.43/116.86 ms process CPU before and
56.71/62.53 ms after. Single-row controls stayed near 0.057 ms for one candidate
and 3.39 ms for 2,048 candidates. Separate 600-square and 2,048-square
kernel runs produced byte-identical score arrays. The full result matrix
still scales with the product of the function counts.

The matrix gate compares every score against the existing arithmetic oracle
and caps the count-agreement work at 131,072 cells per block on a fixed
513-by-301 input. The old implementation processed all 154,413 cells at once.
The gap gate caps decoded pointer data at eight bytes for a 256-slot
x86 table. The old probe decoded 1,024 bytes. Both gates failed against the
original sources and passed against the revised ones. A local check on
CPython 3.15.0, 3.15.1 and 3.15.2 found that all three still paid for each
extra decoded pointer.

```sh
.venv/bin/python -m pytest -q -n 0 \
  tests/test_perf10_matcher.py::TestScoreMatrixParity \
  tests/test_catalog_registry.py::TestIsJumpTable
taskset -c 10 .venv/bin/python tools/bench_hotpaths.py \
  --bench binary_similarity --bench ga_scoring --bench status_aggregation --bench compile_cache
```

Replays and raw timing reports for this checkout are in the untracked
`.scratch/perf-round10-nov30/` directory. `aggregate.py` runs the paired report
comparison against the saved pre-change module. `check.py` measures the
catalog and dashboard workloads. `matrix.py` records CPU, wall time,
tracemalloc peak and the score digest. Production traces, physical mobile
devices and hosted CI timings remain unmeasured in this pass.

## Source rename batch

The November 30 note compares with 6.84.0. On a project with 5,300 source
files and a 25 MB function store replicated to SQLite and TOML, a line
after the first took 2.6 s to apply (median of 22), down from 9.2 s in
6.84.0. A 25-line batch took 66 s, down from 211 s. The first line pays
the full parse cost.

## Whole-repository review (2026-11-29)

Baseline `ce6d26a5` (6.93.2, before the Go jobs service moved to the
Relumea repository in 6.98.0; its `make jobs-check` and `services/jobs/`
references below describe that baseline, not this tree). The host was a Ryzen 9 9950X with 16 cores,
32 logical CPUs, 123 GiB RAM, Btrfs on NVMe and Linux 7.3.6-2-cachyos.
The Python floor is 3.15. Tests used CPython 3.15.2 built with Clang 23.1.3,
pytest 9.2.0, xdist 3.8.0, Bun 1.4.5, SQLite 3.53.1, Capstone 5.0.9 and
LIEF 1.0.0. Packaging used uv 0.13.6, setuptools 84.2.1, zlib 1.3.2 and
GNU Make 4.4.1. The Go module and CI both pin 1.27.4, which was installed.
The native runner used GCC 16.2.1 and json-c 0.19. Browser replays used Chromium
158.0.8127.88 and Node 26.13.1. The dashboard uses stdlib zstd 1.5.7.
Profilers were cProfile, tracemalloc, perf 7.3.6-1 and Go pprof. Hyperfine
2.0.0 measured fresh processes with the filesystem cache warm. CPU sets
were 10–11 for serial replays, 8–11 for handler load, 8–9 and 24–25 for
Chromium, 0–7 for pytest and 12–15 for Go and the four coverage shards.

### Entry points and scale

| Surface | Entry points and reviewed paths | Measurement or available evidence |
| --- | --- | --- |
| CLI and Python package | The `rebrew` console script mounts 36 root entries. `app/builtins.py` maps their domains and `app/plugin.py` composes installed plugins. This covers init, intake, binary and format inspection, source and metadata edits, library and data inventory, status and todo, build and verification, matching and proving, and synchronization. | Fresh help and version processes, 18 hot-path workloads, 13 source-scan workloads and the format, analysis, metadata and workflow benchmarks under `tools/`. Fixed inputs range from a two-function PE catalog to 24,000 todo rows and 12,000 globals. |
| Dashboard and reports | `rebrew coverage serve` serves HTML, a deferred content-hashed client, a favicon and JSON for bootstrap, summaries, filters, pages, globals, sections, history and health. `rebrew coverage report` generates linked static pages and compressed sidecars. | In-process HTTP handler with 6,335 rows, the inventory scale recorded in `IDEAS-GUILD.md`. Chromium used the real static assets and controlled API responses. Generated report index rendered 6,335 rows onto 26 pages. |
| Python worker | The exec and HTTP transports in `rebrew ops` share 47 operations. They stage local or remote inputs, dispatch analysis or child commands and validate bounded replies. | Local `call_references` dispatch on the 129,350-byte checked-in PE fixture. Exec and HTTP boundary coverage also ran in pytest. |
| Go jobs service | `rebrew-jobs` startup and workspace digest, job admission, lifecycle and output routes, SSE, metrics and the job-scoped compiler mediator. | In-process health, receipt and capped output handler replay. Race suite exercises Unix sockets, the Docker double, cancellation and durable recovery. Windows is a build target. |
| Compiler and external integrations | CMake and objdiff drivers, native unshare helper, compiler object and verdict caches, Docker and remote compile, Ghidra and BinSync, similarity and optional model seeding. | Local parser, scorer, cache and integration tests. Model request caps, usage accounting, coalescing and retries have local doubles. Earlier local compiler traces and Guild observations are recorded below. Live compiler queues, model latency and Ghidra startup were outside this replay. |
| Developer and publication | `make test-one`, `make test`, `make coverage`, `make pr-check`, `make jobs-check` (baseline only; the Go jobs service moved out in 6.98.0), wheel/sdist and provenance, the CLI contract, and the CI lint, pre-commit, Python, package and toolchain-sync jobs. | Local collection, full suite, coverage shards, race suite and builds. Hosted step timings below come from previously recorded runs. |

The repository ships a web dashboard, static reports and a CLI. There
is no native graphical app or client-side bundle pipeline. The sample scales
are fixture sizes or historical observations. Production concurrency, device
and network distributions, cache hit rates and hosted queue times are unknown.

### Bottlenecks ranked by impact

| Rank | Severity and confidence | Path and observed cost | Expected benefit and effort |
| --- | --- | --- | --- |
| 1 | High, confirmed | `coverage/dashboard_assets.py`, append 500 function rows after the first 40. Click to post-layout frame marker was 42.1 / 47.6 ms on desktop and 138.4 / 179.4 ms with 4× CPU throttling. Median layout was 13.4 / 57.0 ms respectively. Script took 0.71 / 3.79 ms. | A bounded live table could lower layout cost as the table grows. Medium to high effort because column widths, keyboard focus, find in page and accessibility need validation. |
| 2 | High, confirmed locally | `tests/test_ops.py`, `tests/test_apply_candidate.py` and `tests/test_reanalysis_name_binding.py` used 46.0, 39.5 and 16.7 summed worker seconds. The longest collection was 6.31 s. Recent recorded hosted coverage took 143–191 s, and dependency install was 1–98 s. | Profile shared setup and child invocations before changing tiers. An install miss can dominate the PR path. Medium effort with the existing boundary tests kept. |
| 3 | High, likely at project scale | `compiler/compile.py` and `verify` wait on compiler execution. The earlier local MSVC one-function replay measured 1,638 / 3,788 ms on misses and 359 / 727 ms on hits on a busy host. The current 400-candidate GA scoring replay used about 25 ms CPU for the full batch. | Measure cache reuse, startup and queue wait on an actual toolchain workload before changing scheduling. Gains depend on the miss rate and provider. Medium effort. |
| 4 | Medium, confirmed | `coverage/report.py` wrote 26 report pages plus sidecars in 479 ms median (473–493 ms, nine runs). zstd level 19 took 460 of 478 ms on the profiled update. The first page was 66,428 B raw, 6,257 B gzip and 4,470 B zstd. | Compression effort is the likely lever. Measure sidecar sizes and cold delivery at each level on more than the index before choosing the tradeoff. Low to medium effort. |
| 5 | Medium, confirmed | Fresh `rebrew --version`, `rebrew test --help`, `rebrew source register --help` and root help took 87 / 104, 154 / 195, 123 / 146 and 279 / 310 ms respectively, in 41 runs each after four warm-ups. CPU medians were 86, 152, 122 and 276 ms. Import profiling showed eager Rich Markdown work in the error-hook installation. | Startup is CPU-bound on this host. Deferring help-only work would require preserving text and JSON parse failures in Typer and plugin entry points. Medium effort. |
| 6 | Medium, confirmed | First `/` and `/app.js` requests each prepared both encodings in `coverage/dashboard.py`. cProfile put 120 of 122 ms for 12 cold gzip replays in compression. | Retained a route-local fix with identical wire bytes. Low effort. |
| 7 | Medium, confirmed | `tools/normalize_sdist.py`, repeated gzip input traversal and a whole decompressed tar buffer. The package build used 2.25 CPU-s median on a fresh source tree with a warm dependency cache. | Retained a forward input pass and streaming output. Low effort. |
| 8 | Low locally, confirmed under replay load | `services/jobs/job.go`, eight concurrent receipt reads moved p95 from 32 to 435 µs, and 1 MiB outputs moved p95 from 99 to 994 µs. The five-batch mutex profile attributed 225 ms of aggregate contention to `Owner.Get`. | Preserve atomic receipts and ordering. The Go service owner can use a mixed update and read workload to decide whether shortening the lock is worthwhile. Medium effort. |

Browser numbers are p50 / nearest-rank p95, 41 samples per throttle after
three warm-ups, at 1280 × 900. The browser loaded static files through
`file:` in a network namespace with API responses supplied in memory. There
were two API calls after navigation and append, and the append left 540 rows
and 4,320 descendants with keyboard focus on the button. Post-append heap
was 2.02 / 2.99 MB desktop and 2.73 / 4.57 MB throttled. Chromium recorded a
long task in all 41 throttled append runs. Desktop first contentful paint
was 32 / 44 ms and the first 40 rows reached the frame marker in 30 / 38 ms.
At 4× the figures were 60 / 84 ms and 88 / 109 ms. No compositor, GPU or
field input-delay claim follows from this headless marker. The 16 ms budget
is exceeded by the measured append. For the static report's first 250-row
page, first contentful paint was 32 / 36 ms over 41 file navigations. It
renders useful HTML directly, with no script required.

The dashboard shell and deferred client total 46,465 B raw, 12,002 B gzip
or 11,524 B zstd. Compressed entry assets fit the tested 13,600 B body budget
with the header reserve. System fonts and the boot guard avoid external
dependencies. The bootstrap response and page used 526 and 3,091 B with
zstd on the handler fixture. Warm zstd handler time was 0.37 / 0.52 ms for
bootstrap and 0.58 / 0.64 ms for append (61 samples each). Revalidation
returned 304 with zero body at roughly 0.04 ms. Hash-keyed assets retain
immutable caching, and other successful routes revalidate with the same
`Vary`, content encoding and ETag rules. Keep-alive and connection limits
are present in the handler. Actual RTT, connection reuse and a deployed
cache's handling of the two encodings require HTTP traces.

### Cleanup decisions

| Candidate | Decision and coverage kept |
| --- | --- |
| Dashboard table, search and focus handling | Keep paging caps, abort and sequence guards, retry and loading states, and keyboard restoration. Existing Bun and browser replay covered row rendering and focus. A smaller page changes how much users get per action, and a windowed table needs an accessibility and find-in-page check. |
| Python integration tests | Keep the real child deadlines, compiler, separate workspace, HTTP and durable metadata cases. Shared immutable inputs already use `tests/session_cache.py` with private copies for edits. The four serial coverage shards remain the CI coverage gate. |
| Go test sleeps, SSE and durability | Keep event and wait guards plus real race tests. The replay showed mutex wait on reads. There is no evidence for weakening durability flushes, changing limits or shortening timeouts. |
| Package build cycles and large shipped data | Keep the independent source-tree wheel, sdist-derived wheel, path and umask reproducibility, provenance and shipped templates/profile data. They cover distinct failures. The build-info target already avoids rebuilding a no-op. |
| CI jobs, instrumentation and caches | Keep CLI contract, coverage floor, isolated dependency caches, artifact attestations and trace instrumentation. The locally timed phases do not establish savings from reordering or combining hosted jobs. |

### Changes made and deterministic gates

| Scenario | Before p50 / p95 | After p50 / p95 | Samples |
| --- | --- | --- | --- |
| Cold asset cache, HTML + JS, identity | 9.796 / 10.302 ms | 0.024 / 0.029 ms | 61 per side |
| Cold asset cache, HTML + JS, gzip | 9.905 / 10.509 ms | 1.083 / 1.205 ms | 61 per side |
| Cold asset cache, HTML + JS, zstd | 9.835 / 10.314 ms | 9.073 / 9.619 ms | 61 per side |
| Warm asset cache, HTML + JS, gzip | 24.2 / 27.5 µs | 12.9 / 15.1 µs | 61 per side |
| Sdist normalization, wall | 324.5 / 424.1 ms | 298.5 / 394.7 ms | 41 paired samples |
| Sdist normalization, process CPU | 322.9 / 330.2 ms | 296.7 / 302.0 ms | 41 paired samples |

The dashboard replays exclude sockets and clear only the static encoder
caches before each cold sample. Both sides discard five warm-ups. Each side
uses the same fixture and headers. The in-process HTML, script and favicon
handler now calls only the negotiated encoder, and static responses reuse
their existing UTF-8 bytes. The gate checks seven route and negotiation
cases. The old path called two factories per request. The ceiling is one
selected call and zero unselected calls, or zero calls for identity.
Response payload tests assert encoding, wire size, decompression, boot guard,
cache validation, 304 and HEAD behavior. The browser bundle itself is
identical. The remaining first-zstd cost is its selected compressor.

The normalized sdist fixture contains 482 members, 15,484,474 payload
bytes and 3,377,894 compressed bytes. Each sample resets it to the same
input, then calls `normalize` on CPU 11. The paired run alternates order
after two warm-up pairs. CPU ranges were 316–334 ms before and 292–306 ms
after. Peak traced allocation fell from 39.74 to 17.22 MB over three runs.
Payloads are still retained for deterministic sorting. The saved tar stream
now goes directly to gzip. Rebuilding the same distribution inputs under
different paths and umasks reproduced the wheel, sdist and manifest byte for
byte. `make verify-dist`, `make smoke-wheel` and `make sdist-check` passed,
including the 413-member wheel comparison. A separate strace 7.3 pass
counted 176 → 149 reads and 3 → 27 writes, including interpreter startup.
The syscall summary accounted for under 6 ms on either side. The gain is
mostly CPU and allocation work with the archive in the OS page cache.

The archive gate uses two 1,120,000-byte files in reverse name order. It
counts backwards gzip seeks and the largest write to gzip. The old code made
two backwards seeks and one 2,242,560-byte write. The new code makes zero
backwards seeks, and its largest write is 16,384 bytes. The gate allows zero
backwards seeks and writes up to 64 KiB, which leaves room for future tar
buffer changes. It verifies output order and payload bytes as well. Both
gates use the host and tool versions above and assert work rather than time.

```bash
.venv/bin/python -m pytest -q -n 0 \
  tests/test_dashboard.py -k 'handler_serves_precompressed_static'
.venv/bin/python -m pytest -q -n 0 \
  tests/test_normalize_sdist.py::TestNormalizeSdist::test_reads_payloads_forward_and_writes_in_chunks
```

### Developer feedback and remaining paths

- The offline full suite ran three times after warm-up with `taskset -c 0-7
  .venv/bin/python -m pytest -q -n 8 --dist worksteal --hypothesis-seed=481`.
  Each final run passed 16,805 tests and skipped 60. Wall median was 51.27 s
  (50.61–65.94 s), CPU median 260 s and retired user instructions median
  2.182 trillion. Sum of setup, call and teardown was 31.7 / 394.0 / 7.3 s
  in the phase-instrumented run. Per-test wall p50 / p95 was 0.88 / 90.7 ms.
  The focused archive gate invocation took 0.44 / 0.50 s, and serial
  collection took 3.14 / 3.59 s, 11 measured invocations each. Docker image
  cases and live database dependencies were skipped in the offline replay.
  The local CI-style `tools/coverage_shards.py --shards 4 --fail-under 85`
  run passed at 89.986% (121,065 of 134,537 lines). The shards took
  101–149 s, with 313 CPU-s across the runner and children. This single
  run used SlipCover 1.1.0 and a different schedule from the xdist runs.
  pytest itself had no retries configured. A baseline setup attempt placed
  temporary projects under the checkout and let root discovery pick the
  repository config. Its fixture edits were reversed and those samples
  were discarded. A run overlapping code edits was discarded as well.
- Go ran `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test -mod=readonly
  -count=1 -race -json ./...` three times after warm-up. The two packages
  overlapped for a median execution window of 4.13 s (3.95–4.99 s), with
  1.94 CPU-s median and 105 test and subtest passes per run. The in-process
  service replay used 512 calls per case in each of three runs, after 32
  warm-ups, with one or eight workers and four logical CPUs. Telemetry
  formatting ran with the log sink discarded. Receipt and output medians
  with eight workers were about 9.5 and 42 µs. The concurrency owner needs
  request mix and simultaneous durable updates to attribute field tail
  latency. The reliability owner needs queue age, timeout and cancellation
  traces before changing retry policy.
- For a warmed tool cache, `UV_OFFLINE=1 make dist/rebrew.buildinfo` used
  2.25 CPU-s for fresh source trees (2.21–2.40), 0.047 s for no-op
  (0.044–0.047), and 2.25 s for a one-file edit (2.24–2.38). The Go
  `go build -mod=readonly -o <private-path> ./cmd/rebrew-jobs` figures were
  0.676, 0.085 and 0.406 CPU-s, three runs each. The initial empty Go build
  cache took 21.3 CPU-s in one run. The native unshare helper built its
  29,540-byte C input in 194 ms median (189–199 ms), reused a verified
  helper in 0.79 ms and rebuilt after a one-comment edit in 193 ms
  (187–198 ms). Each is nine runs after three warm-up rounds. Compare hosted queue and checkout,
  cache restore status, `uv sync`, dependency bootstrap, instrumentation,
  each shard and artifact upload from Actions timestamps before changing CI.
- `call_references` took 11.20 / 12.09 ms with its result cache empty and
  1.20 / 1.31 ms warm (41 samples each). The identical reply was 13,084 B
  for 198 references. This excludes transport and the prior analysis.
  The 24,000-row todo fixture took 129 ms CPU, the 7,200-record metadata
  load took 56 ms CPU with parsed caches cleared, and the 12,000-global
  inventory took 46 ms CPU (nine samples each). The database and cache
  owners need query counts, transaction and lock waits, replica sizes and
  warm/cold cache statistics from a representative large project before
  schema or invalidation changes. No database or cache policy changed.
- Report rendering alone took 29.6 / 79.4 ms for 26 pages over 41 runs.
  The report owner can replay compression on real index, strings, imports
  and graph distributions. The dashboard owner needs a scroll and append
  trace at 390 px and on a lower-end device, with layout, paint, long-task,
  focus and accessibility sinks, before changing table structure. A network
  trace with validators, encoded byte counts and response start times would
  test the first-flight estimate directly.
- Provider and resource owners need cache hit and miss latency by compiler
  backend, connection and fd counts, and provider queue versus execution
  time. Model measurements need sanitized token counts, time to first
  result, total latency, retry and billing records. The checked-in local
  integration fixtures exercise those contracts without measuring provider
  limits. Physical cold disk, production traffic and native Windows runtime
  remain unverified.

### Experiments declined

- Short-circuiting verification-status normalization reduced a 36,000-pair
  microbenchmark from 6.81 to 6.33 ms median. The representative 24,000-row
  todo ranking median moved from 142.53 to 143.19 ms in 41 alternating pairs.
  The output matched. The change was left out because the command kernel
  gained no median improvement.
- `tools/bench_perf10_matcher.py` rejected its heuristic-score digest on the
  baseline (`dbbe8df…` observed, `9143d17…` expected). Its unvalidated timing
  was excluded. The existing `bench_hotpaths.py` GA timing and scoring tests
  still run. Refreshing the oracle needs an intentional scorer comparison,
  including ranks and thresholds, before accepting the new digest.
- On the 66,428-byte static report index, zstd level 15 used 5.56 ms median
  CPU versus 17.61 ms at level 19, and added 54 encoded bytes (41 samples
  each). At level 9 the figures were 0.19 ms and 587 extra bytes. Decoded
  bytes matched. Kept the current compression setting pending the same
  size comparison on strings, graphs, imports and different datasets.
- The installed Go notes, Chrome package metadata and CPython 3.15 patch
  sources offered no measured upgrade for these changes. CPython's gzip
  and tar sources differ across the installed patches. The benchmark and
  artifact checks use the project's pinned interpreter. No toolchain upgrade,
  compression-level change, hosted CI edit or retry policy change was made.

Local scripts and raw samples were kept under `.scratch/perf-review/`,
outside the tracked tree. To replay with those artifacts, run the
asset handler with `taskset -c 8-11 .venv/bin/python
.scratch/perf-review/dashboard_replay.py` with `DASH_REPLAY_PROFILE` set to a
scratch output path. `browser.py` exports the static fixture and `browser.mjs`
drives `unshare -Urn taskset -c 8-9,24-25 node` over Chromium's debugging pipe.
`normalize_bench.py` accepts two normalizer paths and the pinned
`SOURCE_DATE_EPOCH`. The fixed-input archive gate above is self-contained.

## Test suite speed and cleanup (2026-11-29)

Both sides used the working tree based on `ce6d26a5`, including the earlier
dashboard and packaging edits. The host was a Ryzen 9 9950X, Linux
7.3.6-2-cachyos, CPython 3.15.2, pytest 9.2.0, xdist 3.8.0 and perf 7.3.6-1.
The full measurement used eight workers on CPUs 0–7. Focused measurements
used a single runner on CPU 10 (ops), 9 (filestore), or 11 (BinSync).
The loopback-only namespace, private pytest temporary roots, offline
dependency cache and fixed Hypothesis seed kept network and fixture inputs
consistent. The Docker image and live PostgreSQL cases skipped. Perf counted
user-space instructions and task-clock across the runner and its children.
A pytest hook recorded worker collection and setup, call and teardown per
node. The first run on each side was discarded.

### Bottlenecks found

| Rank | Confidence | Baseline and evidence |
| --- | --- | --- |
| 1 | Confirmed | `test_ops.py` took 37.25 summed worker seconds. The slowest individual test was scoped workspace isolation at 4.97 s. It launched eight intakes for four successful dispatches. `TestHttpTransport::test_analyse_then_function_ops` was 2.33 s, and the real exec analysis and disassembly test was 2.12 s. |
| 2 | Confirmed | `test_apply_candidate.py` took 31.72 summed worker seconds. A serial replay of truncated, lost and repeatedly lost replies took 4.92 s wall and 2.39 CPU-s, medians of three invocations. These cases exercise child process startup, request retries and ledger outcomes over real loopback sockets. |
| 3 | Confirmed | `test_reanalysis_name_binding.py` took 15.04 summed worker seconds. Its repair-and-rerun test was 2.56 s. Its existing read-only analysis fixture already builds once and supplies private writable copies. |
| 4 | Confirmed | The BinSync process-group timeout test took 2.03 s. Strace showed a two-second poll whose only purpose was to wait for the test timeout. The separate filestore refusal matrix spent 1.47 s setting up a project whose path it never used. |
| 5 | Likely hosted bottleneck | Earlier successful Actions runs recorded 143–191 s of coverage and 1–98 s for dependency installation. Hosted queue and bootstrap timings for this review are unavailable. Locally, `UV_NO_SYNC=1 make cli-contract` took 0.41 s median (0.39–0.43, seven samples). The earlier recorded hosted CLI contract took 14 s. |

### Cleanup decisions and changes

| Candidate | Decision and retained signal | Work gate |
| --- | --- | --- |
| Repeated fresh analysis captures in the workspace-isolation test | Reuse one real capture for identical inputs and deep-copy its result before each dispatch rewrites report paths. The four scoped project intakes, repeat into the same tenant, marker checks, evidence checks and default-scope refusal still run. | One capture cache miss. Strace measured eight → five intake launches for the fixed ops selection. |
| Repeated HTTP refusal setup and duplicate unknown-op request | Parameterize the two auth failures on the existing read-only server fixture. Both are refused before acquiring a worker slot. Keep separate servers for the authenticated unknown-op and oversized-body cases. The unknown-op test now asserts status, error body and request ID together. | Six → three server starts in the serial selection. Seven tests retain the eight original tests' assertions. |
| Filestore refusal matrix | Stage only the binary filestore for each case. All five key and digest refusals still exercise the actual fingerprint operation. | Two → zero intake launches in the focused matrix. |
| BinSync fixed timeout | Trigger the real subprocess timeout after the grandchild signals it has started and published its PID identity. Keep the production group kill and exit checks. The utils integration test still exercises real deadline expiry. | The fixture asserts readiness before passing a zero budget to `communicate`. Strace observed the same process-group kill and no two-second deadline poll. |
| Old marker, migration, and transport assertions | Keep the retired-marker rejection and older retained-input fixtures. They test current refusals and supported data. Keep the real HTTP and exec smoke cases and the disjoint-workspace tests. | Existing assertions and CI tiers. |
| Optimization and flakiness candidates | Keep bounded positive deadlines where timeout behavior is the subject, the current work-stealing runner and independent coverage shards. The fixture changes above shorten waits and keep writable state private. Neither baseline nor final profile required a pytest retry. | Keep the 85% coverage floor. |

The original replay used the out-of-tree phase recorder described below.
Seven measured serial invocations per side after one warm-up used
`pytest -q -n 0 -p phaseprobe --durations=20` with the selections below.
Wall p50 / p95 comes from pytest. CPU and instructions are medians. The
sample count makes p95 the maximum observed value.

| Focused scenario | Before wall p50 / p95 | After wall p50 / p95 | CPU seconds before → after | Billion instructions before → after |
| --- | --- | --- | --- | --- |
| Scoped analysis and HTTP refusals | 9.65 / 10.40 s | 5.84 / 6.05 s | 6.12 → 4.41 | 59.38 → 38.07 |
| Filestore refusal matrix | 1.63 / 1.80 s | 0.20 / 0.23 s | 1.84 → 0.63 | 17.43 → 5.24 |
| BinSync timeout | 2.22 / 2.28 s | 0.24 / 0.27 s | 0.61 → 0.69 | 5.39 → 5.40 |

Within the ops replay, the isolation test's median fell from 5.55 to
3.73 s and summed HTTP case time fell from 4.09 to 1.94 s. BinSync's
test body fell from 2.02 s to 0.018 s. The improvement in BinSync is
waiting time. Its instruction count was effectively flat.

### Deterministic gates

Run from the repository root on Linux with strace 7.3. The counts are
exact on the named serial selections. Five intakes are four scoped intakes
plus one independent capture. Three servers are the read-only fixture and
the two slot-taking tests. The fixture waits use only private files and
loopback HTTP.

```bash
(
set -eu
scratch=$(mktemp -d)
export PYTEST_DEBUG_TEMPROOT="$scratch" UV_OFFLINE=1 PIP_NO_INDEX=1
wire='TestHttpTransport and (test_auth_refusals or test_get_is_refused or test_health_and_metrics or test_oversized_request_is_refused_before_reading_body or test_unknown_op_response_has_a_request_id)'
strace --seccomp-bpf -ff -qq -s 500 -e signal=none -e trace=execve -o "$scratch/ops" \
  .venv/bin/python -m pytest -q -n 0 tests/test_ops.py \
  -k "test_analyse_same_binary_has_isolated_project_workspaces or ($wire)"
test "$(rg --no-filename 'execve.*"rebrew.app.main", "intake".* = 0$' "$scratch"/ops.* | wc -l)" -eq 5
test "$(rg --no-filename 'execve.*"rebrew.app.main", "ops", "serve".* = 0$' "$scratch"/ops.* | wc -l)" -eq 3
strace --seccomp-bpf -ff -qq -s 500 -e signal=none -e trace=execve -o "$scratch/files" \
  .venv/bin/python -m pytest -q -n 0 \
  tests/test_ops.py::TestRefusals::test_stored_file_references
test "$(rg --no-filename 'execve.*"rebrew.app.main", "intake".* = 0$' "$scratch"/files.* | wc -l)" -eq 0
.venv/bin/python -m pytest -q -n 0 \
  tests/test_binsync_init.py::TestRunGitProcessGroup::test_real_timeout_does_not_leave_the_child
)
```

### Full suite and CI validation

Three full pytest invocations per side after warm-up used:

```bash
taskset -c 0-7 .venv/bin/python -m pytest -q -n 8 --dist worksteal \
  --hypothesis-seed=481 -p phaseprobe --durations=20
```

`phaseprobe.py` is the out-of-tree phase recorder from the original
sample directory. The command requires that plugin on the Python import
path. The deterministic gates above use only checked-in tests.
The CPU count uses `perf stat -e task-clock:u,instructions:u`. Per-test
percentiles include setup and teardown and are medians of the run
percentiles. Phase durations sum across workers. Collection reports the
longest worker.

| Full-suite metric | Before | After |
| --- | --- | --- |
| Wall median (range) | 49.34 s (48.63–49.90) | 51.27 s (49.10–51.55) |
| User CPU minutes, median | 4.20 | 4.33 |
| Retired user instructions, billions | 2,179.16 | 2,166.29 |
| Per-test p50 / p95 | 0.71 / 66.83 ms | 0.73 / 68.92 ms |
| Setup / call / teardown, summed seconds | 24.50 / 305.05 / 6.88 | 24.02 / 315.03 / 5.46 |
| Longest worker collection, median | 3.20 s | 3.25 s |
| Passed / skipped | 16,805 / 60 | 16,804 / 60 |

The ops module's summed median fell from 37.25 s to 34.18 s. The full-suite
wall range overlapped and the median rose. Retired work fell by 0.59%.
The initial after series shared the host with the coverage validations.
Two additional pairs alternated in opposite order after those validations.
The runner mounted the original two test files privately for each baseline
run and set `PYTHONDONTWRITEBYTECODE=1` on both sides. Wall median was
48.92 → 47.00 s (before 48.51–49.33, after 46.65–47.35). User CPU fell
from 4.24 to 4.18 minutes, and instructions from 2,201.63 to 2,163.57
billion. Per-test p50 stayed at 0.71 ms, while p95 moved from 64.34 to
59.91 ms. Read the paired result as a local estimate from two runs per
side. The focused counters are the stable regression measure.

The four SlipCover 1.1.0 shards passed the 85% floor on both sides.
Coverage was 89.9946% before and 89.9870% after. The byte-size partitioner
moved 260 modules after the edits. An after run with the original
membership passed at 89.9909%. The fixed-membership comparison lost seven
hits across two concurrent cache paths and gained two elsewhere. In both
comparisons, every previously executed line in the ops, BinSync git and
process utility modules was still executed. Treat the coverage invocations
as validation runs. The normal after run took 106 s and the original
membership replay 109 s.

The separate offline Go race suite passed three times after warm-up with
Go 1.27.4. `go test -mod=readonly -count=1 -race -json ./...` took
5.70 s wall (5.15–6.04) and 2.13 CPU-s median on four logical CPUs.
The local CI pin, shard and worker-configuration tests passed 199 cases
and skipped one. Ruff and the configured mypy gate passed.

### Remaining hot paths and declined changes

- Candidate verification still runs paid-compile accounting, child startup,
  retry and refusal mapping end to end. The client-only table uses injected
  clocks and transport doubles. Preserve the separate ledger case for a
  child killed while a real request is in flight.
- Reanalysis and real worker startup still dominate the longest tests.
  Evaluate any shared fixture against repair, repeat intake, transport
  serialization and cross-workspace isolation before reusing those outputs.
- Collection and autouse cache/metadata guards protect the default edit-test
  path and worker isolation. A serial `pytest -q -n 0 --collect-only` run
  took 3.35 s median (3.31–3.41, three runs). cProfile attributed about
  3.16 s of the 7.20 s instrumented run to constructing parametrized
  test functions and 2.24 s to module collection. Historical duration-based shard
  weighting predicted a 12% improvement but removed 3.4% of instructions
  on the slowest shard. The byte-size partition and per-job uv caches
  are still in place. The next hosted measurement needs queue timestamps,
  cache restore outcomes, dependency setup and per-shard timings.
- Keep positive production deadlines, real native tests, PR coverage and
  all independently useful interface checks. Current data covers local
  files and loopback. Hosted timing, Docker-dependent tests, PostgreSQL
  integration, and timing at alternative worker counts remain unverified.

Raw samples, phase records and local replay scripts are in
the local, untracked `.scratch/test-speed/` directory.

## Test feedback latency (2026-11-27)

The baseline was the working tree at `b30e6ae3` including local dashboard,
scoring and validator changes present during profiling. The measurements cover the Python
suite, including its Bun and compiler integration tests. Python 3.15.2,
pytest 9.2.0, xdist 3.8.0, Ryzen 9 9950X, local compiler images available.
Both versions used the same venv, an explicit warmed uv dependency cache,
`UV_OFFLINE=1 PIP_NO_INDEX=1`, a private temp root per run and
`--hypothesis-seed=481`.

### Full run

| Metric | Before | After |
|---|---:|---:|
| Full wall time, median (range) | 95.28 s (90.35–142.39) | 99.04 s (91.45–123.85) |
| CPU-minutes | 5.54 | 6.56 |
| Retired user instructions, billions | 2,255.3 | 2,247.9 |
| Per-test p50 / p95 | 1.05 / 153.35 ms | 1.37 / 150.11 ms |
| Longest worker collection | 5.41 s | 4.66 s |
| Summed setup / call / teardown | 47.60 / 599.56 / 7.60 s | 49.08 / 648.09 / 8.97 s |
| Passed / skipped | 16,813 / 47 | 16,813 / 47 |

Within these full runs, the median summed call time for the MinGW, ELF and
all-profiles scenarios fell from 21.28 to 10.19 s. The remaining calls rose
from 580.76 to 636.34 s. The full-run wall ranges overlap, and both median
wall time and CPU-minutes increased on this host.

Eight xdist workers used work stealing on CPUs 0–15. A pytest hook recorded
each item's setup, call and teardown and timed collection per worker.
Per-test percentiles include all three phases. Phase totals sum across
workers and collection is the longest worker. Wall time covers process
startup through exit. CPU time is `getrusage(RUSAGE_CHILDREN)` and
instructions are from `perf stat -e instructions:u`. Docker daemon work
is outside both counters. These are medians of three measured runs after
warm-up. Other builds and rendering shared the host. The work counts below
give the attributable savings. To reproduce the runner and see its slowest
phases, run the following from the repo root on a host with those CPUs.

```bash
UV_CACHE_DIR="$(uv cache dir)" UV_OFFLINE=1 PIP_NO_INDEX=1 PYTHONOPTIMIZE=0 \
  perf stat -r 3 -e instructions:u -- taskset -c 0-15 .venv/bin/pytest \
  -q -n 8 --dist worksteal --hypothesis-seed=481 --durations=10
```

Before the edits, the five longest individual tests by median duration were
MinGW GA (9.53 s), project-workspace isolation (7.16 s), setting every
library profile (6.71 s), the MSVC 4.0 round-trip (5.09 s) and repairing a
contradicted name on reanalysis (4.51 s). By summed worker time, ops led
at 54.43 s, candidate application at 44.51 s, compiler round-trips at
21.51 s and reanalysis at 20.53 s. No test retry plugin was configured.

### Cleanup decisions

| Candidate | Decision and retained signal | Measured effect |
|---|---|---|
| Cache creation in the autouse fixture | Give every test a fresh cache path under its worker's private temp root. Cache users create it on demand. | A full profiling run left 16,331 empty caches. Across 605 parser and mutation tests, eager directories fell from 605 to zero. Median summed setup fell from 106.5 to 73.4 ms and per-test median from 0.265 to 0.205 ms. |
| All-profiles CLI loop | Stub only `os.fsync` in this test. Each of 335 profile names still goes through the CLI, real atomic file replacement and override readback. Other library write and durability tests use the normal writer. | 670 kernel flushes → zero. Whole focused invocation 6.87 → 2.26 s. |
| Native MinGW GA test | Keep the known exact seed and one competing mutation in a real generation. The original seed already ended the search in generation one. Population ordering, breeding and restart tests keep their multi-candidate scenarios. | Four compiler containers → two. Focused invocation 12.80 → 8.47 s. Two incidental random variants no longer compile in this test. A direct mutation test now rejects a second generated label. |
| Two ELF report tests | Compile the fixture once. Run the real project and capture intakes. Check the captured artifact against the returned report and compare symbol names, addresses and sizes with LIEF. | Two C builds → one, three intake children → two. Focused invocation 9.73 → 2.69 s. |
| Wheel and sdist builds | Resolve uv's package cache before per-test XDG isolation. Use the same build helper for both formats and keep the pinned isolated backend. | Without an explicit `UV_CACHE_DIR`, all three build-dependent assertions failed offline before the change. The same tests pass using the already-provisioned cache. |
| Relative-include projects | Use a unique Docker-visible project per test. Parameterize both depths and require extracted function bytes at the batch entry point. | Creating a second project at the old fixed path deleted the first project's marker. Two concurrent pytest processes now both pass all three cases. |
| Scorer and dashboard assertions | Check the unequal-stream ratio and the seventh rendered cell in existing tests. | These catch the previously surviving perfect-ratio and missing-Files regressions without another test invocation. |

The native, ELF and library timings are medians of three serial invocations
after one warm-up per version, including startup. The cache comparison
alternated the old and new fixture on one CPU for six measured pairs after
warm-up. Its whole-invocation median was 1.308 → 1.327 s. Retain the change
for the directory count and setup savings. Relative-include isolation and
packaging reliability have no claimed timing delta.

### Work gates

The following fixed-input tests run offline. The cache test allows zero
eager directories. On Linux the all-profiles test allows zero real
`fsync` or `fdatasync` calls. The normal pytest run also checks each
profile readback. No finish-time threshold depends on the host load.

```bash
scratch=$(mktemp -d)
PYTEST_DEBUG_TEMPROOT="$scratch" UV_OFFLINE=1 PIP_NO_INDEX=1 \
  strace --seccomp-bpf -f -qq -e signal=none -e trace=fsync,fdatasync -o "$scratch/trace" \
  .venv/bin/pytest -q -n 0 \
  tests/test_pytest_workers.py::TestSuiteWorkers::test_unused_cache_home_costs_no_directory \
  tests/test_library.py::TestLibraryCli::test_known_toolchain_accepts_all_profiles &&
  test ! -s "$scratch/trace"
```

With a local C compiler and the MinGW image already installed in Docker, the
two native scenarios have an exact subprocess budget. Both tests run against
fresh projects. A skipped native case fails the corresponding count.

```bash
scratch=$(mktemp -d)
PYTEST_DEBUG_TEMPROOT="$scratch" UV_OFFLINE=1 PIP_NO_INDEX=1 \
  strace --seccomp-bpf -ff -qq -s 1000 -e trace=execve -o "$scratch/exec" \
  .venv/bin/pytest -q -n 0 \
  tests/test_analysis_capture_inventory.py::test_elf_symbol_names_are_bound_to_normalized_report \
  tests/test_shared_sources.py::TestGANativeEndToEnd::test_ga_finds_exact_match_with_mingw &&
  test "$(grep -hE 'execve\(.*\["docker", "run",.* = 0$' "$scratch"/exec.* | wc -l)" -eq 2 &&
  test "$(grep -hE 'execve\(.*"intake", "--json", "--target", "fixture".* = 0$' "$scratch"/exec.* | wc -l)" -eq 2
```

### Coverage and hosted feedback

The four serial SlipCover shards passed the 85% floor before and after.
Line coverage was 118,929 / 132,057 (90.059%) before and 118,934 / 132,057
(90.063%) on the final tree. Five baseline lines went unhit in that run,
in concurrent fingerprint publication, a disappearing procfs entry and
lazy mutator import. The corresponding test modules still run. The local
coverage validations took 201 s before and 250 and 122 s after. The last
run includes a test type-annotation edit that changed the byte-size shard
partition. Treat those times as validation runs.

The separate Go jobs-service race suite took 8.76 s wall and 1.93 CPU-s
as the median of three runs after warm-up on four logical CPUs. All 93
test and subtest passes were present in each run. This used the installed
Go 1.27.4, `go test -count=1 -race -json ./...`, readonly modules and
offline dependency resolution. CI pinned Go 1.27.3 at the time.

Four recent successful hosted test jobs spent 143–191 s running coverage
(median 159.5 s). Installing dependencies took 1, 1, 2 and 98 s. The
successful November 23 PR returned its CLI contract result in 14 s and its
test job in 338 s. Preserve the full four-shard coverage job on PRs and
the existing dependency cache. Workspace isolation, reanalysis, compiler
round-trips and child timeouts exercise real boundaries. None were moved
to a slower tier or given shorter deadlines. These local edits have no
hosted after measurement.
[November 23 PR](https://github.com/maci0/rebrew/actions/runs/45089960546),
[baseline commit CI](https://github.com/maci0/rebrew/actions/runs/45960263327),
[November 27 warm install](https://github.com/maci0/rebrew/actions/runs/45974947152).

## Structural comparisons, dashboard paging and offline tests (2026-11-27)

Base `b30e6ae3`, Linux 7.3.6, Ryzen 9 9950X, CPython 3.15.2,
Capstone 5.0.9, Chromium 158.0.8127.88 and pytest 9.2.0. The service
scenarios used fixed local data. Wall times below are p50 / nearest-rank p95.

| Scenario | Before | After | Work removed |
|---|---:|---:|---|
| Structural comparison, 720 instructions with one changed immediate | 4.260 / 4.306 ms | 0.689 / 0.708 ms | One sequence alignment per call |
| History API, 100 rows starting at offset 27,000 of 36,000 transitions | 0.180 / 0.183 ms | 0.082 / 0.085 ms | Reversing the entire snapshot before slicing |
| Dashboard, append 500 functions to the first 40 | 40.8 / 43.5 ms | 39.9 / 41.7 ms | 500 status wrapper elements per append |
| Same append with Chromium CPU throttling at 4× | 120.8 / 143.5 ms | 116.3 / 139.6 ms | Same DOM reduction |
| Stale validator test body, offline, median of three | 24.05 s | 0.01 s | Registry retries and backoff |

The Python scenarios pinned CPU 10 and took 61 measurements after five
warm-ups. The comparison used 40 copies of `tools.bench_hotpaths._REAL_BODY`
and changed byte 11 to 85. cProfile attributed 123 of 146 ms over ten
comparisons to the mnemonic ratio. Identical mnemonic sequences have ratio
1 even when their operands differ. All instruction and byte classifications
still run. A control changing byte zero to NOP retained its alignment and
measured 4.24 ms median on both versions. The installed CPython 3.15.0,
3.15.1 and 3.15.2 sources implement the same ratio and longest-match search.

The history measurement includes routing, function-name lookup, scrubbing
and JSON encoding. Peak traced Python allocation for one warmed request
fell from 301,372 to 30,407 bytes. Ten API replay bodies matched byte for
byte. The page reads only the requested window and keeps newest-first order.

Chromium used a 1280 × 900 viewport on CPUs 6–9. Every navigation and API
request was intercepted with a fixed local response. Each batch discarded
three warm-ups. The ordinary results pool two batches of 31 per version,
and the throttled results pool three. The marker runs after an animation
frame and a queued task following row insertion. Desktop first contentful
paint was 20 / 24 ms on both versions. Throttled first contentful paint was
48 / 68 ms before and 52 / 68 ms after. Throttled first-row paint was
70.2 / 85.7 ms before and 72.6 / 93.1 ms after. All 93 throttled samples
on each version recorded a long task. At both 390 and 1280 CSS pixels,
the table text, column widths, status color and weight, and focus after
append matched. The projected accessibility roles and names matched too.
A fixed-layout experiment hard-coded a minimum table width and was dropped.

The validator test runs the real installer against a stale launcher. A
local curl double supplies a corrupt archive. The test requires eviction,
one fetch and checksum rejection. CI still fetches and verifies the pinned
validator and runs it on the generated HTML. The test previously accepted
either installation success or download failure. Its timing describes
the offline failure path.

Run the four work gates with:

```bash
.venv/bin/pytest -q \
  tests/test_scoring.py::TestStructuralSimilarity::test_structural_diff_detected \
  tests/test_dashboard.py::TestQueryLayer::test_history_reads_only_requested_page \
  tests/test_dashboard.py::TestSummaryRequests::test_latest_summary_wins \
  tests/test_ci_pins.py::TestCiPins::test_vnu_install_replaces_an_unpinned_tree
```

The ceilings are zero sequence alignments for equal mnemonics, three row
reads for a three-row history page, eight elements for a seven-cell function
row, and one local fetch for the rejected archive. The first three gates
were also run against the original product code and each detected the old
work.

### Other surfaces in this pass

- The 18 workloads in `tools/bench_hotpaths.py` cover CLI/catalog, source
  and metadata scans, parsing, matcher kernels, status, verify and compiler
  caches. The largest batch wall medians in the initial loaded-host scan
  were structural diff (335 ms for 200 pairs), catalog (290 ms for one
  in-process umbrella invocation) and GA scoring (229 ms for 400 candidates).
  The GA and sweep drivers already precompute the target.
- Hyperfine 2.0.0 measured fresh-process `rebrew --version` at 67.1 / 70.0 ms
  and the Go jobs CLI hashing 2,000 local files at 12.0 / 12.7 ms
  (21 runs after three warm-ups, CPU 16, warm filesystem).
  In-process `rebrew.release` dispatch was 13 / 16 µs over 61 calls.
  The LLM tests use local doubles to check token ceilings, retry behavior,
  concurrent requests and cached billing. Provider latency, external
  compiler queues, PostgreSQL contention and live integration traffic
  require representative service traces.
- Fresh-tree, no-edit and one-comment-edit wheel builds took 338, 320 and
  326 ms median with the installed setuptools 84.2.1 backend. The same
  Go service scenarios took 280, 22 and 147 ms with Go 1.27.4 (repo pin
  1.27.3). Each used three runs after one warm-up with dependencies
  already available. These are local builds, excluding CI queueing,
  dependency provisioning, provenance and publication.
- Serial pytest collection took 4.12 s median (2.87–4.82 s, three warm
  runs). An offline eight-worker correctness run passed 16,800 tests,
  skipped 60 and took 35.18 s. Its longest calls were workspace isolation
  during binary analysis (4.22 s), reanalysis name binding (2.12 s) and
  child process group timeout (2.02 s). Each exercises a distinct boundary.
  The earlier suite profiles below separate collection, setup, calls and teardown.
- The browser assets are the dashboard and static report pages. There is
  no native mobile UI in this checkout. Field interaction traces, device
  distributions and hosted CI queue/cache logs were unavailable.

## Dashboard text scrubbing (2026-11-27)

On 50 in-process bootstrap requests, cProfile attributed 35 of 38 ms to
recursive response scrubbing. The formatting-character regex alone used
15 ms across 28,400 string checks. Every character the scrubber removes
is outside ASCII, so ASCII strings now bypass the regex. Unicode uses the
same search and translation. Terminal control escaping is a separate step.

Ryzen 9 9950X, CPU 2, Linux 7.3.6, CPython 3.15.2 and perf 7.3.6-1.
The fixed dashboard fixture has 36,000 stored functions and 8,000 globals.
Each route used five warm-up requests and 61 measurements. Wall time is
p50 / p95, in ms, for the handler including serialization and excluding
compression and network transfer.

| Scenario | Before | After |
| --- | ---: | ---: |
| Bootstrap | 0.327 / 0.332 | 0.070 / 0.073 |
| Append page of 500 functions | 1.900 / 1.909 | 0.437 / 0.443 |
| Function prefix search | 2.779 / 2.804 | 2.478 / 2.502 |
| Globals first page | 0.568 / 0.570 | 0.305 / 0.309 |
| History first page | 0.458 / 0.468 | 0.174 / 0.177 |

All ten replayed API responses were byte-identical. Three processes per
version, each making 4,000 bootstrap requests, retired a median of 36.41 G
instructions before and 13.53 G after, including the fixture setup. An
interleaved CPU check of 512 mixed visible and formatting-bearing Unicode
strings measured 356 / 422 µs before and 361 / 452 µs after (61 samples
per version). The new guard adds a small check on this fallback path.
The deterministic work gate is
`pytest -q tests/test_utils.py::TestStripBidiFormat`. It allows zero regex
scans for ASCII and checks that the removal set contains no ASCII characters.

An offline Chromium 158.0.8127.88 replay intercepted every request with
local fixtures. Over 31 measured runs after three warm-ups, first contentful
paint was 24 / 24 ms and click-to-paint marker on the 500-row append was
38.3 / 42.8 ms. The traced append used 11.2 ms across two layout passes.
This replay measures browser work with fixed responses. The handler
improvement above has no demonstrated input-to-paint effect.

## Coverage, todo, and workspace hashing (2026-11-27)

Base `35148703`, Ryzen 9 9950X on Linux 7.3.6, CPython 3.15.2, Go
1.27.4, and perf 7.3.6-1. Wall times below are in milliseconds. Each pair
is p50 / p95 after warm-up. Dashboard requests used an in-process handler
with 36,000 stored rows, including 372 non-code markers. Todo used the
24,000-row fixture from `tools/bench_perf10_workflow.py`. The Go CLI
hashed a local tree of 2,000 files. Runs used CPU affinity.

| Scenario | Before | After |
|---|---:|---:|
| Coverage bootstrap, 61 requests | 2.28 / 2.40 | 0.33 / 0.34 |
| Coverage append page, 500 rows | 4.34 / 6.25 | 1.96 / 1.98 |
| Coverage function prefix search | 7.93 / 8.22 | 2.80 / 2.84 |
| Coverage global name search | 1.57 / 1.59 | 0.78 / 0.79 |
| Rebuild the snapshot, 31 interleaved runs per version | 223.3 / 253.6 | 225.3 / 252.4 |
| Todo ranking, 31 interleaved runs per version | 105.0 / 199.6 | 101.8 / 170.1 |
| Workspace digest CLI, 101 interleaved runs per version | 13.03 / 13.69 | 12.42 / 13.07 |

Coverage keeps one VA-ordered tuple per immutable snapshot, about 279 KiB
of references for this fixture. Code rows with the same VA keep their input
order. The default list slices the tuple directly. Search avoids building a
generator per row. Across 2,000 bootstrap calls, including setup, retired
user-space instructions fell from 135.92 G to 21.35 G. Replaying ten API
scenarios produced identical response bodies.

Go pprof attributed 61% of allocated bytes to the per-file copy buffer.
Reusing a 32 KiB buffer for the walk reduced bytes per digest from 5.94 MB
to 2.39 MB and retired user-space instructions from 48.13 M to 45.21 M.
Todo checks the effective status before reading details for the ranked rows.

The regression tests use work counters. `test_function_pages_reuse_snapshot_order`
bounds raw row scans at zero (previously six). `test_rank_reads_details_only_for_listed_functions`
allows up to three field reads (previously 603). `TestWorkspaceDigestAllocationBudget`
allows 2,380 allocations across a 128-file digest, against 2,324–2,325 observed
and 2,452 before the change. It uses `testing.AllocsPerRun` with five measured
runs after warm-up.

In a separate offline Chromium 158 trace with 31 samples, first contentful
paint was 20 / 24 ms, the first 40 rows painted in 34.7 / 35.2 ms, and the
500-row append took 43 / 45.2 ms from click to the paint marker. The traced
append spent 11.5 ms in layout alone. The server-side table above excludes
browser work. CSS border and row-containment experiments showed no repeatable
tail improvement. The browser replay intercepted all requests in memory.

Other baselines include Hyperfine 2.0.0 on the CLI and Docker 29.10 with the
installed MSVC 6.0 image. A one-function compile cache miss took 1,638 /
3,788 ms, and a cache hit took 359 / 727 ms while the host was busy. In the
first `cProfile` capture the compiler runner accounted for 4.38 s of 4.84 s.
The small-project `status` and `todo` commands took 134 / 143 ms and 272 /
327 ms. A deferred padding probe still left the binary parse on the latter
path. The local CPython 3.15.0, 3.15.1, and 3.15.2 builds retired 21.40 G
instructions each for the same bootstrap repeat.

## Test suite (2026-11-25)

Base `1a168d04`, 16,662 tests, one warm run on 16 xdist workers: 51 s by
pytest, 432 CPU-s, 2,641 G user-space instructions. Per-test median 1.0 ms,
p95 123 ms; 116 tests of 1 s or more hold 42% of the summed time. Workers were
busy 88% of the time after collection, so wall time is the summed test time
over the workers plus 4.6 s of collection; no single test is the long pole.

| change | before | after |
|---|---:|---:|
| `test_reanalysis_name_binding` builds its analysed SQLite project once per session (59 tests, 3 runs each) | 299 G instructions, 53.8 CPU-s | 154 G, 29.0 CPU-s |
| `lint` / `test` keep a uv cache of their own (CI, one run each) | 46 s / 73 s installing | 1 s / 1 s on a hit; 70 s / 83 s on the run that fills it |

The shared uv cache key held what the first job to finish installed (plain
`uv sync --locked`), so lmdb, jpype1 and pypcode were built on every run.

Gates, neither reading a clock: `test_a_tests_project_is_a_copy_and_runs_no_op`
(setup runs no op) and `test_all_extras_jobs_keep_their_own_uv_cache`.

Rejected:

- shards weighted by recorded file times instead of byte size: the slowest
  shard went from 614 G to 593 G instructions (3.4%), against 12% predicted
  from wall times. The recorded times include container compiles CI skips, and
  the record can go stale;
- collection (29.9 G instructions, 2.9 CPU-s per worker): pytest's own work per
  item; every test module's top-level code together is under 1 s;
- shorter op deadlines in `TestOpDeadlines` (about 3 s of sleeping): the
  remaining margin keeps them deterministic on a loaded host.

### Fixture waits (2026-11-27)

The baseline was the working tree at `35148703` before these test edits.
Profiles used Python 3.15.2, pytest 9.2.0 and xdist 3.8.0 on a Ryzen 9
9950X. Each side ran once to warm caches, then three times with
`taskset -c 0-15 .venv/bin/pytest -q -n 8 --dist worksteal`. A pytest
probe recorded collection and the setup, call and teardown reports.
`perf stat -e instructions:u` counted retired user instructions, and
`getrusage(RUSAGE_CHILDREN)` counted CPU time for the runner and its children.
Work done by the Docker daemon is outside those counters. Each full run
reported 16,745 passes and 47 skips.

| Metric | Before | After |
| --- | ---: | ---: |
| Full wall time, median (range) | 64.66 s (56.73–70.61) | 60.11 s (59.71–72.09) |
| CPU-minutes, median | 4.29 | 4.26 |
| Retired instructions, median | 2,262 G | 2,264 G |
| Per-test p50 / p95, median of runs | 0.64 / 82.62 ms | 0.66 / 85.50 ms |
| Longest worker's collection, median | 2.71 s | 2.77 s |
| Sum of setup / call / teardown across workers, median of each | 27.74 / 405.86 / 9.56 s | 30.26 / 375.28 / 6.94 s |

The whole-suite ranges overlap. CPU work and per-test percentiles stayed near
the baseline. The affected tests show the savings more directly.

| Tests | Median summed worker time before | After |
| --- | ---: | ---: |
| 30 dashboard, telemetry and compile HTTP cases | 12.68 s | 4.21 s |
| Two in-process deadline cases | 3.02 s | 0.021 s |
| Competing library writer | 2.02 s | 0.009 s |

The focused 33-test run passed four consecutive times after the edits. Its
median wall time after warm-up was 5.45 s.

The serial focus run reproduced a dashboard race. The test could stop the
trace exporter after reading an HTTP status while the request thread was still
finishing its span. A missing span cost the entire ten-second wait and failed
the run. The test now waits for the exported span before shutdown. The other
socket tests still exercise real loopback requests, server limits and teardown.

The deadline tests advance only the dispatcher clock across the existing
one-second deadline. The lock test requires a real denied lock acquisition
before asserting the file is intact. After the holder commits a change, the
waiting write must preserve it. These assertions use events and outcomes.
Their safety timeouts only bound failures.

The local four-CPU SlipCover command
(`tools/coverage_shards.py --fail-under 85`) passed in 137.8 s before and
129.8 s after. These are single validation runs. The byte-size partitioner
changed shard membership after the test edits. Both runs passed 16,745 tests
with 47 skips. Merged line coverage was 90.033% before and 90.029% after, with
the same executed lines in the ops, library, metadata locking, dashboard
and telemetry modules.

Disabling the unused AnyIO plugin during serial collection moved median
collection wall time from 3.049 to 3.055 s over five warm runs. Keep the plugin.
The largest remaining groups by summed worker time are ops (39.2 s),
candidate application (33.9 s), reanalysis (20.3 s) and compiler round-trips
(13.9 s). The large read-only setup fixtures already build once and copy before
writes. Keep the real child deadline and compiler tests in the PR suite.

#### Local instruction budget

The 33 cases below retired a median of 36.63 billion instructions after one
warm-up. On the same Linux environment, the median of three warm runs may be
at most 40.4 billion (about 10% headroom). The inputs are local fixtures and
loopback servers. Use an available CPU in the `taskset` command. The counter
checks CPU work. The event and virtual-clock assertions cover the waits.

```bash
stats=$(mktemp -d)
export UV_OFFLINE=1 PIP_NO_INDEX=1 PYTHONOPTIMIZE=0
for run in 0 1 2 3; do
  LC_ALL=C perf stat -x, -e instructions:u -o "$stats/$run" -- \
    taskset -c 31 .venv/bin/pytest -q -n 0 --tb=short \
    tests/test_dashboard.py::TestThreadFaults \
    tests/test_dashboard.py::TestRequestSpans \
    tests/test_dashboard.py::TestKeepAliveTimeout \
    tests/test_dashboard.py::TestConnectionCap \
    tests/test_dashboard.py::TestResponseFraming \
    tests/test_telemetry.py \
    tests/test_compile_verdict.py::test_a_retained_toolchain_rejection_is_a_verdictless_422 \
    tests/test_ops.py::TestOpDeadlines::test_verify_function_without_a_candidate_runs_in_process_past_its_deadline \
    tests/test_ops.py::TestOpDeadlines::test_an_import_past_its_deadline_installs_nothing \
    tests/test_library.py::TestLibraryCli::test_set_writes_under_the_metadata_write_lock || exit 1
done
awk -F, '$3 == "instructions:u" && $1 > 0 { print $1 }' "$stats"/[123] |
  sort -n |
  awk 'NR == 2 { median = $1 } END { print median; exit !(NR == 3 && median <= 40400000000) }'
```

### Shared binary analysis (2026-11-27)

The dispatch budget and reanalysis tests now share the real `mini_pe.exe`
analysis with `test_ops`. The budget tests and SQLite fixture write to their
own copies. Both snapshot cases build their manifests from the cached capture
and put the objects in their private filestores. Tests of reanalysis still
run the real operation on their modified projects.

Three warm runs of the same 68 tests in `tests/test_op_budget.py` and
`tests/test_reanalysis_name_binding.py`, serial pytest on CPU 31 with the
timing probe and `perf stat -e instructions:u` above.

| Metric | Before | After |
| --- | ---: | ---: |
| Wall time, median (range) | 20.19 s (20.17–22.34) | 18.63 s (18.53–18.89) |
| CPU time, median | 18.92 s | 17.25 s |
| Retired instructions, median | 193.64 G | 154.35 G |
| Per-test p50 / p95, median of runs | 20.72 / 1,365 ms | 17.42 / 1,571 ms |
| Total setup, median | 2.76 s | 1.65 s |
| Calls of both snapshot cases, summed | 2.73 s | 0.018 s |

The eight-worker full suite kept all 16,792 cases, including 47 skips. Over
three warm runs, retired instructions fell from 2,263.53 G to 2,210.02 G and
CPU time moved from 4.26 to 4.23 minutes. Wall time moved from 60.11 s
(59.71–72.09) to 71.64 s (71.22–97.97). These runs were on a shared host
with higher load during the second set. Median summed call time outside the
two edited modules rose from 357.88 to 456.17 s. The fixed-scenario latency
and full-suite instruction counts show the work removed.

One local four-shard SlipCover run passed in 104.3 s at 90.029% line
coverage, the same aggregate coverage as the fixture-waits run. The
byte-size partitioner assigned different files to each shard.

The existing copy-isolation test now also guards snapshot setup against an
unexpected dispatch. For an end-to-end work check, the nine cases below must
launch exactly two intake subprocesses, both from the shared analysis. The
same trace recorded eight before the change. The count uses local fixtures
and is independent of CPU speed.

```bash
trace=$(mktemp)
UV_OFFLINE=1 PIP_NO_INDEX=1 strace -f -s 1000 -e trace=execve -o "$trace" \
  .venv/bin/pytest -q -n 0 tests/test_op_budget.py tests/test_reanalysis_name_binding.py \
  -k 'test_an_op_does_no_more_work_than_its_budget or decompile_snapshot or security_scan_snapshot or test_a_tests_project_is_a_copy_and_runs_no_op' &&
  test "$(rg -c 'execve\(.*"intake", "--json", "--target", "mini"' "$trace")" -eq 2
```

## `rebrew status` on guild-rebrew (2026-11-24)

guild-rebrew has 2,631 compiled sources and a replicated SQLite metadata store
whose functions document is 25 MB (803,420 lines, about 36,000 records).
`PYTHONOPTIMIZE=0 perf stat -e instructions:u` on `rebrew status`. "Warm" is the second of two
runs. "Cold" bypasses the parsed-document cache (`document._read_doc_cache`
and `_write_doc_cache` stubbed), as the first command after a metadata edit
pays. Output was byte-identical at every step.

| stage | warm | cold |
|---|---:|---:|
| base (`b7451389`) | 48 G | 71.5 G |
| one SQLite reader per command, cached routed store, string include walk, line TOML reader | 38 G | 46.5 G |
| reused parsed rows, field-name and include-spelling caches, one masking pass, indexed inventory | 29.0 G | 35.4 G |
| stale-closure fix, containment without exceptions, journal hash reuse | 27.11 G | 33.19 G |
| shadow probes from the first search, scalar reuse, routed library tokens | 25.39 G | 29.58 G |
| decoded journal content reuse | 24.65 G | 28.70 G |
| persistent include closures | 20.10 G | 24.36 G |
| live config and SQLite stats for library tokens | 19.50 G | 23.71 G |
| verify-cache release before final GC | 19.4 G | not measured |
| persistent PE layouts (no LIEF import) | 17.6 G | 21.7 G |

Two persistent caches are keyed by the source of the code that produces
their entries as well as the release, because a development install keeps
one release number across commits: `.rebrew/include-closures.json` (compiler
`cache.py` and `utils.py`) and the PE layouts (`formats/binary_loader.py` and
`formats/binary_model.py`). The first run after such a change rebuilds them.

What remains on a warm run: closure validation (header re-reads, shadow probes and missing-include probes,
about 1.8 G by subtraction), per-source override keys, interpreter shutdown
(about 0.42 G in the final collections and 0.31 G in module and object
teardown), and the cold-only pure-Python TOML line parse (about 1.1 s).

Rejected:

- a per-call header lookup memo, stale after a case-only rename between calls;
- deferring the LIEF import alone (status reached it), and a hand-written PE
  parser (not equivalent to LIEF);
- `os._exit` after the command, which skips exit handlers;
- `gc.freeze()` at exit, which reproduced a nanobind leak report;
- releasing the include scanner's closure through `del`, within run-to-run
  variation;
- `access()` in place of marker stats (a different permission question) and
  stat-only header reuse (weaker than the content check).

## CLI startup mounts one command (2026-11-23)

`rebrew --version` cost 2.01 G user-space instructions, against 0.06 G for
`import rebrew`: composition imported and registered all ~130 command
modules (about half of startup under cProfile), and typer converted the whole
command tree to click (another quarter). `main()` now mounts only the invoked
built-in when argv names one after root options alone, and
`rebrew.app.builtins` builds each domain sub-app on first access. Base
`22e0bd7b` against the candidate, `PYTHONOPTIMIZE=0 perf stat -r 15`, same host:

| command | instructions | CPU (task-clock) |
|---|---|---|
| `python -P -m rebrew.app.main test --help` | 2.39 G -> 0.92 G | 278 ms -> 118 ms |
| `rebrew ops --help` | 2.28 G -> 1.1 G | not measured |

The test suite starts about 155 rebrew children per run (ops-server compiles,
intake, the CLI contract tests). Two warm `-n auto` runs per tree: 2,676 G
-> 2,475 G instructions, 16,256 -> 16,273 tests. Whole-suite task-clock was
not comparable: the host's load average was 23-27 during the runs.

## Commands outside the earlier sets (2026-11-16)

A one-run probe of additional commands that leave the input sources alone
found `binary functions` (649 G instructions), `coverage report` (366 G),
`types contracts` (300 G), `binary analyze` (286 G), `data bss` (218 G) and
`source units` (216 G). Base `8ae46626`, candidate `f0e12caf`, three runs per
side from byte-compiled trees. Every run printed the same stdout.
`coverage report --json` also wrote report artifacts. "Cold" runs
delete `.rebrew/data-scan-roles.json` first, the state after any store write.

| Command | Before | After | Change |
|---|---:|---:|---:|
| `source units --json` | 215.57 | 148.62 | -31.1% |
| `binary analyze --json` | 286.10 | 241.87 | -15.5% |
| `coverage report --json` | 333.58 | 289.28 | -13.3% |
| `data bss --json`, cold | 217.39 | 148.32 | -31.8% |
| `data list --json`, cold | 217.57 | 148.44 | -31.8% |
| `data bss --json`, warm | 86.53 | 86.53 | 0.0% |
| `types contracts --json` | 299.50 | 299.51 | 0.0% |

`binary functions` spends about 84% of its samples in rizin child processes,
so instructions do not show its change; three runs per side measured 40.7 s
against 35.8 s wall with the same CPU time and identical output.

Retained changes:

1. On x86-32 outside NE, `scan_references`, `data_references` and
   `reachable_code` decode an instruction's capstone details only when its
   operand text prints a value inside the image. Intel syntax prints every
   value above 9 as a lowercase `0x` literal (every in-image value of the
   823k instructions in guild-rebrew's PE), so the screen applies only when
   the lowest image address is at least 10 (the `mini.elf` fixture maps
   address 0). Identical references on guild-rebrew's PE and every x86
   fixture binary.
2. `reachable_code` decodes each instruction from a 15-byte window instead of
   the rest of the body.
3. `binary functions` starts `rizin aaa`, `rizin aa;aap` and the capstone
   sweep together and merges in the same order.
4. `scan_globals` checks target visibility on the source text as read; the
   rejoined lines lost the final newline and missed the anchor cache.

Not changed: `types contracts` is first-time parsing (each file's text is
parsed once), and asking rizin for less analysis would change its results.

## Source scans read each store once (2026-11-16)

`scan_globals` loaded both metadata stores once, then read them again for every
source: `_collect_scan_file_facts` called `data_rows_for_path`, and
`source_bindings` reloaded the function store for the file's rows and its first
function anchor, and the data store for the file's rows and for an anchored
declaration whose row names another file. `scan_reversed_dir` read the data
store per source and `get_globals` per annotated global. Every read stats
`rebrew-project.toml` in each ancestor directory and fingerprints the store,
which opens a SQLite database. The scans now pass one read-only snapshot down
(`function_entries`, `data_entries`, and `data_file_index` rows).

Measured on the YC server.dll target (572 sources, SQLite metadata; the
recoverage review lane's project) with baseline `c74bce11` (6.46.0) and the
change, both trees byte-compiled, under the same interpreter. Each run stages
a fresh copy of the project, as the coverage worker does, in one process per
side; the first run warms imports and the median covers the next seven. The
map is recoverage 9.0.0's `coverage_map` through `recoverage.ops.dispatch`.
Opens are `sqlite3.connect` audit events and the `os.stat`/`os.lstat` columns
count Python calls, both during one op; syscalls are `strace -f -c` of a
three-map process minus a two-map one.

| Per op | Before | After |
|---|---:|---:|
| `scan_globals` median | 331 ms | 99 ms |
| `build_catalog_data` median | 454 ms | 156 ms |
| `coverage_map` median | 718 ms | 404 ms |
| SQLite opens: scan / catalog / map | 2,300 / 2,889 / 2,935 | 13 / 32 / 78 |
| `os.stat` / `os.lstat` calls per map | 55,538 / 88,783 | 11,574 / 67,083 |
| `lstat` / `stat` / `openat` syscalls per map | 121,068 / 93,695 / 8,252 | 67,941 / 12,590 / 4,251 |

A second alternating round gave medians within 24 ms of these. The scan
result, the catalog document and the map reply (966,783 bytes, sha256
`24f387f7...`) were identical on both sides, and peak RSS was 147 and 148 MiB.
The `os.lstat` calls left are `Path.resolve()` of each source, about four per
source for the scan's fact and role cache keys and its first source read, not
store reads.

## Call scans kept by binary digest (2026-11-16)

`rebrew.call_references` scanned the whole binary (`scan_references`, then the import
table) on every call. The backend calls it for each function page's call graph:
production span metrics over 24 hours put the backend route at 225 requests, p50
476 ms and p95 2.3 s, nearly all of it this op. The op now keeps its answer by the
sha256 of the binary's bytes, 8 binaries per worker.

The local benchmark script, `.scratch/bench_call_refs.py`, is outside the
tracked tree. It analyzes the YC server.dll (sha256 `3cc2ce90...`, 286,720
bytes) in a fresh workspace, then times six `rebrew.call_references` calls through
`rebrew.ops.dispatch`. It ran on `origin/main` and on the change with the same
interpreter:

| Call | Before | After |
|---|---:|---:|
| first | 427 ms | 421 ms |
| repeats (median of 5) | 392 ms | 2.2 ms |

Every reply was the same 206,108 bytes (sha256 `d62b28c6...`) on both sides.
`scan_references` alone takes a median 540 ms on this binary (5,466 references).

## Third ten hot-path rounds (2026-11-15)

Baseline `23171f8d`, candidate `e1381b2b`, measured as above with both source
trees byte-compiled before the first run (a fresh tree's first run otherwise
adds about 5 G instructions to `status`). Every run of both sides printed the
same stdout.

| Workload | Before (billion instructions) | After (billion instructions) | Change | Spread before / after |
|---|---:|---:|---:|---:|
| `--version` | 2.00 | 2.00 | +0.0% | 0.14% / 0.12% |
| `status --json` | 53.59 | 46.89 | -12.5% | 0.11% / 0.11% |
| `todo --json` | 54.46 | 47.78 | -12.3% | 0.08% / 0.10% |
| `lint --json` | 202.17 | 167.11 | -17.3% | 0.04% / 0.01% |
| `data list --json` | 110.10 | 86.65 | -21.3% | 0.00% / 0.02% |
| `coverage catalog --json` | 164.27 | 128.41 | -21.8% | 0.07% / 0.01% |
| `source graph --format summary` | 189.74 | 141.81 | -25.3% | 0.02% / 0.05% |
| `orphans list --json` | 162.21 | 126.40 | -22.1% | 0.03% / 0.02% |
| `recommend --json` | 393.37 | 305.44 | -22.4% | 0.01% / 0.03% |
| total | 1,331.9 | 1,052.5 | -21.0% | |

Peak RSS rises from 1.13 to 1.23 GB in `lint` and from 1.46 to 1.56 GB in
`recommend`, mostly from change 2 below, which keeps trees the parse memo
would drop.

Counting real tree-sitter parses by caller showed `lint` and `data list`
parsing each source twice and `source graph` three times, as different
masked variants of the same text. Retained changes; 1-3 were measured
together against the baseline, 4-10 each against the previous commit:

1. `metadata_comments` returns before parsing when no `KEY:` text for a
   reserved key exists (5,762 of 5,779 guild sources): `lint` -6.0%,
   `data list` -9.7%.
2. `_function_trees` keeps its trees per source text in the per-thread memo.
   With 1: `lint` -9.6%, `coverage catalog` -9.7%, `source graph` -8.3%.
3. `find_extern_function_names` parses the same-length `_mask_cc` text, which
   is what `_function_trees` parsed for a source without asm, instead of
   `strip_cc`'s; a `__declspec(...)` spanning lines keeps `strip_cc`.
   Identical names on the corpus and 20,000 generated sources. With 1 and 2:
   `source graph` -18.2%, `recommend` -14.5%.
4. `_is_vendored_toolchain_tree` resolves through `resolved_path`: `todo`
   -2.6%.
5. `unresolved_still_missing` and `shadow_unchanged` recheck each distinct
   probe once (63% of `status`'s unresolved probes were repeats): `status`
   -7.1%, `coverage catalog` -2.7%.
6. `function_signatures` keeps its result per source text: `recommend`
   -1.5%.
7. `mask_msvc_syntax` keeps its result per source text: `lint` -3.8%.
8. The `find_extern_variables` walk skips a function definition whose bytes
   hold no `extern`: nothing under a definition is at file scope, so only an
   extern declaration there is reported. Identical results in both modes and
   with three function filters: `lint` -4.9%, `data list` -8.4%,
   `coverage catalog` -6.2%.
9. `toolchains_repo` finds the sibling checkout once per process;
   `REBREW_TOOLCHAINS_DIR` is still read per call: `status` -6.0%, `todo`
   -5.9%.
10. `_DefinitionPrototypes._line_signature` returns at once for a name the
    lines never spell as `name(` or `name (`: `source graph` -3.7%, `orphans
    list` -4.1%.

Rejected:

- Parsing `_mask_cc` text for `_variable_tree`: it also blanks `__declspec`,
  which `find_extern_variables` reads for `dllimport`.
- A sidecar for the source-provenance table: `lint`'s W031 check parses the
  function store anyway, so only `recommend` would gain (about 6%).
- Building the library-override memo key without `metadata_store`: the memo
  records no config identity, so a backend change would serve a stale entry.

## Ten more hot-path rounds (2026-11-15)

Baseline `dc78eac4` (after the rounds below), candidate `c7550248`, measured the same
way: 10 runs per workload and side, `instructions:u`, one guild-rebrew
snapshot, identical stdout on every run of both sides.

| Workload | Before (billion instructions) | After (billion instructions) | Change | Spread before / after |
|---|---:|---:|---:|---:|
| `--version` | 2.01 | 2.00 | -0.4% | 202.75% / 0.12% |
| `status --json` | 56.35 | 52.55 | -6.8% | 1.56% / 1.77% |
| `todo --json` | 57.23 | 53.41 | -6.7% | 0.13% / 0.10% |
| `lint --json` | 243.97 | 202.14 | -17.1% | 0.08% / 0.16% |
| `data list --json` | 137.07 | 110.09 | -19.7% | 0.09% / 0.15% |
| `coverage catalog --json` | 193.61 | 163.21 | -15.7% | 0.02% / 0.22% |
| `source graph --format summary` | 228.05 | 189.74 | -16.8% | 0.03% / 0.02% |
| `orphans list --json` | 191.51 | 161.13 | -15.9% | 0.02% / 0.04% |
| `recommend --json` | 551.89 | 391.32 | -29.1% | 0.05% / 0.11% |
| total | 1,661.7 | 1,325.6 | -20.2% | |

One `--version` run on the before side took three times the median; the
median is unaffected. CPU times from these runs are not reported: test suites
ran on the same host during the measurement.

cProfile charges a fixed cost per Python call, so it overstated call-heavy
helpers (`clone_plain`, the asm token grouping) and could not show cyclic GC
at all. `PYTHONOPTIMIZE=0 perf record -o /tmp/lint.data -- .venv/bin/rebrew lint --json`
with `python -X perf` found GC at about 17% of `lint`'s
samples. Each candidate below was re-timed without a profiler before it was
kept.

Retained changes:

1. `_variable_tree` finds calling-convention tokens with a word regex checked
   against the tree when a source has no `_asm`, instead of listing every leaf
   token (5,779 corpus sources and 20,000 generated ones agree byte for byte).
2. `recommend` resolves `cfg.metadata_dir` once per walk, and
   `bind_compiled_source` no longer evaluates it as an unused `getattr`
   default.
3. `metadata.storage._ancestor_identities` walks `str` paths: 9 µs against
   27 µs per call, 113k calls per `recommend`.
4. `metadata_comments` keeps its C-branch result per source text in the
   bounded per-thread memo (`c_parser.recall_source_value` /
   `store_source_value`); `recommend` binds each source about five times.
5. An include lookup stats each directory once and hands the stat to the
   directory index.
6. `_has_function_declarator` searches with a stack instead of a recursive
   generator: 25% less time on 339k corpus declarators.
7. The `resolved_path` memo holds as many entries as the source-text memo
   (8,192); at 2,048 a 5.5k-file tree evicted every entry before its next pass.
8. `address_comments_for_file` resolves through `resolved_path`.
9. The `find_extern_variables` walk reads `node.type` once per node: 17% less
   time in both modes, identical results on the corpus.
10. The CLI entry point raises the young-generation GC threshold from 2,000 to
    20,000 (`app.main._GC_YOUNG_THRESHOLD`). `lint` ran 2,482/225/17
    collections and now runs 140/11/1: 12% less CPU time and 1.7% fewer
    instructions, with the same output and peak RSS (1.13 GB). Disabling GC
    measured 12.5% less CPU time and 2.3% fewer instructions, so the threshold
    keeps most of the gain.

Rejected:

- tree-sitter Queries: a `(declaration (storage_class_specifier) @s) @d`
  query over the corpus cost 11.1 G instructions against 9.1 G for the Python
  walk, with the same 15,509 matches.
- Pruning walks by grammar: `node-types.json` merges aliased node variants, so
  84 of 125 named types may contain a `declaration` and no sound pruning set
  exists.
- Stack loops for `find_c_function_definitions` and
  `find_extern_function_names`, and reading `node.type` once in the former:
  no measurable change (2.47 s against 2.47 s).
- A `TreeCursor` walk: 18% faster than `node.children` on a bare traversal,
  too little for rewriting the walks.
- A 64 MiB parse memo: 1.9% fewer `recommend` instructions for 36 MB more
  peak RSS.
- Inline scalar checks in `clone_plain`: 15% faster on the 22 MB function
  store, a fraction of a second per command.
- Faster asm token grouping: only 218 corpus sources contain `_asm`, 0.13 s in
  total.
- Caching include resolution or `realpath` across lookups: either changes the
  reported header path under bind mounts or the race checks between parallel
  workers.

## Ten profiled hot-path rounds (2026-11-15)

Baseline `ec604a1f` (6.40.1), candidate `c4f90954`. Each workload ran 10 times
per side from one guild-rebrew snapshot (5,703 C files, 14.4 MB), with the same
interpreter and the source tree chosen by `PYTHONPATH`. The metric is retired
user-space instructions, which host load does not move:

```bash
PYTHONHASHSEED=0 PYTHONOPTIMIZE=0 NO_COLOR=1 COLUMNS=120 PYTHONPATH=<rebrew>/src \
  perf stat -x, -e instructions:u,task-clock -- \
  <rebrew>/.venv/bin/python -m rebrew.app.main status --json
```

Medians in billions of instructions. Spread is (max - min) / median over the 10
runs; every run of a workload printed the same stdout (sha256), on both sides.

| Workload | Before (billion instructions) | After (billion instructions) | Change | Spread before / after |
|---|---:|---:|---:|---:|
| `--version` | 2.53 | 2.01 | -20.7% | 0.06% / 0.19% |
| `status --json` | 483.71 | 56.37 | -88.3% | 0.29% / 1.64% |
| `todo --json` | 484.53 | 57.25 | -88.2% | 0.27% / 0.13% |
| `lint --json` | 262.73 | 243.98 | -7.1% | 0.02% / 0.09% |
| `data list --json` | 143.30 | 137.07 | -4.3% | 0.01% / 0.08% |
| `coverage catalog --json` | 628.66 | 193.62 | -69.2% | 0.04% / 0.02% |
| `source graph --format summary` | 249.72 | 228.05 | -8.7% | 0.03% / 0.02% |
| `orphans list --json` | 626.51 | 191.54 | -69.4% | 0.04% / 0.03% |
| `recommend --json` | 1,462.48 | 551.91 | -62.3% | 0.04% / 0.36% |
| total | 4,344.2 | 1,661.8 | -61.7% | |

The after side's `status` spread comes from its first run, which also compiled
the fresh worktree's bytecode (57.2 G; the other nine are 56.3-56.4 G).

Retained changes, in profile order:

1. `compiler.cache` lists each include directory once per (device, inode,
   mtime) and looks names up in a casefolded index, instead of a `scandir` and
   NFC fold per path component per lookup (the largest profiled cost in
   `status`, `todo`, `catalog`, `orphans` and `recommend`). A directory modified within 2 s
   of the lookup is not cached (racy-git rule).
2. `mask_preprocessor_comments` copies runs between significant bytes instead
   of one byte at a time.
3. The anchored-source cache holds 32 MiB instead of 8, so guild-rebrew's 3,094
   anchored files (9.8 MB) stay resident within one command.
4. `find_c_function_definitions` and `find_extern_variables` keep their
   results per parsed source, as the tree memo does.
5. `_variable_tree` reads line numbers from `node.start_point` instead of a
   per-byte newline index.
6. `find_variable_roles` and `_msvc_asm_token_groups` read `node.type` once per
   node, and the asm grouping returns before parsing a source without `_asm`.
7. Metadata loads copy plain TOML values with `utils.clone_plain` instead of
   `copy.deepcopy`.
8. `cli.add_global_options` builds the version/verbose/quiet options once.

Equivalence beyond the identical command output: the old and new
`mask_preprocessor_comments` agree on 5,786 corpus files and 20,000 random
strings; parse trees, extern scans (both modes), function definitions,
variable roles and asm spans agree on all 5,779 corpus sources; `--help` and
the CLI schema hash identically.

Rejected: raising the parse-tree memo cap to 64 MiB left the parse count at
9,855 against 9,859, because the extra parses are of distinct inputs.
Replacing the function-definition walk with a tree-sitter Query
(`(function_definition) @f`) cost 10.8 G instructions over the corpus against
5.8 G for the Python walk, since the query still visits every node.

## Ten CPU-time microbenchmarks (2026-10-29)

[Ten synthetic hotpath workloads](PERFORMANCE_TEN_HOTPATHS.md) exercise metadata,
source analysis, formats, matching and workflow analysis. The report includes
paired CPU medians, raw CPU/wall samples, cache states, correctness checks,
rejected changes and reproduction commands.

## Hot-path review follow-ups (6.7.0)

[The follow-up report](PERFORMANCE_6_7_0.md) covers the next 50 reviews and
the resulting correctness and performance changes.

## Independent hot-path load reviews (2026-10-28, 6.6.0)

[Fifty fresh reviews](PERFORMANCE_6_6_0.md) profile complete callable paths at
three load sizes or shapes, preserving raw CPU/wall samples and output checks.
Retained production patches remove repeated archive/symbol/identity searches,
layout regex setup and string scans. The report separates measurements from
instrumented profiles, records rejected candidates and small-load regressions,
and covers the cache freshness bugs exposed during refresh testing. The release
includes a supplemental archive of runnable experiments and raw evidence.

## Source and rename review (2026-10-28, 6.5.0)

The review traced CLI source discovery, metadata joins, global ownership,
rename planning, coverage/catalog reads, compiler cache identity, matching,
and integration readers. Expected load is a local reversing workspace with
thousands of source files and symbols. Native toolchain execution, remote
Ghidra/BinSync latency, cold storage, and all possible plugin implementations
were not benchmarked.

The retained changes remove repeated work:

- Ownership enrichment parses each map-selected source once per command.
  The cache dies with the command; the next call sees edited sources.
- Global definition/user association looks up actual file symbols instead of
  testing every global against every file. Target-local collisions retain the
  same declaration-site checks and output order.
- Address-anchor and forbidden-metadata discovery use a native Tree-sitter
  comment query. Strings remain opaque and function-body metadata comments
  remain excluded. Query cursors are per call and compiled queries per thread.
- Named-string inlining reuses external-source parses by complete content,
  including when another source changes during the scan. Comment/literal
  membership uses binary search over disjoint, sorted AST spans.
- Rename plans index canonical source identities once. Exact path matching,
  Windows separators, first-match behavior and the existing preview/freshness
  checks are preserved; indexes are local to a plan.

Measured on Python 3.15.1 with identical outputs in each paired comparison:

| Workload | Before | After | Measurement |
|---|---:|---:|---|
| Guild `data list --json`, ownership-cache change | 58.6 s | 21.9 s | Wall time, 3,758 globals |
| Anchor/comment discovery, fixed snapshot of 5,604 files | 6.334 s | 2.802 s | Wall time |
| Named inlining, 30 strings and 200 other-file functions | 16.83 ms | 2.85 ms | Median process CPU, 5 samples |
| Rename path lookup, 200 sources and 200 lookups | 70.32 ms | 0.717 ms | Median process CPU, index build included |

The first row isolates the ownership-cache change. Subsequent Guild source and
metadata edits prevented a comparable final command-wide timing. The rename
row measures path resolution within a plan, not the whole rename operation.
Synthetic fixtures are prepared outside the timed region, with one untimed
warmup. Benchmark controls and the named-inlining workload are reproducible:

```sh
uv run --frozen --managed-python --python 3.15.2 python -m tools.bench_source_scans named_string_reuse
uv run --frozen --managed-python --python 3.15.2 python -m tools.bench_source_scans include_scan
uv run --frozen --managed-python --python 3.15.2 python -m tools.bench_source_scans struct_scan
```

Two additional query conversions, for includes and struct discovery, increased
latency by about 1.6–1.7 times on their fixtures and were reverted. The include
and struct workloads remain controls. SIMD/NumPy and mmap were not added:
file reads accounted for 0.18 s in a 77 s profiled run, while anchor discovery
accounted for about 35 s. The retained query addresses Python AST traversal.
These profile timings include profiler overhead and are not command benchmarks.

Regression tests count ownership parses and rename identity conversions, check
updates between calls and during inlining, and preserve malformed-anchor,
comment/string, sibling-path, TU-local and cross-target cases.

## Metadata store resolution (2026-10-19)

The backend-neutral storage layer resolves a logical store per cached read,
so `metadata_store()` is on the same hot path as the document fingerprint.
The first version walked the project ancestors, re-read the config, rebuilt
the backend tuple and constructed a new store object on every call; a
whole-tree scan calls it once per source file.

Measured as process CPU time medians (Python 3.13.15, Ryzen 9 9950X, CPU 2)
on a project with `rebrew-project.toml`, 2,000 iterations:

| Path | Before | After |
|---|---:|---:|
| `metadata_store()` resolution | 39.5 ms | 9.6 ms |
| cached `load_metadata`, 4,000-row store | 34.7 ms | 21.1 ms |
| cached `load_metadata`, store in six fragments | 44.4 ms | 29.6 ms |

The after numbers beat the pre-storage-layer measurements in
"Metadata drop-in hot paths" (25.4 / 35.5 ms). The project root is memoized
per directory (misses are not cached, so a later config is still found),
built-in stores are cached per identity, a project with a config resolves the
selected store with one dict lookup keyed on the config's stat identity, and
callers that already resolved the path pass `resolved=True` to
`load_metadata_doc` so the read does not walk every component again. Plugin
backends are constructed fresh per call.

Gates: `test_store_resolution_caches_the_project_walk_and_instance` asserts
zero ancestor walks and one instance across repeated resolution;
`test_hot_load_does_not_resolve_an_already_resolved_path` asserts zero
`Path.resolve` calls on repeated cached reads. Both count calls, so they do
not move with scheduler load.

## CLI startup object graph (2026-10-19)

typer, click, rich and the registries are imported before the command runs and
stay live for the process. A command that allocates thousands of rows triggers
full collections that rescan that import graph. The umbrella entry point now
runs `gc.freeze()` once before dispatch, so the startup graph sits in the
permanent generation while everything allocated afterwards stays collectable
(watch and server modes still collect their own garbage). The freeze is not
preceded by `gc.collect()`: the collect scanned the whole import graph and cost
about 30 ms of CPU over the command, so unreachable import-time cycles are
retained once for the process lifetime, including watch and server modes. This
also retains any finalizable resources held only by those startup cycles until
process exit; it does not disable collection of later command allocations.

Measured as fresh-process CPU time (Python 3.13.15, Ryzen 9 9950X, CPU 2),
paired wrappers that differ only in the freeze call:

| Command | No freeze | Collect + freeze | Freeze only |
|---|---:|---:|---:|
| `status --json`, 5,000-function synthetic project | 0.863 s | 0.733 s | ~0.65 s |
| `--version` | 0.430 s | 0.349 s | 0.291 s |

The 5,000-row command is a synthetic project; no real project command was
measurable on this checkout.
`gc.get_freeze_count()` is the gate:
`test_startup_freeze_does_not_run_a_preliminary_collection` checks that no collect
is requested and freeze runs exactly once. `test_startup_freeze_is_one_shot`
asserts the first call moves tracked objects
to the permanent generation and a second call does not move more, so the
command's own allocations are not frozen alongside the import graph.

## Todo caller counts (2026-10-19)

`_caller_counts` reuses `.rebrew/extern-names.json`, but a warm scan used to
resolve every source path twice: once for the cache key and once inside
`rel_display_path` for the matched-file filter. A walked source path is
already real and absolute, so the key is its spelling and the display path is
a prefix slice; only a relative spelling or a shared-root file falls back to
the resolving helpers.

Measured as process CPU time medians (Python 3.13.15, Ryzen 9 9950X, CPU 2),
7,000 sources with one extern each, matched-file filter active, the tree walk
shared outside the timed call:

| Path | Before | After |
|---|---:|---:|
| warm `_caller_counts`, 7,000 files | 97.3 ms | 35.4 ms |

That is 2.75x on the warm caller-count path; including its own tree walk the
same workload measures 133.8 ms to 65.0 ms (2.06x). The recorded `todo`
sample below spent 0.183s in caller counts. Gate:
`test_warm_scan_does_not_resolve_absolute_paths` asserts zero `Path.resolve`
calls for a warm scan over an absolute `reversed_dir`; counts still identify
the same files because the walk yields one spelling per source.

## Compiled-source row binding (2026-10-19)

`compiled_source_annotations` builds one row per function for `status`. The
base containment and the display prefix depend only on the project paths, so
they are computed once per call instead of once per row. The original row
code ran `Path.is_relative_to` plus `rel_display_path` (`relative_to`/
`as_posix`) per function; a second pass replaced the remaining `Path`
construction with `os.path` string joins and `os.path.islink`, and
`validate_identity_file` no longer builds a parsed path for the common
no-`..` identity.

Measured as process CPU time medians, 5,000 rows under `src/`, project root as
the metadata base:

| Path | Original | After |
|---|---:|---:|
| `compiled_source_annotations`, 5,000 rows | 97.6 ms | 26.4 ms |

The two passes measured 97.6 to 61.9 ms, then 61.9 to 26.4 ms. The `status`
sample recorded below spent 0.118s in that build for 4,995 GOLDTL rows, so the
same shape should give back roughly 65ms there. Rows with a symlink, an
unresolved base, or a path outside `root` still go through
`bind_compiled_source`, which resolves and raises where the old code did; a
display prefix that would need normalization falls back to
`rel_display_path`. Gate: `test_plain_rows_do_not_walk_display_paths` asserts
zero `rel_display_path` calls for plain in-tree rows.

## Source-provenance validation (2026-12-07)

`validate_source_metadata`/`validate_source_files` ran `PurePosixPath(file).as_posix()`
per definition on every metadata load; the parsed-path build dominated the
cold `source_purposes` bench. Canonical identities now take a string-only
fast path (rare spellings keep the legacy parsed check and raises), and the
64-char hex digest check uses a frozenset superset test instead of a
per-character generator. The include walk (`compiler/cache.py`) folds each
component once per step instead of twice on a stale-index retry, and skips
the NFC pass for ASCII names (already NFC, so the key is unchanged).

Measured as process CPU (`tools/bench_hotpaths.py`, medians):

| Path | Before | After |
|---|---:|---:|
| `source_purposes`, 200 definitions (cold) | 214 ms | 79 ms |

## Metadata drop-in hot paths (2026-10-19)

Drop-in fragments are read on every cached metadata load and rewritten by every
locked edit, so both paths cost what the number of fragments makes them cost.
Measured as process CPU time medians (Python 3.13.15, Ryzen 9 9950X, CPU 2).

A 4,000-row functions store, one store versus six fragments:

| Path | Before | After |
|---|---:|---:|
| fingerprint, 2,000 calls, one file | 7.54 ms | 5.43 ms |
| fingerprint, 2,000 calls, six fragments | 61.36 ms | 19.72 ms |
| cached `load_metadata`, 2,000 calls, one file | 27.33 ms | 25.42 ms |
| cached `load_metadata`, 2,000 calls, six fragments | 77.18 ms | 35.50 ms |
| one `update_field` edit, six fragments | 4,346 ms | 2,560 ms |
| one `update_field` edit, one file | 1,552 ms | 1,370 ms |

`metadata_fingerprint` walks the drop-in directory itself with `os.scandir`
and stats each file once. It used to go through `metadata_paths`, which
stats the main file and stats every fragment to answer `is_file`, then stats
all of them again. The write path no longer parses the whole collection a
second time to re-check duplicates (the caller already loaded and validated
it), and it deep-copies and renders only the members the edit touches. A
single-file store takes the unchanged direct-write fast path.

The remaining cost against a single-file store is one directory check per
cached read, because a new or removed fragment has to be visible without a
restart. Cached `load_metadata` on one file measured 11.2 µs per call before
drop-in support and 12.7 µs after; a 100-file binding scan measures
about 4-7% slower for the same reason. Paying it per read is the price of
live discovery; a project with six fragments now pays 17.8 µs per scan
instead of 38.6 µs.

Gates, not thresholds: `test_fingerprint_stats_each_input_once` asserts one
`Path.stat` for the main file and one `os.scandir` for the directory
regardless of fragment count, and
`test_edit_parses_and_dumps_only_the_owning_fragment` asserts six fragment
loads (three in the caller's load, three in the write) and two `tomlkit.dumps`
renders for an edit that changes one record. Both counts are independent of
scheduler load.

## Status, todo, and verify preparation (2026-10-18)

Measured with process CPU time (`getrusage`) on the guild-rebrew tree, one
sample each, scheduler wait excluded.

| Command | Before | After, warm store |
|---|---:|---:|
| `status` server.dll | 2.722s | 0.445s |
| `status` Europa1400Gold_TL.exe | 3.346s | 1.150s |
| `todo` server.dll | 4.173s | 1.474s |
| verify preparation, server.dll | 9.951s | 1.452s |

The function store is an 11MB TOML. The first load in a process still parses
it. Later processes read the parsed rows from `.rebrew/metadata-doc/` when
the store's fingerprint matches, and a changed store parses again. The gate
is `TestParsedDocumentCache.test_second_load_does_not_parse_again`: one
`tomllib` load, then zero, then one more after the text changes.

Verify preparation was spending 7.278s inside `build_name_to_va`, reparsing
sources whose addresses the stores already name. That call now skips the C
parse for those files. An address that is only in the source is still parsed.
The gate is `test_stored_address_is_not_parsed_again`.

A second pass stores the two results that were still re-done in every
process. `rebrew todo` writes `.rebrew/extern-names.json`, keyed by file
stamp. A source that does not contain `extern` is stored empty, with no parse.
A byte-matched caller is ignored after that lookup, so the count for a
matched file stays the same. Verify preparation writes
`.rebrew/name-map-cover.json` for files the stores already name, and a
later process stats those files. The source and header list is one
directory walk. On guild-rebrew, one warm sample moved
server `todo` from 1.474s to 0.914s, of which caller counts were 0.183s
(251 functions, 0 actions), and server verify preparation from 1.452s to
1.019s, with 10 source reads. The gates are the extern-parser call count,
the source-read count, and the one-walk source list.

A later sample on the same tree, still process CPU:

| Command | Warm sample |
|---|---:|
| `status` Europa1400Gold_TL.exe | 0.825s (4,995/4,996 covered) |
| `todo` server.dll | 0.611s (251 functions, 0 actions) |
| verify preparation, server.dll | 0.954s (316 entries, 10 source reads) |

Compiled-source rows for a plain relative path use that path directly.
A symlink, or a directory that does not resolve to itself, still resolves.
On GOLDTL that row build was 0.333s and is 0.118s in the status sample.
The verify cache writes `.rebrew/verify_cache.json` after a TOML parse;
the next process loads that document (0.045s for three status reads, where
the TOML parse alone had been 0.164s). `rebrew todo` walks the source tree
once and hands that list to the inventory and the caller count. `rebrew data`
records types and use sites in `scan_globals`. A warm scan replays those
facts from `.rebrew/data-scan-roles.json` when the source stamp, the store
fingerprint, and the target identity match, and parses again when the
source changes. The reloc name map still uses its own name cover and does
not read that role cache. The separate annotation walk skips function-prototype parses; one sample of
that walk was 3.339s and returned 664 rows. The new gates are the symlink
rejection, the verify-cache parse count, and the prototype call count.

`rebrew status` keeps one delete-safe PE layout entry per binary path under
the user cache directory (`$XDG_CACHE_HOME/rebrew/pe-layout/`, usually
`~/.cache/rebrew/pe-layout/`). It uses the same atomic sidecar writes as
the repository's other derived caches. An entry holds LIEF's section and
data-directory layouts, architecture, image base, and code bounds. The
loader checks the entry checksum, the binary's full SHA-256, the LIEF
distribution version, the Rebrew release version, the source of the PE
extractor (`formats/binary_loader.py` and `formats/binary_model.py`), and the
format hint.
If any check fails, LIEF parses the bytes used to calculate the hash.
A hit lets `rebrew status` reuse those facts across processes without
loading LIEF. The cache contains only layout facts, so binary data reads
still go through the target file.

## Metadata-backed inventories (2026-10-18)

Status/todo and verification preparation use stored function identities without
reading or parsing registered C files and library headers. Declaration consumers
keep the full source reader; source-only files still use it. Verification also
reads declarations when a missing stored symbol requires calling-convention
recovery, and cache admission still validates source and header fingerprints.

`tests/test_source_scan_hotpaths.py` gates one function-store load and zero AST
calls for both one-file and 32-file registered inventories, including a dangling
address anchor and library headers. It also checks exact paths, target filtering,
source-only fallback and the default declaration reader. Guild's 7,246-source
tree retains 25 source-only fallbacks: profiled status calls finish with no load
error, reporting 251/251 covered for SERVER and 4,995/4,996 for GOLDTL. These are
inventory checks, not new byte-comparison verdicts.

Existing fingerprint memos already avoid body rereads and include-closure walks.
New counted tests cover unchanged calls, source/header touch and content edits,
and library-override changes. An immediate paired sample of 32 real Guild sources
with includes performed 151 body reads and 32 closure walks cold, then zero of
either warm, with equal fingerprints. A separate unsnapshotted 7,246-file pass
performed one source reread and one closure walk warm; that pass does not prove
that the whole tree stayed unchanged. No additional fingerprint cache was added.

## Twenty additional hot-path rounds (2026-10-14)

Profiled the actual timed callbacks in the eighteen-workload runner, then measured
another twenty candidates in before/after/after/before order on CPU 0. Each
process records nine warmed CPU/wall samples; setup, output hashing and profiling
stay outside the timed region. Fifteen changes remain and five were rejected.
Raw profiles, reports, edge probes and candidate patches were kept only in the
gitignored `docs/benchmarks/2026-10-14-twenty-rounds/` directory, so they are not
in shared history and no later reader can open the tried code; the table below
is the record, and the ratios must be re-measured to reopen any rejection.

These are individual experiment ratios, before subsequent combined checks:

| Round | Workload | Before / candidate CPU | Decision |
|---|---|---:|---|
| 1 | `flags_segments` | 2.06× | Retained |
| 2 | `flags_empty_flush` | 1.46× | Retained |
| 3 | `flags_strip` | 1.01× | Rejected |
| 4 | `verify_fields` | 1.60× | Retained |
| 5 | `verify_vars` | 2.48× | Rejected |
| 6 | `module_keys` | 1.10× | Rejected |
| 7 | `ascii_int` | 1.49× | Retained |
| 8 | `decimal_int` | 1.00× | Rejected |
| 9 | `integer_suffix` | 1.18× | Retained |
| 10 | `grid_cells` | 1.05× | Retained |
| 11 | `status_groups` | 1.64× | Retained |
| 12 | `status_singletons` | 1.27× | Retained |
| 13 | `binding_get` | 2.00× | Retained |
| 14 | `prototype_body` | 2.18× | Retained |
| 15 | `binding_copy` | 0.99× | Retained |
| 16 | `percent_clamp` | 1.31× | Retained |
| 17 | `comment_text` | 4.35× | Retained |
| 18 | `span_clipping` | 1.45× | Retained |
| 19 | `include_specs` | 286.06× | Retained |
| 20 | `metadata_resolve` | 2.94× | Rejected |

The rejected variants either changed results (quote stripping, schema-wide
`vars()` serialization, metadata path caching), or added complexity without a
useful measured gain (target-key caching and decimal-only specialization).
The path-cache probe reads 16 after an ancestor retarget where the correct new
metadata says 32; the original resolver and its regression test read 32.

Retained changes preserve unknown flag anchors and last-wins groups, declared
cache fields and subclass shapes, binding aliases and subclass lookups, ASCII
integer validation, quoted braces, escaped comments, status priority and
non-finite percentages. The field-name cache retains one base schema; subclass
fields remain independently inspected. Binding copies avoid truth testing
arbitrary objects. Coverage cells use exact integer ceilings above 2**53.

The combined workloads preserve all twenty output hashes. Final verify-cache
reconstruction measured 1.66×; binding lookups 2.06×; printable comment handling
4.46×. Prototype trimming measured 1.91×. The no-directive scan's large ratio
(about 293×) applies to inputs with no `#`, not compiler throughput. Unchanged
controls varied substantially, so small timing ratios remain informational.
Clipping's individual CPU gain did not persist in the combined run; it remains
because median traced peak temporary memory fell from 622,752 to 330,064 bytes
(47%) and each input bound is computed once. Deep-copy timing is neutral; its
retained change fixes an unintended truth-value test and preserves copy semantics.

Regression tests in `tests/test_hotpath_work.py` enforce empty-group work budgets,
base-schema discovery, strict literals, preserved binding behavior, clipping
work/ownership, exact large ceilings, and metadata retargeting. Generated
experiments remain local; reusable benchmark tools and these tests stay tracked.

Validation: 11,792 full-suite tests passed with 36 skips; the final binding-focused
checks passed 53 tests. Full mypy, lint, cycle and layering checks passed. The
maintained verify-cache workload measured 1.20× in the paired eighteen-workload
check; other command-level gains are not established by these microbenchmarks.

## Ten additional source-scan rounds (2026-10-14)

Committed the preceding work at `81a9ecbf`, then ran ten additional, interleaved
CPU-time experiments. Nine changes remain; lazy prototype-line splitting was
reverted. Raw measurements, candidate patches and the round ledger were kept
only under gitignored `docs/benchmarks/`, so they are not in shared history;
re-measure to reopen any rejection. Reusable benchmark runners and
deterministic regression tests stay in the repository.

The largest targeted changes are 9.81× for large variable inventories, 4.23× for
warmed parse-cache lookups, and 2.45× for dense data-anchor binding. Other changes
reduce signature, comment, assembly-token and callback-name work. Declaration
text decoding drops from 14,700 calls to 400 with neutral CPU timing. These are
workload-specific ratios; unchanged controls vary and no wall-clock timing
threshold enters the tests (the ``MIN_VERDICT_SHIFT`` floor in
``tools/bench_hotpaths.py`` refuses sub-5% verdicts on either clock).

The paired 18-workload check reports about 1.14–1.15× for the large binding tree
and annotation parsing. Guild's same 100-file scan retains its binding digest and
uses 13.3% fewer profiled calls; CPU time remains essentially flat. Deterministic
regression budgets check exact source-cache reuse/eviction, named-only traversal,
linear data lookups, declaration decoding, and preserved source coordinates.

## Metadata scan measurements (2026-10-14)

The runner now reports warmed **process CPU time**, wall time, all samples,
Python/platform information, and source revision/diff fingerprints. Fixture
creation, imports, and warmup stay outside the timed calls. Native library
thread pools are fixed to one. Historical wall-time constants are removed;
comparisons consume a saved report from the same benchmark harness instead.
CPU decides a comparison's direction; a wall-time regression outside both
wall spreads vetoes it, because CPU time excludes waits (a sleep or lock
regression must not read as a CPU speedup). `--json` emits one JSON
document without a preceding terminal table.

```sh
mkdir -p docs/benchmarks
uv run --frozen --managed-python --python 3.15.2 python tools/bench_hotpaths.py --output docs/benchmarks/before.json
# Change the implementation, keeping benchmark workloads unchanged.
# A ``regression`` verdict exits 1; ``inconclusive`` (shift inside either
# side's sample spread, or at/under the 5% verdict floor) and ``speedup``
# exit 0. CPU time decides the
# direction, but a wall-time regression (shift outside both wall spreads)
# vetoes a CPU speedup or flat verdict: CPU time excludes waits, so a
# sleep/lock regression otherwise read as faster. A wall speedup never
# upgrades a verdict, and unverifiable wall figures fail a would-be
# speedup closed to ``inconclusive``.
uv run --frozen --managed-python --python 3.15.2 python tools/bench_hotpaths.py --compare docs/benchmarks/before.json --output docs/benchmarks/after.json
```

A ``--compare`` verdict is only as trustworthy as its baseline protocol.
The two processes above run at different times, not interleaved rounds,
so drift between them (thermals, a neighbour on the host, a filesystem
cache flush) reads as a code change. Before crediting a verdict: take an
A/A pair (the same build as both sides — the unchanged tree saved then
compared against itself, or saved twice back to back) and confirm the
shift claimed exceeds that spread; a shift inside either side's sample
spread already reads ``inconclusive`` by construction, and an A/A run
shows whether the spread rule itself is swamped by drift. For a claim
that merges, interleave the two builds (baseline/candidate/candidate/
baseline processes, medians over both) rather than trusting one saved
report timed once. ``--compare`` itself refuses a baseline whose runner
fingerprint, build mode, clock, native-thread count, child-CPU
accounting, hash randomization, platform, interpreter, workload set, or
pinned output differs — and refuses outright where child CPU cannot be
counted, since a self-only clock cannot verdict off-process work.
Comparisons are canonical under ``PYTHONHASHSEED=0``: iteration order is
part of the timed work.

Eighteen workloads cover metadata loading, address binding, source-purpose
reads, source-tree scans, catalog/status aggregation, verify and compile-cache
hits, registry construction, binary similarity, structural diffing, GA scoring,
and mutation application. The three metadata modules were compared against their
v3.0.0 versions, holding other source files fixed. The paired measurements below
interleave baseline/optimized/optimized/baseline processes on CPU 0; medians
combine both runs' samples. Full-suite reports retain every workload, including
unchanged controls, without attributing their timing variation to these changes.

| Workload | Before CPU / batch | After CPU / batch | Speedup |
|---|---:|---:|---:|
| `source_purposes` | 497.427 ms | 0.979 ms | 507.92× |
| `bindings_small` | 22.743 ms | 15.501 ms | 1.47× |
| `bindings_large` | 49.220 ms | 16.423 ms | 3.00× |
| `bindings_metadata_only` | 40.654 ms | 8.801 ms | 4.62× |
| `parse_tree` | 37.199 ms | 32.972 ms | 1.13× |

Binding batches scan 100 files with 200 or 2,000 data rows; metadata-only
uses the large inventory without address comments. The parse-tree batch binds
1,000 functions in one file. Source-purpose batches perform 100 reads of a
200-definition, 20-purpose document.

A read-only scan of Guild's 100 largest C files (1,611,774 bytes)
measured 0.788 → 0.311 CPU seconds
(2.53×), with identical serialized binding hashes.
Profiled work counts dropped from
1,777,712 to 889,812 function calls. Source reads fell from 190 to 100,
whole-data-map loads from 100 to zero, and signature inventories from 213 to 113.
These work counts remain comparable under scheduler load.

Three changes account for the targeted reductions:

- Bindings reuse the source text already read and extract prototypes once;
  unmatched function anchors share one function lookup map.
- Data anchors use indexed single-entry lookups instead of copying every
  unrelated data row for every source file.
- Source-purpose and assembly views share an immutable, bounded cache keyed by
  resolved path, modification and change times, size and inode. Comment
  validation prunes function bodies whose comments it already ignores.

CPU time excludes descheduling and blocked I/O, **not** CPU-frequency changes,
shared-cache pressure, memory bandwidth or thermal effects. In a controlled
same-CPU competitor experiment, wall time changed by
125.8% while CPU time changed by
14.1%. Unchanged controls still vary, so timing ratios are
informational rather than machine-independent CI thresholds. The load-independent
regression gates are operation budgets in `tests/test_metadata_hotpaths.py`:
one source read, no full data-map copy, one shared function map, no traversal
into ignored function bodies, and one document parse across unchanged source
metadata views. Tests also check atomic-edit invalidation, deletion, malformed
replacement rejection, and unchanged preview prototypes.

The following historical measurements predate the current CPU-time runner;
re-measure them on the current workload rather than comparing their absolute
wall times across machines.

## GA mutation history

The chained mutation rate rose from 30% to 35% after the operator set
expanded to 128. On 2026-08-08, the GA removed overlapping operators that
weighted the same transforms more than once. The general add and multiply
commutations replaced `mut_commute_simple_add` and `mut_commute_simple_mul`.
`mut_extract_complex_args` covered `mut_extract_args_to_temps`. The existing
`mut_split_and_condition` and `mut_merge_nested_ifs` covered
`mut_split_cmp_chain`, `mut_merge_cmp_chain`, and `mut_flatten_nested_if`.

## GA scoring hot loop (`score_candidate`)

Profiled on 512-byte functions with 40 reloc offsets (5000 iterations):

| Component | Share of per-call time | Verdict |
|---|---|---|
| capstone disassembly | ≈ 40 % | C library; not vectorizable. The target side is pre-computed once per function (`precompute_target` → `_pre_norm_target`/`_pre_target_mnems`); per-candidate cost is dominated by the unavoidable candidate disassembly. |
| `difflib.SequenceMatcher` | ≈ 27 % | Scoring weights are calibrated to it; swapping it changes behavior. |
| numpy byte compare / prologue / reloc mask | ≈ 30 % | Already vectorized. A numpy fancy-indexing prototype for `normalize_with_reloc_offsets` measured *slower* (0.7×) than the slice-assignment loop: do not "vectorize" it. |

### Fast paths (added, behavior-identical)

Two shortcuts skip work without approximating, both produce exactly the
scores the full computation would:

1. **Identical bytes** (`target_bytes == candidate_bytes`): every metric is
   zero except the prologue bonus, so the candidate disassembly and the numpy
   compares are skipped entirely.  Hits often in converged GA populations,
   where many members are byte-identical copies.
2. **Mnemonic-equality** (`target_mnems == cand_mnems`): the GA's common case
   is candidates that differ from the target only in immediates/reloc slots
   (`mov eax, 0x10` vs `mov eax, 0x20`; same mnemonics).  SequenceMatcher on
   equal lists emits exactly one `equal` opcode covering everything, so the
   shortcut skips difflib's O(n) setup.

**Measured:** 5000 mixed candidates (40 % identical, 30 % mnemonic-equal,
30 % arbitrary mutations) on a 512-byte function with 40 relocs:

- before: **0.669 s**
- after: **0.380 s**; **1.76× faster** wall-clock on the scoring loop.

The `_pre_*` contract is locked by `TestPrecomputedTarget` in
`tests/test_scoring.py`; the fast paths are covered by
`TestScoreFastPaths` (exact zero metrics, mnemonic-equality reference check,
and a differing-mnemonics case that must still be penalized).

## Aligned climb scoring

`rebrew match climb --objective aligned` counts instruction pairs with
difflib's matching blocks and `autojunk` off. The stdlib index walk reads
every copy of a repeated opcode from every copy on the other side, which is
quadratic on a stream of `mov`. The climb matcher returns those same blocks.
A length-2-or-longer region is a rolling-hash search checked against the
tokens; a region with no adjacent pair is one forward scan. The gate is the
token-position counter on the 2200-instruction pair-vs-hunk case
(`TestScoreAligned.test_more_pairs_win_regardless_of_hunk_count`), which has
to stay under one quadratic pass. That count does not move with scheduler load.

## Surface reads and recompile retries

`surface_at_ref` in `tools/public_surface.py` lists the tree and reads every blob
in one `git cat-file --batch`, avoiding one `git show` process per module.
`public_surface` parses each module once and reuses that tree for constant
substitution. Substitution walks signatures, bases, and literal values, not
function bodies. The gates are `TestSurfaceWork.test_ref_is_one_cat_file_batch`
(two git commands), `TestSurfaceWork.test_each_module_is_parsed_once_and_bodies_are_released`, and
`TestSurfaceWork.test_substitution_ignores_function_body_size` (the same
name-visit count for a 1-statement body and a 400-statement body).

`test_failed_artifact_download_never_re_posts_the_compile` injects the
recompile client's `sleep` seam and asserts the backoff delays. One delay is
recorded per retried attempt. The test does not wait on the clock, so the
retry count does not move with scheduler load.

The packaging pointer scan reads every module and parses only those whose
text contains `docs/`. Docstrings are dropped in that same walk. The gate is
`TestUserFacingDocPointers.test_pointer_scan_skips_files_that_do_not_name_docs`:
one `ast.parse` for a file that names a doc, and zero for a file that does not.
That count does not move with scheduler load.

`test_self_jump_chain_segments_one_block_per_jump` bounds the self-jump
segmenter with process CPU time (`getrusage`), and
`test_enumerate_ne_functions_sweep_is_bounded` bounds the NE sweep with the
bytes fed to the disassembler. Neither gate reads the wall clock.

Import and class scans of the package walk statements
(`tests/stmt_walk.py`), not every expression. A 400-term arithmetic
expression has the same statement count as a 2-term one
(`test_expression_size_does_not_change_the_statement_count`). Provenance
tags, sandbox prefixes, exception classes, and the dependency import set
are parsed once per path and reused. A second call records no further
`ast.parse`. Those counts do not move with scheduler load.

## What was measured and rejected

- **Fancy-indexing reloc normalization**: 0.7× slower; kept the slice loop.
- **Original `SequenceMatcher` replacement**: rejected because it changed
  calibrated scoring. The later [LCS benchmark](#twenty-command-and-workload-profiling-rounds-2026-11-30)
  preserved the shipped LCS result.
- **Lazy CLI domain mounting (original baseline)**: `app.builtins` activated every domain at
  import so the umbrella can mount its groups, which imports every command
  module: 13 `activate()` calls measured ~0.17 s of a fresh `status` process
  (about 26%). The 0.29 s `--version` still imports the whole command surface.
  Deferring it needs a custom click group (Typer converts every registered
  sub-Typer before it parses arguments), which is a composition-layer change
  rather than a local edit and stayed outside that experiment. The later
  [CLI startup change](#cli-startup-mounts-one-command-2026-11-23) deferred
  mounting to the invoked command.

## GA bottleneck: compilation, not scoring

Measured on smygb (512-byte function, real MSVC6 toolchain):

- one compile + byte-compare (`rebrew test`): **≈ 585 ms**
- one `score_candidate` call (reloc path, precomputed target): **≈ 0.36 ms**
  (`tools/bench_hotpaths.py`, "GA candidate scoring" row)

Scoring is ~1600× cheaper than a compile, so the GA's wall-clock is
dominated by Wine/compiler subprocesses (which the compile cache
mitigates), not by the numpy/capstone scoring path. Future perf work on
the GA should target compile throughput (cache hit rate, parallel
compiles), not `score_candidate`.

## Dashboard first paint (`bootstrap` / `/api/functions`)

The SQLite reader measurements below predate the live coverage view. The
dashboard now serves an immutable in-memory snapshot and uses zero
per-request SQLite connections.

The earlier SQLite reader opened four connections for `bootstrap()` and two
for `/api/functions` and `/api/summary`. The intermediate fix shared one
connection per request. The current snapshot reader opens zero.

The SQLite connection-sharing benchmark measured 50 warmed calls on 500
synthetic functions (CPU time, `getrusage`).

| Path | before connects | after connects | CPU / 50 |
|---|---|---|---|
| `bootstrap()` | 4 | 1 | 0.047 s → 0.036 s |
| `/api/functions` | 2 | 1 | 0.050 s → 0.044 s |
| `/api/summary` | 2 | 1 | 0.008 s → 0.004 s |

`_files_display` takes the `files` tuple the reader already decoded (a JSON
string per row cost 55 % of `/api/functions` CPU on 500 rows). Row counting is
skipped when the first page is already short; a later short page (offset past
the end) still pays for it.

Measured 100 warmed `/api/functions` calls on 500 synthetic functions
(CPU time, `getrusage` / `cProfile`):

| | calls | CPU / 100 | `json.loads` |
|---|---|---|---|
| after connect reuse | 660 920 | 0.185 s | 50 000 |
| after files/COUNT skip | 361 001 | 0.067 s | 0 |

The later payload and wire measurements cover the live dashboard.

`/api/functions` emits compact arrays under `cols` instead of per-row
dicts. 500-row JSON 58 915 → 31 978 bytes (0.54×). `json.dumps` CPU / 200:
0.033 s → 0.020 s. Gate: `TestHostValidation.test_functions_omit_unused_kind`.

`/api/globals` and `/api/history` use the same compact-array shape. 100-row
globals JSON 8053 → 4597 bytes (0.57×); gzip-5 872 → 821. Gate:
`test_functions_omit_unused_kind` (cols lists).

`/api/sections` moved to it too, on the 14-column rows. 2000-section JSON
346 091 → 88 229 bytes (0.25×); the size now comes from a join on the
`(target, name)` primary key instead of a second query plus a lookup dict.
Gates: `test_sections`, `test_api_sections_includes_count_total`.

Wire encoding: responses negotiate `zstd`, then `br`, then `gzip` from
`Accept-Encoding` (q-values; zstd wins ties). Browsers that lack zstd (Safari)
list `br` universally, so they no longer fall back to gzip: the entry flight
measures 9908 bytes br-11 against 11395 gzip-9. HTML shell and `/app.js` are
compressed lazily on first use and cached at all three codecs. Measured
500-row functions JSON: gzip-5 4728 → zstd-5 2912 bytes. Gates:
`TestEncodingNegotiation`, `test_handler_serves_precompressed_static`.

Shell HTML (zstd-19): 3564 bytes on the wire (was ~8.2 KB with inlined JS;
br-11: 2952).
`/app.js` is served without its comments, leading indentation, or
punctuation-adjacent spaces (a string-aware squeeze; regex literals and
string contents pass through unchanged, and the newline after a line
ending in `;`, `{` or `,` goes with them), and the
shell's inline stylesheet is squeezed to one line (dead space around
`;,{}>` removed, quoted strings and descendant combinators kept; they stay
readable in source; the bun harness runs the commented copy). The served
body markup likewise drops the template's inter-tag line breaks (only
whitespace between `>` and the next `<`, never inside text). At this
checkpoint, both entry assets totaled 11090 bytes zstd / 9908 br / 11395 gzip (the Sections/Globals/History loaders, their panel shells, table skeletons, Globals/History search handlers, their hint/empty/show-more CSS rules, the status meanings and the legend's open-contents rules ride a lazy `/views.js` chunk, 4135 bytes zstd / 3625 br, fetched on first intent only: a lazy-tab hover (`pointerover` per tab, not the tablist's `pointerenter`, which never re-fires between tabs), touch press (`pointerdown`), or focus, opening the Status reference, switching views, or a hash that names a lazy view (its import starts alongside the summary fetch, not after it), which imports with a visible Retry on failure; a Functions-only visit downloads nothing beyond the entry flight and the preloaded bootstrap; excluded from the entry total), inside
the RFC 6928
14600-byte initial window less a 500-byte-per-response header reserve
(`_ENTRY_WIRE_BUDGET_BYTES`, 13600), so the loading chrome paints before
`/app.js` finishes. Gate:
`test_entry_assets_fit_initial_congestion_window`.

Gzip size also depends on the host's zlib version. These byte counts are a
measurement checkpoint; tests enforce the 13600-byte budget on every host.

At the current checkpoint, gzip uses 11395 of 13600 budgeted body
bytes, leaving 2205
(zstd has 2510, br has 3692). With the measured response headers (641 shell, 673 `/app.js`, each including the `Server-Timing` line)
the two entry responses total 12709 bytes, 1891 under the 14600-byte window,
the preloaded bootstrap rides past it, as below. Any shell or client growth
has to come out of that remaining space, so trim copy before adding an asset.
`test_cold_flight_fits_the_window_against_measured_headers` is the check that
counts the real header block, so it is the one to read when the fixed-reserve
proxy is at its edge.

Every 200 answers `Server-Timing: route;dur=<ms>`, so the browser's
Network panel separates the query from the transfer and a slow route shows up
before the access log does. The entry assets carry it too (~25 B each,
charged to the measured cold flight below): a near-constant route time that
stops being near-constant is exactly the cold-flight regression the budget
alone would not attribute. Gate: `TestServerTiming`.

The September 28 response-framing comparison measured two per-response changes. `send_response` is overridden
to send the status line, `Date` and `X-Request-Id` only, dropping the stdlib
`Server: BaseHTTP/0.6 Python/<patch>` banner: measured header blocks 592 → 555
(shell) and 624 → 587 (`/app.js`), 13324 bytes for
the two responses with bodies instead of 13797. `disable_nagle_algorithm`
is set because headers and body leave as two writes on an unbuffered socket,
so Nagle would hold the body's first segment until the header block is
acknowledged. Gates: `TestResponseFraming`.

`<link rel="preload" href="/api/bootstrap" as="fetch"
crossorigin fetchpriority="high">` plus `/app.js` script preload lets
bootstrap overlap the deferred client download. The client `fetch()` keeps
the default `same-origin` credentials, the mode `crossorigin` (anonymous)
preloads with; any other mode misses the preload and fetches bootstrap twice. Gate: `test_index_html_bootstraps_in_one_round_trip`.

The boot guard is inline in the shell and runs on `DOMContentLoaded`, which
every deferred client precedes, so a client that never set
`globalThis.__rebrewBooted` (aborted transfer, parse error) leaves a message
and a reload prompt instead of a permanent "Loading coverage…". It was a
deferred `/boot-guard.js` asset, which cost a third request, ~640 bytes of
header reserve, and 245 gzip bytes for 424 raw ones: inline it compresses
with the shell it rides in, and the cold flight drops to two responses. The
policy still allows no inline script it has not hashed: `script-src 'self'`
plus that one script's `sha256`, never `'unsafe-inline'`. Gates:
`test_boot_guard_is_inline_and_runs_after_the_client`,
`test_boot_guard_rides_the_precompressed_shell`.

Repeat loads: the shell links `/app.js?v=<content hash>` and
`/favicon.svg?v=<content hash>`, both served
`private, max-age=31536000, immutable` (the 324 B mark and the 644 B
`/og.svg?v=<content hash>` card ride the same precompressed serving:
188 B br / 226 B zstd / 232 B gzip and 252 B br / 306 B zstd / 307 B gzip;
gate the favicon/og cases in
`test_handler_serves_precompressed_static`), and the mark is served from
that route instead of being requested as an implicit
`/favicon.ico` (a no-store 404). A warm reload is two requests
(shell 304, bootstrap 200): the client and the mark are answered from
the browser's own cache and are not requested at all. Gates:
`test_handler_caches_only_hashed_client_urls_immutable`,
`test_index_html_links_the_served_favicon`, `test_favicon_route_serves_the_theme_mark`,
`test_favicon_hash_matches_the_served_bytes`.

The mark moved out of the shell for the cold flight, not for the request count.
A percent-encoded data URI is 443 raw bytes of near-incompressible payload
inside the one document that has to fit RFC 6928's initial window, and it cost
178 gzip bytes of the shell; linked, it is fetched off the critical path (a tab
icon is not first paint). Hashing the linked URL cost 16 gzip bytes of the
shell and buys the whole icon request back on every load after the first. The
linked-favicon checkpoint recorded 12188 zstd / 12806 gzip against the 13600 B budget, so
gzip has 794 B of room. One shell-trimming idea is a negative result worth
recording: deduplicating near-identical JavaScript *raised* the compressed
size by 340 B although it removed 262 raw ones, because the copies were
what gzip matched.

First page default is 100 rows (Show more still 500). On 2000 synthetic
functions, `/api/functions` CPU / 100: 500 rows 0.059 s / 32 KB → 100 rows
0.026 s / 6 KB. The bootstrap pages at its own smaller first page
(`_BOOTSTRAP_FUNCTION_LIMIT`, 40): it is preloaded onto the same cold
connection as the shell and `/app.js`, which already spend most of the entry
window before any data is counted. 40 rows measure 711 zstd / 776 gzip against
1083 / 1305 for the full 100-row page, and 60 fewer rows of `innerHTML` before
the page is interactive. Show more continues from `loadedCount` against the
payload's real `total`, so nothing stops being reachable. The preloaded body
has its own ceiling (`_BOOTSTRAP_WIRE_BUDGET_BYTES`, 1024) because no part of
the cold flight is left to absorb a growing first page. Gates:
`test_bootstrap_stays_inside_its_wire_budget`,
`test_bootstrap_paginates_past_its_first_page`.

The initial render inserts through the same 50-row slices as Show more
(`appendRows`), so the first paint lands after one slice instead of the
whole 100-row join; each slice re-reads the caller's stale probe, so a
superseded first load stops instead of landing rows beside its replacement.
Table virtualization and cross-request pooling were not measured.

Show-more appends insert in 50-row slices with a frame between them
(`appendRows`, Functions/Globals/History share it; each slice re-reads the
caller's seq/abort probe, so a superseded append stops instead of landing
rows in the reset table, and counts advance only for slices inserted).
Measured in Chromium (390 px, 4x CPU throttle, 40-row first paint then one
500-row append, longtask observer): the single-task insert ran 148-155 ms;
50-row slices ran no long task over 50 ms in either run (one 50 ms task in
the pair), painted the first new rows at 47-83 ms against 42-92 ms, and
finished at 393-415 ms against 211-262 ms. The split trades total time for
responsiveness: the click's feedback and scrolling stay live while the
append completes. Gates: the dashboard JS harness scripts (bun/node stub
DOM, microtask fallback when `requestAnimationFrame` is absent). The
initial-window budget does not count the preloaded bootstrap among the
entry assets. The measured-header replay left 1106 B, more than
the bootstrap’s 776 B body at that checkpoint.

`/app.js` pays for the row render too, not only the download. `esc()` looked
up its five entities in a fresh object literal on every matched character, so
a 5000-row page allocated one per escaped cell; the table and the regex now
sit at module scope (1.1x over 35000 cells, bun). Two dead paths went with it
to stay inside the window: the object shape `historyRowHtml` still accepted
(`/api/history` answers positional arrays under `cols` and has for some time),
and the sections page's empty `tip`/`tipCapped` (it is unpaged, so the branch
that reads them is unreachable). The shell lost `-webkit-overflow-scrolling:
touch`, which only ever affected iOS Safari 12 and older while the same
stylesheet already requires Safari 15.4 for `content-visibility`; the report
page carries the same dead declaration and it is gone there too. Gate:
`test_entry_assets_fit_initial_congestion_window` is what forces the trade.

Dashboard shell gzip is 3837 bytes (the inline guard included) and
`/app.js` gzip is 7765 bytes at this measurement checkpoint (full-line comments stripped from the served copy; the source the harness runs still has them). Fixed
`mtime=0` makes those bytes a function of the content, so a restart does
not serve a different body under the same ETag. Gate:
`test_handler_serves_precompressed_static`.

## Report pages (`rebrew coverage report`)

The report is a static site (opened from disk or hosted), so the entry HTML
is the critical path. Index and strings were already paged at 250 rows.
Imports and import stubs use that budget. A Mermaid source over 32 KB
(32768 bytes) moves to `callgraph.mmd`; `graph.html` keeps the opening lines.

Measured on synthetic payloads (raw HTML / gzip-9, `mtime=0`):

| Page | before | entry page after |
|---|---|---|
| 2000 imports | 187344 / 12352 | 28614 / 3593 (8 pages) |
| 900-node call graph | 119060 / 16025 | 8026 / 2585 (`callgraph.mmd` is 101956 bytes, gzip 13064) |

`graph.html` inlines a trimmed stylesheet (2,339 B raw / 856 B gzip, against
the full 5,352 / 1,724): its body has no table, card, legend, pager, `h3`,
note, or `code` element, so those rules never match there and are dropped
for that page only; the plain-table, note-only, and index-continuation
variants likewise drop the `h3` (and, on continuation pages, `.note`) rules
their bodies never match. Every other page keeps the full stylesheet.

A rebuild deletes owned pages and `.gz`/`.zst` sidecars it did not write,
so a static server cannot keep serving the previous body under the same
name. Gates: `TestReportPayloadShape`.

The mark is a linked `favicon.svg` beside the pages, not a data URI in every
head: 370 bytes of `rel=icon` markup become 57, and the 324-byte icon is
fetched once for the site and cached after that, the same trade the
dashboard shell makes with its own `/favicon.svg` route. Every page also
ships its `.gz`/`.zst` sidecars, so a static server that prefers them serves
the pages precompressed (the dashboard serves its copy of the mark and the
`/og.svg` card from precompressed blobs too; see its repeat-loads note above).

## Idempotency

`tools/check_idempotency.py` runs 16 commands twice in its read-only phase,
comparing exit codes and parsed JSON after recursively removing
`timestamp` keys. JSON formatting and object-key order do not affect the
comparison; non-JSON output is compared verbatim. This check does not establish
raw byte identity or cover invocations outside that list. See [CI.md](CI.md).

The same tool runs each of its 26 mutating commands (`source register`,
`source document-unmatched`, `build link-stubs`, both `skeleton` forms, `coverage export`, `coverage import-history`, `export symbols`,
`build cmake-toolchain`, `source fix`, `export context`, both `blocker set` forms, both
`library set` forms, `coverage report`, the four `data` forms: `header`,
`set --type`, `set --section`, `annotate`, plus `blocker clear`, and the five `cfg` forms that write
`rebrew-project.toml`: `set`, `target set-compiler`, `module add`, `module set-cflags`,
`target add`) twice against their own
fresh fixture project and
content-digests the tree after each run, excluding the `.rebrew` runtime cache.
A command that appends an
address anchor, a stub or a metadata row on every execution fails the gate.
A first run that changes nothing also fails it: exiting 0 twice over an
unchanged tree is what a mutating command looks like once it has stopped
mutating, and the digest compares alone cannot tell that from safety.
