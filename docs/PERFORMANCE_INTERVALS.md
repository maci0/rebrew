# Nested coverage, inventory merges and embedded data

[Raw samples and profiles](PERFORMANCE_INTERVALS.json) compare `93383deab`
with `601cc376e` for the grid, `2bc8a1f4c` for inventory repair,
`cd3b2ba88` for status and `246fb28d2` for verified extent previews.

## Measured cost at 1,000 items

| Workload | Median CPU, ms (before → after) | CPU saved | Speedup | Peak traced heap, bytes (before → after) |
| --- | ---: | ---: | ---: | ---: |
| Nested sections and labels | 273.565 → 43.239 | 84.2% | 6.33× | 3,316,755 → 3,349,003 |
| Merge preview | 61.820 → 6.628 | 89.3% | 9.33× | 1,473,355 → 1,502,803 |
| Replay preview | 126.358 → 3.617 | 97.1% | 34.94× | 917,605 → 1,310,341 |
| Embedded items | 574.331 → 6.913 | 98.8% | 83.08× | 138,841,503 → 1,450,088 |
| Embedded items with matching link | 1,455.541 → 8.467 | 99.4% | 171.91× | 138,978,119 → 1,449,864 |
| Verified extent preview | 108.786 → 13.341 | 87.7% | 8.15× | 1,685,882 → 1,685,272 |
| Preview without verification | 124.257 → 4.461 | 96.4% | 27.85× | 602,772 → 1,529,272 |

These synthetic inputs concentrate work on overlapping ranges. Replay
uses 392,736 extra peak bytes for a temporary receipt index. Small cases
can pay for setup without benefiting from reuse. The sparse grid control
at one million bytes was inconclusive (30.29 → 32.63 ms). Nine further
pairs of fresh workers, five warm calls each, gave 39.58 → 32.12 ms
across worker medians, also inconclusive. Full cells now skip a redundant
minimum. Emitting the cells still dominates this control.

The missing-verification case reached the heap measurement while the
new metadata file was still inside the two-second freshness window.
A line trace located the peak at metadata loading, before enumeration.
After waiting 2.1 seconds following setup and warming three times,
the median of seven traced peaks was 605,348 → 605,428 bytes. The
supplement records live and peak bytes in that order, with and without
the delay. The main table retains the original fresh-file cost.

## Inputs with at least 100 billion former operations

The old counts below follow from the fixture dimensions. Only the new
implementation ran at these sizes. Each row gives the median of three
warm process CPU times and the process high-water mark including setup.
No run allocated 100 billion independent records.

| Actual input | Former work | CPU seconds | Peak RSS, KiB |
| --- | ---: | ---: | ---: |
| 200,000 functions, 500,000 sections and 500,000 labels | 100,000,000,000 inspections per table | 17.814 | 1,647,348 |
| 447,215 adjacent merges | 100,000,404,505 history entries validated | 6.764 | 724,716 |
| Replay of the same chain | 100,000,851,720 history entries searched | 3.494 | 530,288 |
| 200,000 embedded items over 500,000 claims | 100,000,200,000 remainders | 2.935 | 844,112 |
| Same, with matching link | 100,000,200,000 remainders | 3.128 | 843,732 |
| 200,000 verified previews after 500,000 starts | 100,000,000,000 predecessor visits | 5.777 | 1,995,632 |
| Same, without verification | 100,000,000,000 predecessor visits | 1.980 | 1,105,068 |

### Work bounds

- **Grid.** Each lookup formerly walked past every expired inner span to
  reach its outer owner. In start and priority order, a new span hides
  every previous active span ending no later than it. The survivors
  become visible again in reverse order of insertion. Each of N spans
  pushes once and pops at most once, giving at most 2N − 1 starts for
  N positive spans. After sorting, indexing takes linear work and space.
  One binary search finds the last start, then an end check detects gaps.
  File offsets still use the original start. Building the result and
  decoding labels now cost more than either individual lookup.
- **Inventory.** Removing a live adjacent tail changes only its head's
  successor. Untouched heads still use binary search in the original
  sorted addresses. Updated heads point past the removed tail. Each
  head validates its private history once, then appends valid events.
  Replays index numeric tail addresses once per queried head. Unique
  requested pairs prevent a later retry of a newly appended pair.
  For M tails in one chain, the old scans took M(M−1)/2 validations
  or M(M+1)/2 replay probes. History work is now linear in entries
  and requests with expected constant-time set membership. Preparing
  rows, checking input and producing receipts remain necessary.
- **Extent previews.** Queries are sorted. A prefix maximum decides
  whether any earlier start covers the query, so unchanged and stale
  rows need no enumeration. For valid evidence, consider new starts
  once and retain only containers still covering the query. Expired
  starts can never return. Each survivor emits an update. The prefix
  maximum just before the new end also gives the furthest overhang.
  After sorting, N starts and Q queries need O(N + Q log(N+1) + K)
  interval work for K output updates and retirements, plus binary
  extraction and hashing. Overlapping tails can still repeat byte reads.
- **Status.** Subtracting claims distributes over union. Each fixture
  item spans all C isolated claims and therefore had C+1 pieces.
  Subtracting from their union yields only C+1 pieces overall. Each
  of N items contributes at most two additional cuts. Membership is
  constant inside each resulting part, so a differing part disqualifies
  precisely the items containing its start. Binary search finds the
  first such start per item. Intersecting the union of qualifying items
  with the pieces counts each reproduced byte once. This takes linear
  auxiliary space, O((N+C) log(N+C)) interval work and at most one
  comparison per unclaimed byte. Without a link, comparison is skipped.

## Verification and reproduction

Five [Guild](https://github.com/maci0/guild-rebrew/tree/78d1f688aceec2e9f0a6aafbd6c84bb1a5ce4871)
status payloads and five coverage exports (10,412,085 bytes) matched
byte for byte. The original images were unavailable. Image-dependent
measurements used synthetic fixtures. Another 300 randomized merge
sequences agreed on previews, saved evidence, receipts and retries.
Both versions agreed with independent byte sets on 250 randomized
overlap, claim and mismatch cases. A further 300 randomized inventory
previews produced identical ordered reports, including stale and missing
records.

Linux x86-64, AMD EPYC 7763, four CPU quota, standard Python 3.15.2.
The paired harness alternates version order by size on one CPU, fixes
the hash seed and records first-call wall time, nine warm samples,
peak RSS, a separate traced heap call and Python call/return CPU profiles
at the largest paired sizes. The charts show ranges, sample counts and
profile differences. Hardware counters and kernel tracing were unavailable.
The bounds concern specific operations. They do not prove CPU or RAM
optimality. Unmeasured sizes remain blank.

From a frozen development environment, choose available CPU numbers.

```bash
mkdir -p build
base=$(mktemp -d)
git archive 93383deab src | tar -xC "$base"
taskset -c 3 .venv/bin/python tools/bench_scaling.py --base "$base" \
  --revision 93383deab --cases nested grid merge replay embedded linked preview stale >build/intervals.json
.venv/bin/python tools/plot_scaling.py docs/PERFORMANCE_INTERVALS.json build/performance-intervals.html
make test-one T='tests/test_status.py tests/test_bench_scaling.py tests/test_hotpath_work.py tests/test_inventory_repair.py tests/test_catalog_grid.py tests/test_catalog_sparse.py tests/test_property_parsers.py tests/test_guild_tooling.py' FLAGS=-q
```

Run each large case in a fresh process. The JSON supplement keeps
warm-up zero separately from timed samples one through three.

```bash
for case in nested merge replay embedded linked preview stale; do
  PYTHONPATH=.:tests taskset -c 2 .venv/bin/python - "$case" <<'PY'
import gc, resource, sys, tempfile, time
from pathlib import Path
from tools import bench_scaling as bench

case = sys.argv[1]
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    if case == "nested":
        run, check = bench.nested_grid_workload(200_000, root, count=500_000)
    elif case in ("preview", "stale"):
        run, check = bench.preview_workload(200_000, root, retained=500_000, verified=case == "preview")
    elif case in ("merge", "replay"):
        run, check = bench.workload(case, 447_215, root)
    else:
        run, check = bench.embedded_workload(200_000, root, claims=500_000, linked=case == "linked")
    for sample in range(4):
        gc.collect()
        wall = time.perf_counter_ns()
        cpu = time.process_time_ns()
        value = run()
        elapsed = time.process_time_ns() - cpu, time.perf_counter_ns() - wall
        check(value)
        print(case, sample, *elapsed, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        del value
PY
done
```
