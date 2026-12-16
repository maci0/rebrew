# Sparse byte coverage and inventory retirement

[Measurements and profiles](PERFORMANCE_SPARSE.json) compare `d0d3cc07f`
with the changes through `9815f33f3`. Operations with 100 billion
logical bytes, compared bytes and possible input pairs have different costs.

## What ran at 100 billion

| Input | Actual work | Median CPU | Peak RSS |
| --- | --- | ---: | ---: |
| 100 billion logical initialized bytes | Union of 632,458 sparse spans | 114.71 ms | 161,664 KiB |
| 100 billion logical BSS bytes | 316,229 entries and their gaps | 1,767 ms | 381,036 KiB |
| 100 billion cumulative compared bytes | Reuse equal 128 KiB buffers plus a tail | 2,761 ms | 24,496 KiB |
| 100 billion possible intersections | 500,000 symbols and 200,000 file ranges | 199 ms | 154,944 KiB |
| 100 billion former scan steps | 500,000 retained rows and 200,000 retirements | 3,021 ms | 578,940 KiB |

The last two are candidate-only checks. In the first, every symbol
intersects every range. Their unions intersect in 999,999 of 1,199,999
file bytes. In the second, one owner spans all starts. Each retirement
would visit all 500,000 retained starts in the old loop. The preview
returned every receipt in order without rewriting the file. No run
allocated 100 billion rows or executed the old quadratic loops at that size.

## Paired runs

| Input | Median CPU ms before → after | Change | Ratio | Peak traced bytes before → after |
| --- | ---: | ---: | ---: | ---: |
| Initialized data, 100 billion bytes | 237.12 → 114.71 | −122.41 ms (−51.6%) | 2.07× | 38,583,639 → 20,872,158 |
| BSS, 100 billion bytes | 1,582 → 1,767 | +185 ms (+11.7%) | 0.90× | 68,476,728 → 65,946,568 |
| 1,000 symbols × 1,000 file ranges | 465.97 → 0.52 | −465.45 ms (−99.9%) | 894× | 129,521,352 → 8,096 |
| 1,000 retained × 1,000 retired | 336.93 → 7.16 | −329.77 ms (−97.9%) | 47.1× | 1,519,051 → 1,478,995 |

The initialized, overlap and retirement rows cleared the repository
timing spread rule. The last two deliberately exercise adverse inputs.
The BSS timing was inconclusive. Seven new pairs, three warm calls each,
gave 1,462 vs 1,430 ms across worker medians, also inconclusive. Accept
the BSS change for the eliminated list allocation. At ten retirements
the first run flagged a wall-time regression. Eleven fresh pairs gave
0.686 vs 0.630 ms median wall time, inconclusive. The equal-buffer
control measured 3,072 vs 2,761 ms. Its code was unchanged.

### Why the work decreases

- **Initialized bytes.** After sorting starts and accumulating maximum
  ends, each positive gap is the next start minus the previous maximum
  end. Signed comparisons clamp overlaps to zero. Unsigned subtraction
  in the private starts buffer is exact modulo 2⁶⁴ because the sum of
  disjoint gaps cannot exceed the enclosing width of 2⁶⁴ − 1. The old
  per-gap Python conversion disappears. Sorting and loading the input
  still cost time.
- **BSS.** Iterate the sorted entries without copying the tail. Subtract
  every positive interior gap from the clipped envelope, including holes
  smaller than the reporting threshold. Once the frontier reaches the
  section end, all later entries lie within it. They remain in the report.
- **Intersections.** Intersection distributes over union. Merge each
  input first. For disjoint runs on each side, the earlier-ending run
  cannot intersect another run on the other side. Advance both on ties.
  The sweep takes at most S + R − 1 steps for nonempty merged inputs of
  lengths S and R. The verified bucket subtracts its intersection with
  the higher-priority claims, avoiding a final union sort.
- **Retirements.** Search for the first prefix maximum end strictly
  greater than the retired address. That row raised the maximum and is
  the earliest possible owner. If it starts too late, all successors do
  too. For M retained rows each query takes at most `M.bit_length()`
  comparisons after indexing. Sorted queries visit owners monotonically,
  so each affected history is validated once before appending to the
  freshly decoded document. Publication still rechecks both inputs.

## Verification and reproduction

Five [Guild](https://github.com/maci0/guild-rebrew/tree/78d1f688aceec2e9f0a6aafbd6c84bb1a5ce4871)
`status --json --target NAME` outputs matched the baseline byte for byte.
On disposable copies of the five inventories, retiring every nineteenth
row starting at index one gave the same previews, receipts and saved
JSON. The same check passed 300 generated cases. Original game images
were absent. Retirement used the repository PE fixture for the loader,
with no resizing or merging. The workload tests bookkeeping only.

Linux x86-64, AMD EPYC 7763, four CPU quota, standard Python 3.15.2 and
NumPy 2.5.5. Workers ran on one CPU with hash seed zero, alternating
version order by size. The harness records first-call wall time, nine
warm CPU and wall samples, process peak RSS, a separate traced-heap
call and Python call/return CPU profiles at the largest paired size.
Profile overhead is excluded from timings. The extra large-pair checks
exclude setup, validation and one warm-up. Intersection used nine
samples (172–226 ms), retirement three (2,651–3,041 ms).
Timing measures process CPU. Hardware cycles remain unmeasured.

Run from the frozen checkout with an available CPU. The archive supplies
the baseline imports for the current harness.

```sh
mkdir -p build
base=$(mktemp -d)
git archive d0d3cc07f src | tar -xC "$base"
taskset -c 3 .venv/bin/python tools/bench_scaling.py --base "$base" \
  --revision d0d3cc07f --cases data bss hot retire overlap >build/sparse.json
.venv/bin/python tools/plot_scaling.py docs/PERFORMANCE_SPARSE.json build/performance-sparse.html
```

To repeat the large-pair checks on the candidate, run the following
with the same interpreter from the checkout root.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from rebrew.status.collect import data_byte_coverage
from tools.bench_scaling import retirement_workload

spans = [(i, i + 1_000_000) for i in range(500_000)]
ranges = [(500_000 + i, 1_500_000 + i) for i in reversed(range(200_000))]
assert data_byte_coverage(spans, ranges) == (999_999, 1_199_999)
with TemporaryDirectory() as directory:
    run, validate = retirement_workload(200_000, Path(directory), retained=500_000)
    validate(run())
```
