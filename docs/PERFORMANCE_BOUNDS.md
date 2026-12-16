# Limits on binary comparison and linkage work

These bounds cover specific operations in [binary comparison](../src/rebrew/binary/gate.py)
and [contract audits](../src/rebrew/source/contracts.py). CPU cycles and
total resident memory also depend on the interpreter, allocator, caches,
OS and hardware. The bounds imply no universal optimum for those costs.

## Locating the first different byte

Assume ordinary immutable byte strings. Equal inputs return immediately.
After a failed equality check, let d be the first mismatch, or the shorter
length when one input is a prefix. For equal lengths n there are N = n
possible answers. For unequal lengths n and m there are N = min(n, m) + 1.
Every answer is possible even with the lengths fixed.

Start with d in [lo, hi] = [0, N − 1]. At each step with k candidates,
compare the next floor(k/2) bytes beginning at lo. Everything below lo
is already equal. A match discards the lower half including its last
byte. A mismatch retains exactly that half. Both updates preserve d
and leave at most ceil(k/2) candidates. One candidate ends the search.

- **Worst-case probes.** The search takes at most ceil(log₂ N) binary
  answers. A decision tree of depth h has at most 2ʰ leaves, so any
  algorithm restricted to yes/no answers after the initial check needs
  at least that many probes in the worst case. This proves optimal
  worst-case probe count in that model. It says nothing about the cost
  of a probe or algorithms that return a mismatch index directly.
- **Bytes requested.** Zero for k = 1. Inductively the sum of prefix
  lengths is at most floor(k/2) + ceil(k/2) − 1 = k − 1. This excludes
  the initial equality check. Failed probes can overlap. Neither this
  sum nor the probe count measures physical memory traffic.
- **Payload storage.** Each prefix is a read-only view into the original
  bytes. The algorithm creates no byte-string slices. CPython can consume
  the contiguous buffer directly. A constant number of live descriptors
  and indices still costs memory.

[Probe tests](../tests/test_binary_gate.py) exercise every offset for
N = 1 through 65 and 127 through 129, for equal lengths and either
length ordering. They check buffer identity, total requested length and
the exact maximum number of probes. A separate property test uses a
linear scan as the oracle.

## Declaration groups and linkage

For M declarations with G distinct grouping keys, evaluating the old
`setdefault(key, [])` constructed M empty lists. The new default factory
runs on precisely the G misses because no group is removed. The difference
is M − G list constructions. This counts temporary objects, not distinct
allocator calls or bytes simultaneously resident.

Only a group containing a static claim can have nonempty scope. In a
mixed group let s be the number of static claims and e the remaining
claims. The old predicate compared each nonstatic claim with the first
static file and the minimum static offset. Those two quantities are
invariant over the group, even when they come from different claims.
Computing each once preserves the predicate and finding order.

When all e claims follow the static declarations in the same file,
the old predicate read s × e static offsets and e nonstatic offsets.
The new predicate reads s + e offsets. A conflict can short-circuit
the nonstatic scan. All-static groups skip offset comparisons. The
linkage decision is O(s + e) time with O(1) extra words beyond the
group. Other phases, including reporting and sorting, have separate costs.

[Offset tests](../tests/test_source_contracts.py) count reads through
the public audit. With s = e = 128 the baseline read 16,512 offsets,
the candidate 256. With s = e = 1 both read two.

## Measurements

[Recorded samples](PERFORMANCE_BOUNDS.json) compare `259aba3a7` with
the binary change in `b5cf4cec1` and the audit change in `49a953290`.
Each size used one worker per version, one untimed warm-up for CPU,
nine timed calls and a separate traced-heap call. The first wall time
is recorded separately. At maximum size, a separate instrumented run
records process CPU time between Python call and return events. These
profiles include tracing overhead. No hardware-cycle counts were available.

| Workload | Median CPU ms before → after | Change | Ratio | Peak traced bytes before → after |
| --- | ---: | ---: | ---: | ---: |
| 100 MB, last byte differs | 37.20 → 26.60 | −10.60 ms (−28.5%) | 1.40× | 131,322 → 744 |
| 10 bytes, last byte differs | 0.014 → 0.017 | +0.003 ms (+19.7%) | 0.84× | 164 → 552 |
| 10,000 linkage declarations | 2,186 → 557 | −1,629 ms (−74.5%) | 3.92× | 18,522,720 → 18,481,056 |
| 100,000 shared declarations | 505 → 663 | +158 ms (+31.3%) | 0.76× | 27,180,128 → 27,184,032 |

Only the first row cleared the repository timing spread rule. Its
CPU range was 33.01–41.54 vs 23.52–34.93 ms. Peak RSS was similar
(310,688 vs 310,772 KiB) because the benchmark also builds the images.
View overhead can cost more than tiny slices. A separate 11-pair repeat
of 10,000 calls on 10-byte images took 19.13 vs 18.08 ms median CPU
per batch with a late mismatch, also inconclusive.

Linkage CPU ranged from 1,872–3,344 vs 505–1,111 ms. Profiling moved
the largest self cost from the nested minimum generator to prototype
type extraction. The exact offset count for 5,000 claims of each kind
fell from 25,005,000 to 10,000. Accept the change for the work bound.
The shared-header control has no mixed linkage group. Its CPU range
was 478–735 vs 456–1,360 ms. At 100 and 1,000 declarations, repeats
in 11 fresh pairs of workers gave medians of 9.97 vs 10.42 ms and
20.06 vs 19.78 ms across worker medians. Both were inconclusive.

On [Guild at 78d1f688](https://github.com/maci0/guild-rebrew/tree/78d1f688aceec2e9f0a6aafbd6c84bb1a5ce4871),
`Europa1400Gold_TL.exe` had 4,183,827 sites and 11,511 groups,
eliminating 4,172,316 temporary lists. The five reports below matched
the prior contract study's full SHA-256 digests, byte counts and exit 1
(findings). Source audits ran with a 6 GiB address space limit and no
original game images. Another 192 generated typedef and name-selection
cases matched the immediate baseline.

| Target | Output bytes | SHA-256 prefix |
| --- | ---: | --- |
| server.dll | 11,387,010 | `96f3b7f6ba69` |
| server_de.dll | 10,703,119 | `566890c60c30` |
| Europa1400Gold_TL.exe | 1,912,513,288 | `c6c5ea0bd5d8` |
| Europa1400Gold.exe | 1,419,265,937 | `02bee5e4b046` |
| GildeGold_TL.exe | 1,734,939,335 | `2fd7e7b8042e` |

A separate cumulative 100 billion byte check returned every expected
offset. One run per version took 32.43 vs 14.34 CPU seconds with the
same peak RSS of 43,876 KiB. This verifies repeated use of a buffer
pair. A single run cannot establish a repeatable speedup.

## Reproduction

Use the frozen standard Python 3.15.2 environment on Linux. Archive the
old sources and run the current benchmark driver with an available CPU
for each invocation. The archive is only used for imports. All numbers
are measurements at the tested sizes. Blank chart cells are untested.

```sh
mkdir -p build
base=$(mktemp -d)
git archive 259aba3a7 src | tar -xC "$base"
taskset -c 3 .venv/bin/python tools/bench_scaling.py --base "$base" \
  --revision 259aba3a7 --cases early late >build/bounds-drift.json
taskset -c 2 .venv/bin/python tools/bench_scaling.py --base "$base" \
  --revision 259aba3a7 --cases linkage contracts >build/bounds-audit.json
.venv/bin/python tools/plot_scaling.py docs/PERFORMANCE_BOUNDS.json build/performance-bounds.html
make test-one T='tests/test_binary_gate.py tests/test_source_contracts.py tests/test_bench_scaling.py' FLAGS=-q
```

For the cumulative check, construct `a = b"0" * 10_000_000` and
`b = a[:-1] + b"1"` once per worker. Warm up once and compare the
same pair 10,000 times, counting results with a mismatch at 9,999,999.
For Guild use the [same scratch directory and digest procedure](PERFORMANCE_ACTIONS.md#type-contract-audits)
for both builds. To reproduce the list count, record `len(sites)` and
`len(groups)` immediately after grouping in a separate untimed run.
