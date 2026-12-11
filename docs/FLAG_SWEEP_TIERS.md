# Flag-Sweep Tiers

`rebrew match flags` (and `rebrew match batch --algorithm flags`) compiles a
function across the configured profile's flag grid and reports the best
variant. The MSVC6 grid below is tiered by coverage against runtime; its two
largest tiers are sampled.

`MSVC_SWEEP_TIERS` (`src/rebrew/flag_data.py`) maps each tier name to
`MSVC6_FLAGS` axis IDs. An axis is a `FlagSet` (one listed flag or none: N
flags give N + 1 choices) or a `Checkbox` (on/off); combinations multiply.

## Tier Reference

| Tier | Axes¹ | Combinations¹ | Typical runtime | When to use |
|------|------|-------------|-----------------|-------------|
| `quick` | 3 | 192 | < 1 min | First attempt on a new STUB; rules out most /O and /G variants fast |
| `targeted` | 5 | 1,152 | 1–3 min | Default for `rebrew match flags`; adds /Oy and /Op |
| `normal` | 6 | 5,376 | 3–10 min | Follow-up when `targeted` is close but not EXACT; replaces /Oy and /Op with runtime-library and inlining axes |
| `thorough` | 10 | 258,048 | hours | Use when `normal` still leaves a near-match; adds struct alignment (`/Zp*`), stack checking (`/Gs`), exception handling (`/GX`) and runtime checks (`/GZ`) |
| `full` | 13 | 6,193,152 | hours | Last resort; sweeps every known axis; adds /TP and /GR |

¹ Counts are for the MSVC6 flag set (`MSVC6_FLAGS`). `MSVC_SWEEP_TIERS` lists
six ids for `normal` and ten for `thorough`; the extra id, `msvc_fp`
(`/fp:*`), exists only in `COMMON_MSVC_FLAGS`, so it contributes no choice
under MSVC6 but multiplies the 7.x counts (21,504 and 1,032,192).

`thorough` and `full` are too large to materialize (~400 MB):
`generate_flag_combinations` stride-samples the product stream to a
100,000-combination memory bound (51,610 and 95,280 respectively; the stride is
bumped until coprime to every axis length so no flag value is dropped). The
columns above are full product counts, not what compiles; runtimes are sized
from the sampled count.

## Axes per Tier

### `quick`
Highest-impact code-generation knobs.

| Axis ID | Flag options |
|---------|-------------|
| `msvc_opt_level` | `/Od` `/O1` `/O2` `/Os` `/Ot` `/Og` `/Ox` |
| `msvc_codegen` | `/GB` `/G3` `/G4` `/G5` `/G6` |
| `msvc_callconv` | `/Gd` `/Gr` `/Gz` |

### `targeted`
Adds frame-pointer and floating-point consistency toggles to `quick`.

| Axis ID | Flag options |
|---------|-------------|
| `msvc_opt_level` | (same as quick) |
| `msvc_codegen` | (same as quick) |
| `msvc_callconv` | (same as quick) |
| `msvc_fpo` | `/Oy` `/Oy-` |
| `msvc_fp_consistency` | `/Op` (checkbox) |

### `normal`
Replaces `msvc_fpo`/`msvc_fp_consistency` with runtime-library and inlining
axes; try after `targeted` when those might affect the match. Under MSVC6
`msvc_fp` resolves to nothing (note ¹); it is listed because 7.x profiles sweep
it.

| Axis ID | Flag options |
|---------|-------------|
| `msvc_opt_level` | (same as quick) |
| `msvc_codegen` | (same as quick) |
| `msvc_fp` | `/fp:precise` `/fp:strict` `/fp:fast` (7.x only; no MSVC6 axis) |
| `msvc_rtlib` | `/ML` `/MT` `/MD` `/MLd` `/MTd` `/MDd` |
| `msvc_inline` | `/Ob0` `/Ob1` `/Ob2` |
| `msvc_callconv` | (same as quick) |

### `thorough`
Adds struct alignment, C++ exception handling, stack checking, and runtime
debug checks to `normal` (including `msvc_fp`).

| Axis ID | Flag options |
|---------|-------------|
| `msvc_opt_level` | (same as quick) |
| `msvc_codegen` | (same as quick) |
| `msvc_fp` | (same as normal; 7.x only) |
| `msvc_rtlib` | (same as normal) |
| `msvc_inline` | (same as normal) |
| `msvc_callconv` | (same as quick) |
| `msvc_alignment` | `/Zp1` `/Zp2` `/Zp4` `/Zp8` `/Zp16` |
| `msvc_use_ehsc` | `/GX` (checkbox) |
| `msvc_disable_stack_checking` | `/Gs` (checkbox) |
| `msvc_runtime_debug_checks` | `/GZ` (checkbox) |

### `full`
All 13 MSVC6 axes: adds C++ mode (`/TP`), RTTI (`/GR`), and the `targeted`
floating-point axes (`msvc_fpo`, `msvc_fp_consistency`). Actual run size:
[sampling limits](#tier-reference).

| Axis ID | Flag options |
|---------|-------------|
| `msvc_opt_level` | (same as quick) |
| `msvc_codegen` | (same as quick) |
| `msvc_rtlib` | (same as normal) |
| `msvc_inline` | (same as normal) |
| `msvc_alignment` | (same as thorough) |
| `msvc_callconv` | (same as quick) |
| `msvc_source_language` | `/TP` |
| `msvc_use_rtti` | `/GR` (checkbox) |
| `msvc_use_ehsc` | `/GX` (checkbox) |
| `msvc_disable_stack_checking` | `/Gs` (checkbox) |
| `msvc_runtime_debug_checks` | `/GZ` (checkbox) |
| `msvc_fpo` | `/Oy` `/Oy-` |
| `msvc_fp_consistency` | `/Op` (checkbox) |

## CLI Usage

```bash
# Default tier (targeted, 1,152 combinations)
rebrew match flags src/game_dll/my_func.c

# Explicit tier
rebrew match flags src/game_dll/my_func.c --tier quick
rebrew match flags src/game_dll/my_func.c --tier targeted
rebrew match flags src/game_dll/my_func.c --tier thorough
rebrew match flags src/game_dll/my_func.c --tier full

# Sweep eligible NEAR_MATCHING functions and save flags after a validated match
rebrew match batch --improve --fix-cflags --algorithm flags
```

Command options: [flag reference](CLI.md#rebrew-match-flags). Choosing a flag
sweep versus a source search:
[matching workflow](../src/rebrew/agent-skills/rebrew-matching/SKILL.md).

## Non-MSVC6 sweep grids

Single-profile sweeps select axes and tiers for the configured profile.
`MSVC_SWEEP_TIERS` is shared with the 7.x-and-later set (`COMMON_MSVC_FLAGS`),
where `normal` and `thorough` also resolve `msvc_fp` (`/fp:*`), an id absent
from `MSVC6_FLAGS`. The toolchain sweep (`rebrew match toolchains --flags`)
enumerates image-backed **MSVC** toolchains (`--toolchains` /
`--exclude-toolchains` filter by profile name or version prefix, for example
`msvc-6.0,6.0,win16`).

### MSVC 1.52 (16-bit)

`rebrew match flags src/game/my_func.c --tier targeted` in a `msvc-1.52`
project sweeps 16-bit CL flags (`/Od /O1 /O2 /Ox` opt, `/AS /AM /AC /AL`
**memory models**, `/G2 /G3` codegen, `/Aw /Au` far-data, `/Gs`/`/Za`
toggles): quick=25, targeted=75, normal=450, thorough=900 combinations. The
memory-model axis is essential: 16-bit Windows games are typically far-code
(`/AM` medium: `retf` + `lcall`/`ljmp` patch slots); see
[OMF_NOTES.md](OMF_NOTES.md). Compiled objects are 16-bit OMF, decoded by the
built-in `omf16` parser (objconv crashes on them); 16-bit NE targets score like
PE ones. Verified end-to-end on the skifree16 NE target: 75 combos compile
through the DOSBox image and produce structural-similarity reports.

### Watcom / Borland (CLI sweep)

`flag_data.py` also carries Open Watcom (`-os/-ot/-ol/-ox` optimization,
`-3..-6` codegen, `-zp` packing, `-mf`/`-fpc` toggles) and Borland Turbo C++
3.1 / bcc32 (`-O1/-O2/-Od`, `-K`, `-Z`) grids, reachable from the CLI:
`matcher/compiler.py` registers `WATCOM_SWEEP_TIERS` and `BORLAND_SWEEP_TIERS`
per profile (plus `GCC_SWEEP_TIERS` for GCC/MinGW/Clang and
`MSVC152_SWEEP_TIERS` for `msvc-1.52`). `flag_sweep` refuses a posix-style
profile only when it has no tier-map entry; a packaged posix profile declaring
no flag sets still fails loudly instead of sweeping the GCC fallback.
