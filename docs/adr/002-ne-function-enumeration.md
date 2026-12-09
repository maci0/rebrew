# ADR-002: NE function enumeration: Borland markers vs MSVC-style segments

- **Status**: Accepted
- **Date**: 2026-08

## Context

`enumerate_ne_functions` linear-sweeps NE code segments for 16-bit
prologs (`push bp` / `enter`) and walks to the next `ret`/`retf`. The
original code hard-coded two Borland assumptions:

1. Every segment starts with a `[index\x00][name-string]` prefix.
2. Every function opens with `push bp` or `enter`.

Both fail for MSVC 16-bit NE binaries (e.g. the original 1991
SkiFree): segments start directly with code, and the entry function opens
`push ds / pop ax / nop / inc bp / push bp / mov bp, sp`. The misaligned sweep cut the segment entry function and produced
233 garbage functions on ski16.exe.

## Decision

- Detect the Borland marker **conditionally** (`has_borland_marker`):
  skip the 2-byte marker + name string only when
  `data[off] == segment_index and data[off+1] == 0`. `probe_is_code`
  takes the segment index for this check.
- Markerless (MSVC-style) code segments get a forced candidate at the
  segment start even without a recognizable prolog, recovering entry
  points and startup code such as LibMain or WinMain-adjacent code. The
  program entry and every entry-table entry are also forced function
  starts (`ne_entry_seeds`) regardless of their bytes; seeded starts
  decode first and are kept on a long decoded run even without an epilog.
- Borland segments must NOT get the forced-start candidate: content
  after the name string can be a far-call fixup table, and the real
  function starts only at its own prolog (otherwise holiday.exe regresses
  to a bogus 90-byte "function" over the table).

## Consequences

- ski16.exe: 137 correct functions (entry function recovered at 0x10000)
  vs 233 garbage; holiday.exe unchanged at 1783. One sweep enumerates
  both conventions correctly.
- The sweep stays heuristic (prolog-anchored); non-prolog functions
  mid-segment are still missed.
- `has_borland_marker` also informs [toolchain detection](005-toolchain-detection.md).
