# ADR-003: NE import parsing degrades to module list, never fabricates

- **Status**: Accepted
- **Date**: 2026-08

## Context

The NE import parser expected a uint16 count and uint16 entries per module right after the entry table. In practice:

- MSVC-built NEs (ski16.exe) place the **non-resident name table** there:
  its first Pascal string length byte + name byte read as an absurd
  count (0x5308), producing 21,256 fake ordinal imports.
- Borland binaries differ too (holiday.exe: "WAVEMIX: 18443 imports").
- Many Win16 binaries carry no classic import table; their imports flow
  through entry-table entries + segment thunks.

Counts were never validated, so thousands of fabricated "ordinals"
reached `binary analyze`, `binary imports`, `binary describe`, and
`report` as real data.

## Decision

`parse_imports` sanity-gates the import table:

- A per-module count outside `1..0x1000` (or past the file) aborts the
  table walk: the module list is kept and no detail past that module is
  read (detail already read for earlier modules stands, including a valid
  zero count; a misplaced by-name offset drops every module's detail).
- By-name offsets must resolve to a printable Pascal string inside the
  imported names table; otherwise the block is treated as misplaced.
- `rebrew binary imports list` reports module-level records (dll + empty
  name) for modules with no recoverable detail, keeping the DLL set
  visible.

Per-API Win16 import recovery through entry-table analysis was deferred.

## Consequences

- ski16.exe: KERNEL/GDI/USER modules, zero fabricated ordinals; holiday:
  13 real module references (duplicate KERNEL entries are genuine; the
  names table contains "KERNEL" at several offsets).
- Output is smaller but honest: an empty import list means "no
  recoverable detail", not "no imports".
- Out-of-range counts no longer produce ordinal records that mislead
  library identification or name recovery.
