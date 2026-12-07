# ADR-003: NE import parsing degrades to module list, never fabricates

- **Status**: Accepted
- **Date**: 2026-08

## Context

The NE import parser expected a uint16 count and uint16 entries per module immediately after the entry table.  In practice:

- MSVC-built NEs (ski16.exe) place the **non-resident name table** where
  the classic import table should be: its first Pascal string length byte
  + name byte read as an absurd count (0x5308), producing 21,256 fake
  ordinal imports.
- Borland binaries differ too (holiday.exe: "WAVEMIX: 18443 imports").
- Many Win16 binaries genuinely carry no classic import table; their
  imports flow through entry-table entries + segment thunks.

The parser never validated counts, so garbage silently propagated into
`binary analyze`, `binary imports`, `binary describe`, and `report`:
thousands of fabricated
"ordinals" presented as real data.

## Decision

`parse_imports` sanity-gates the import table:

- A per-module count outside `1..0x1000` (or past the file) aborts the
  table walk: the module list is kept, and no detail past that module is
  read (detail already read for the modules before it stands, including
  a valid zero count; a misplaced by-name offset drops every module's
  detail).
- By-name offsets must resolve to a printable Pascal string inside the
  imported names table; otherwise the block is treated as misplaced.
- `rebrew binary imports list` reports module-level records (dll + empty
  name) when a module has no recoverable detail, so the DLL set stays
  visible.

Per-API Win16 import recovery through entry-table analysis was deferred.

## Consequences

- ski16.exe: KERNEL/GDI/USER modules, zero fabricated ordinals; holiday:
  13 real module references (duplicate KERNEL entries are genuine; the
  names table contains "KERNEL" at several offsets).
- Analysis output is smaller but honest; a reverser can trust that an
  empty import list means "no recoverable detail", not "no imports".
- Out-of-range counts can no longer produce ordinal records that mislead
  library identification or name recovery.
