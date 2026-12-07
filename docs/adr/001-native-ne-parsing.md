# ADR-001: Native 16-bit Windows NE parsing

- **Status**: Accepted
- **Date**: 2026-08

> The NE loader now lives in `rebrew.formats.ne_loader`.

## Context

Rebrew targets 1990s Windows 3.x games and apps, many in 16-bit NE format (MZ stub + `NE` header): Borland Delphi 1.0
apps, Turbo Pascal for Windows, and 16-bit MSVC builds.  The PE/ELF/Mach-O
pipeline (LIEF) cannot parse them, rizin cannot analyze NE well enough for
function discovery, and the old behavior was to reject the format outright
("16-bit not supported").

## Decision

`load_binary` parses NE natively via `rebrew.formats.ne_loader`:

- Seek to the MZ `e_lfanew` offset before reading the NE header. The MSVC
  16-bit linker places it at 0x400, while Borland places it at 0x40.
- Segment table, resident-name table (exports), module reference +
  imported names tables (imports), and the entry table are parsed.
- Segments map to `BinaryInfo` sections with synthetic flat VAs
  `((segment - 1) << 16 | offset)`, so every downstream tool (`strings`,
  `analyze`, `asm`, `describe`, `data`, `report`, `graph`) works on NE
  without special-casing beyond the `x86_16` arch preset.
- `is_ne(path)` gates the NE path ahead of LIEF; the signature is read at
  `e_lfanew` (a fixed 0x104-byte stub read missed MSVC binaries whose NE
  header sits at 0x400).

## Consequences

- A whole class of 1990s targets became onboardable end-to-end
  (holiday.exe: 1783 functions, 3739 strings; ski16.exe: 137).
- The synthetic flat-VA scheme means per-segment addressing is encoded in
  the VA; tools that assume a single linear image (PE relocs, IAT slots)
  degrade gracefully rather than misparse.
- Byte matching for 16-bit targets shipped with the `msvc-1.52` profile.
  It compiles C89 to 16-bit OMF using DOSBox inside the
  `rebrew/msvc:1.52-win16` image. The built-in `omf16` parser decodes both
  OMF dialects (objconv crashes on them). The commands at the time were
  `test`, `verify` and `match flags`. Execution was Docker-only
  under [ADR-008](008-docker-only-execution.md). See [ADR-032](032-experimental-unshare.md)
  for backend selection and [16-bit Windows NE](../TOOLCHAIN.md#16-bit-windows-ne-binaries-native-parsing--disassembly--byte-matching)
  for current commands. Delphi's Borland ABI remains unmatchable in this
  workflow, so those functions are documented as blockers.
