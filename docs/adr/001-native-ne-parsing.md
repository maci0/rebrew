# ADR-001: Native 16-bit Windows NE parsing

- **Status**: Accepted
- **Date**: 2026-08

> The NE loader now lives in `rebrew.formats.ne_loader`.

## Context

Rebrew targets 1990s Windows 3.x games and apps, many in 16-bit NE format (MZ stub + `NE` header): Borland Delphi 1.0,
Turbo Pascal for Windows, and 16-bit MSVC builds. LIEF (the PE/ELF/Mach-O
pipeline) cannot parse them, rizin cannot analyze NE well enough for
function discovery, and Rebrew used to reject the format
("16-bit not supported").

## Decision

`load_binary` parses NE natively via `rebrew.formats.ne_loader`:

- Read the NE header at the MZ `e_lfanew` offset (0x400 from the MSVC
  16-bit linker, 0x40 from Borland).
- Parse the segment table, resident-name table (exports), module reference +
  imported names tables (imports), and entry table.
- Segments map to `BinaryInfo` sections with synthetic flat VAs
  `((segment - 1) << 16 | offset)`, so every downstream tool that reads
  a `BinaryInfo` (`binary strings`, `binary analyze`, `binary asm show`,
  `data`, `source graph`) handles NE with no special-casing beyond the
  `x86_16` arch preset.
- `is_ne(path)` gates the NE path ahead of LIEF, reading the signature at
  `e_lfanew` (a fixed 0x104-byte stub read missed MSVC binaries with the NE
  header at 0x400).

## Consequences

- A whole class of 1990s targets became onboardable end-to-end
  (holiday.exe: 1783 functions, 3739 strings; ski16.exe: 137).
- Per-segment addressing is encoded in the synthetic flat VA; tools
  assuming a single linear image (PE relocs, IAT slots) degrade
  gracefully instead of misparsing.
- 16-bit byte matching shipped with the `msvc-1.52` profile: C89 compiled
  to 16-bit OMF via DOSBox in the `rebrew/msvc:1.52-win16` image. The
  built-in `omf16` parser decodes both OMF dialects (objconv crashes on
  them). Commands then were `test`, `verify` and `match flags`, Docker-only
  under [ADR-008](008-docker-only-execution.md). See [ADR-032](032-experimental-unshare.md)
  for backend selection and [16-bit Windows NE](../TOOLCHAIN.md#16-bit-windows-ne-binaries-native-parsing--disassembly--byte-matching)
  for current commands. Delphi's Borland ABI stays unmatchable in this
  workflow; those functions are documented as blockers.
