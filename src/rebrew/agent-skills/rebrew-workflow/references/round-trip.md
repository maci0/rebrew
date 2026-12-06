# Round-trip splice details

`rebrew build round-trip` compiles EXACT/RELOC functions and resolves object
relocations against the function and data catalogs. It splices the patched
bytes into a PE or ELF reference copy, hashes it with SHA-256, and writes
`<binary>.reasm` beside the original. Unresolved catalog entries leave reference
bytes in place.

```bash
rebrew build round-trip --json                # splice EXACT/RELOC functions into a reference copy
rebrew build round-trip --dry-run             # preview without writing <binary>.reasm
rebrew build round-trip --strict-catalog      # exit non-zero on unresolved catalog symbols
rebrew build round-trip --filter <substr>     # only splice symbols containing this substring
rebrew build round-trip --output <path>       # override output path
```

- **Every EXACT/RELOC function needs SIZE in function metadata.** Use
  `rebrew coverage catalog --fix-sizes`; source comments cannot supply it.
- **`catalog_resolution_drift`** reports a byte mismatch after relocation.
  Check the first difference before changing a binding. For CRT names such as
  `fread` (wrapper) and `_fread` (implementation), compare the native VAs. Fix
  a wrong mapping through the managed `LIBRARY` identity behind `library_*.h`,
  or correct the call-site binding when the source uses the wrong target.
- **`compile_drift`** can report a compile or symbol extraction failure, or a
  byte mismatch when there were no relocations. Re-run `rebrew test <file>.c`
  and check the source, CFLAGS, and SIZE. `oversize` includes candidates shorter
  or longer than the reference span after trimming its trailing padding.
- **Resolution fallbacks** when the catalog cannot resolve by name: Ghidra auto-names
  with trailing hex (`_g_1003546c`), MSVC `$L<N>` / `$cleanup_loop$<N>` jump tables
  mapped from the compiled .obj, and string literals whose compiled copy is a strict
  prefix of the target's. Wrong fallback → `catalog_resolution_drift`, never silent corruption.
- **PROVEN functions are skipped** (`skipped_proven`): semantic, not byte, equivalence.
- Exit `0` = SHA-equal + no mismatches; exit `1` otherwise. Inspect JSON `reason_counts`
  and `byte_coverage`.
