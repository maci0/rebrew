# Link fingerprints of discarded code (MSVC 6 LINK)

Read when every function and data row matches but whole-image bytes still differ
in the import address table, hint/name table, `.reloc` size, or order of
library-member `.bss`/`.data`.

Games and engines often share source files across binaries (client and server,
editor and runtime). VC6 `/O2` implies `/Gy`; in the measured link, `/OPT:REF`
discarded unreferenced function COMDATs. LINK's decisions made before
discarding still affect output:

| Effect of a discarded function | Where it shows |
|---|---|
| A CRT reference loads that archive member, at that point in the load order | Order of library `.bss`/`.data`, and which imports load when |
| An API reference loads that import member | IAT slot order and hint/name order, though the import itself is dropped |
| Each absolute-address (DIR32) relocation counts into the `.reloc` reservation | `.reloc` VirtualSize, `SizeOfImage`, file size |

## Facts, measured with LINK 6.00.8447 and MSVCRT 6.0.8797

Measured on a downstream project's link; no test in this repository reproduces them.

- **Load order.** Command-line `/INCLUDE` symbols enter the unresolved list
  first, then each object's references in object order. A `.drectve`
  `/include` (`#pragma comment(linker, "/include:...")`) enters when its object
  is read; in a static library member, only when the member loads. Members
  load in list order, library by library in command-line order, then the
  default libraries. `/VERBOSE` prints the exact sequence (`Found`,
  `Referenced in`, `Loaded`).
- **Hint/name table.** `.idata$6` is emitted in import load order, so the
  reference's hint/name table records the original link's import load order.
- **IAT order.** LINK sorts `.idata$4` and `.idata$5` contributions with the
  host runtime's `qsort`, comparing only the module file name
  (`KERNEL32.dll`). The array holds every loaded import member in load order,
  including members whose import `/OPT:REF` later drops, plus each DLL's null
  thunk; each null thunk then moves to the end of its DLL's run. VC6 `qsort`
  pivots on the middle element (no median-of-three) and selection-sorts runs
  of 8 or fewer, keeping the leftmost maximum. With equal keys this is a fixed
  shuffle of the input, so one extra dropped import anywhere can reorder most
  slots.
- **Dropped DLLs leave a name.** If every import of a DLL is dropped, LINK still
  emits its name string in the import area. A reference lacking that string
  had no such DLL among its inputs.
- **`.reloc` VirtualSize** reserves `12 * N` bytes, N counting input DIR32
  records, including those in discarded functions and discarded data COMDATs
  (REL32 call records excluded), up to a page-span bound a large image does
  not reach. The emitted directory size is the real record count, so a short
  VirtualSize with every site present means discarded inputs are missing.
- **The Rich header counts inputs.** Each `@comp.id` record counts linked
  objects per tool and build: game objects (C compiler), library C members,
  weak-alias objects, import members. For comparable builds on the measured
  toolchain, the counts give the net input difference by category; that
  equals the missing inputs exactly when the rebuild adds none in that category.
- **Inverting the IAT.** The sort compares only DLL names, so the slot
  permutation depends only on the array's DLL-key sequence, not on which
  entries are dropped. Model the array as blocks (each DLL's live imports in
  hint/name order plus h, w, ... dropped entries per block, and the null
  thunks), compute the permutation per block-count split, and let a constraint
  solver pick dropped positions so every DLL's live imports land in the
  reference's slots. Splits admitting a solution bound each library pass's
  dropped imports; a named candidate array (real code's imports at their load
  positions) can then be checked exactly.
- **`/INCLUDE` keeps an import.** `/INCLUDE:__imp__X` is an `/OPT:REF` root, so
  it cannot force the load position of an import the reference drops; end the
  forced list before it and let the referencing object load it in object order.
- **Old POSIX names are alias objects.** `OLDNAMES.LIB` members (`mkdir`,
  `getcwd`, `stricmp`, `strcmpi`, `itoa`, ...) are weak-alias objects sharing
  the Rich `@comp.id` of LIBCMT's `tcmap` members. OLDNAMES is searched after
  LIBCMT, so calling `mkdir` instead of `_mkdir` loads the LIBCMT member one
  library pass later (its imports after the CRT's), unless a CRT member
  already loaded it. A late alias object also changes the import thunks'
  final alignment. Each distinct old name counts once.
- **ICF survivor.** LINK sorts every executable COMDAT it resolves (in
  resolution order, before `/OPT:REF`, so discarded code included) with the
  same `qsort` by section size and relocation count, folding each identical
  section into the first of its run. Every executable COMDAT therefore affects
  which of two identical library functions survives; adding discarded code or
  loading a member in another pass can flip it and move all later code.
- **Third-party sources are compiled whole.** A vendored library (zlib, minizip)
  was built from complete files; functions the target never calls are
  discarded but still count. A copy trimmed to kept functions misses their
  DIR32 records and the archive members their CRT calls load (zlib 1.1.3's
  `gzio.c` loads `fprintf`, `_fdopen`, `vsprintf` and `rewind` that way).
  Static data of a discarded function is plain `.rdata`/`.data` and stays.
- **Each object's DIR32 total is measurable.** N sums DIR32 records over every
  input object's sections plus one per import member (its thunk), dropped
  imports included; each object's discarded part follows from the `/VERBOSE`
  "Discarded" lines and the COMDAT symbols.
- **A sibling build may compile code away.** A logging macro expanding to a
  call in one binary and to nothing in another leaves the second without the
  call, its strings and its DIR32 records. A formatted message survives as an
  unused `sprintf` into a local buffer; a literal message leaves no trace.
  Discarded code reconstructed from the sibling then undercounts the target's
  reservation by an amount no image records.
- **Pair storage through functions both images contain.** Align the instruction
  streams of a target function and its sibling copy and pair their absolute
  operands; equal offsets over a range map the sibling's storage onto the
  target's. Function correspondence works across differently named globals
  too: a loader reading a count and reallocating a buffer to count * 0x60
  identifies the sibling's count and buffer even when the builds place them
  apart. A bracket between two anchors with one offset is not proof alone: the
  target may hold a different object there.

## Workflow

1. Confirm the gap is whole-image: `rebrew binary relocs --json` reports no
   missing or extra sites, all functions sit at their reference VAs, and the
   remaining differences are IAT slots, hint/name order, or `.reloc` size.
2. Compare reference and build Rich header records to count net input
   differences by tool and build.
3. Compare per-DLL hint/name order with the reference to find imports loading
   early or late; a misplaced one names the archive member that should have
   loaded there (`rebrew library inspect <lib> --refs __imp__<Name>@<N>`).
4. Find the discarded code in sibling binaries built from the same sources:
   their copies of the shared files contain the functions the target dropped.
   Reconstruct them in the shared files against the target's symbols
   (absolute operands as named symbols, so they produce DIR32 records), and
   leave them unreferenced so `/OPT:REF` discards them again.
5. Discarded code must still link: LINK resolves every reference before
   discarding, so only functions whose callees and globals exist in the target
   can be in its build.
6. After each change, re-test every function in the touched file (a definition
   anywhere in a translation unit can change another function's code) and
   re-measure the image.

Do not fill the gap with invented dead code. The bytes fix only counts and load
positions, not which functions they were; synthetic stand-ins can match the
image while recording nothing true about the original source.
