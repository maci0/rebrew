# Toolchain family identification

Identify the compiler family before FLIRT / catalog; later stages depend on it.

## Quick signals

- `file <binary>` + sections: `.buildid`, GNU-style `0f 1f` multi-byte NOPs, and
  `mov eax, N; call ___chkstk_ms` signal **MinGW GCC**.
- Imports: MSVC static-CRT imports KERNEL32 broadly (`GetCommandLineA`, `HeapCreate`, …);
  a standalone MinGW binary may import a handful (`ExitProcess`,
  `GetStdHandle`, `WriteFile`, …). Weigh imports and FLIRT hits with other evidence.
- Prefer `rebrew init --guess-compiler` / `rebrew intake`; override with `--toolchain`
  when headers lie or you know the exact SP-level profile.

## MinGW

`rebrew init --toolchain mingw-16.2.0`. `rebrew binary functions`
merges rizin `aaa` and `aa; aap` results with a Capstone sweep, available
native records, and configured discoverer plugins. `aaa` can merge separate
functions on this toolchain; check boundaries. Byte-exact matching needs the
author's exact GCC version; old builds often match only structurally (document
semantic decomp + blocker for the byte delta).

## MSVC PE

Continue with FLIRT from `msvcrt.lib` **and** `libcmt.lib` (static CRT only matches
libcmt signatures). SP-level profiles matter (`msvc-6.0` vs `msvc-6.0-sp6` vs
`msvc-6.0-sp5-pp`).

## DOS MZ

`file` shows "MS-DOS executable, MZ". **Check packing first**:
`rebrew toolchain detect <binary>` reports `packed: lzexe 0.91` or `packed: pklite`.
For LZEXE run `rebrew binary unpack-lzexe <binary>` first; PKLITE has no built-in unpacker.
Profiles: `borland-3.1` (Turbo C++ 3.1), `borland-2.0` (Turbo C 2.0, C89-strict
`/* */` comments), `watcom-2.0-win16`. `rebrew binary functions` runs the packaged
16-bit MZ sweep. Turbo C and C++ DOS output uses MZ.

## Windows 3.x NE

`file` shows "NE version N for MS Windows 3.x". `rebrew intake` handles NE end-to-end
(native parse, NE-loader discoverer, `format = "ne"` + `arch = "x86_16"`).
MSVC-style NE byte-matches with `msvc-1.52` (DOSBox CL.EXE → OMF via `rebrew.formats.omf16`).
Delphi 1 produces a whole NE program; compare it with the `delphi-1.0` profile,
`rebrew build delphi`, and `rebrew binary ne-compare`.

## Optional plugin host runner

Packaged profiles run from images through the configured backend. An
image-less plugin needing a host PE runner can use
`rebrew toolchain install-wibo` (downloads into `tools/wibo`, keeps an
existing install); check readiness with `rebrew doctor`.
