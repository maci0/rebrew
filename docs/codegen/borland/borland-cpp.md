# Borland C++ 5.5 (bcc32): codegen patterns

Borland C++ 5.5 (1999), the free 32-bit Windows command-line tools (`bcc32`
in the docker image, wine inside). Emits OMF objects. Verified with **`-O2`**
(corpus rows stored under flags `/O2`).

**Profiles:** `borland-5.5`; image `rebrew/borland:5.5-win32`.

## Prologue & frame pointer: the Borland signature

- **Frame pointer in EVERY function, even at `-O1`**: `push ebp; mov ebp,esp`
  (`55 8b ec`), args at `[ebp+8]`/`[ebp+0xc]`; 18 frame prologues verified in
  the probe. MSVC `/O2` and Watcom omit the frame; the always-on frame is the
  Borland signature (shared with the 16-bit Turbo line; bcc32 has no
  frame-omission flag like MSVC's `/Oy`).

## Argument passing

- Own args via `[ebp+N]`; call sites push right-to-left (cdecl). No
  `[esp+N]` wrappers: the /O1 probe shows none of MSVC's
  `ff 74 24 04`/`8b 44 24 04 50` wrapper shapes.

## Integer division

- **Real `div`/`idiv` for the measured non-power-of-two divisors** at `-O1`
  and `-O2`. The historical census covered 13 unsigned and 13 signed divisors
  (2/3/5/6/7/9/10/11/13/25/100/1000/100000 and the big constants):
  `x/3u` → `mov ecx,3; xor edx,edx; div ecx`; signed → `cdq; idiv ecx`. An
  earlier `0xCCCCCCCD` hit for `/10u` was a false positive (disassembly:
  `mov ecx,10; div ecx`). Probe3 `_u2`/`_s2` and Probe29 `_udiv4` use shifts,
  with correction where needed.

## Register conventions

- Callee-saved `ebx/esi/edi`; `movsx`/`movzx` for char ops; `[ebp+8]` args.

## 64-bit arithmetic

- **Probe3 helpers use Borland names**: `call __llmul` (`_i64mul`),
  `call __lldiv`, `call __llshl` (MSVC `__allmul`/`__alldiv`/`__allshl`,
  Watcom `__I8M`/`__I8D`/`__I8LS`, GCC inline mul + `__divdi3`). `__ll*` is a
  clean Borland marker in objects and unstripped binaries. Probe14 inlines
  constant shifts with `shld`/`shrd`.

## FPU

- x87, frame-addressed (`fld qword [ebp+8]; fadd [ebp+0x10]`); FP constants
  from `.rdata`. **`long double` is 80-bit** (`fld tbyte ptr [ebp+8]`), as in
  GCC/TC; MSVC/Watcom treat it as double.

## String ops / Loops / Padding

- No `rep stosd` memset inlining in the probe (unlike MSVC), no GNU
  multi-byte nops, no MSVC-style `8d 74 26 00`/`8d 64 24 00` alignment nops.

## Stack probes

- Not triggered (no >4 KB frame); no `__chkstk`-style symbol in the object.
  Otherwise unverified.

## 100% unique to this version

- **Real `div`/`idiv` for every small-constant divisor at every opt level**:
  verified `-O1` and `-O2`, 13+ divisors each. MSVC 5.0+ and GCC use magic;
  MSVC 2.0/4.x, Watcom and TC also use real div, so this is shared within the
  real-div camp but cleanly separates bcc32 from the magic camp.
- **`__llmul`/`__lldiv`/`__llshl` helper symbols**: verified in the probe3
  object; unique among tested toolchains.
- Frame-pointer-always is shared with Turbo C 2.0/3.1 (family trait). No
  other 32-bit Borland C++ (4.5/5.0) was probed.

## Version deltas

- Not verified against other bcc32 versions (4.5/5.0 floppies exist but were
  not compiled).

## Probe12: static-helper inlining: verified negative

bcc32 5.5 does NOT inline the probe12 static helpers: 4 `call`s in 119B at
-O1, 4 in 128B at -O2, like MSVC 2.0–6.0. Verified in a probe12 re-run via
`rebrew/borland:5.5-win32` (`out12/bcc55*`).

## Probe13: string intrinsics + bitfields: verified negatives

- **strlen/memcmp/strcmp are libcalls** (stack-arg `e8`), never inlined; no
  counterpart to MSVC's `repne scasb`/`repe cmpsb`.
- **Bitfield loads use non-movzx byte/word loads**: `bf_get` reads with
  `8a 50 01` (mov dl,[eax+1]) and `66 8b 40 02` (mov ax,[eax+2]), distinct
  from MSVC/GCC `movzx` and Watcom shift/mask.
- **`unsigned char` sums use `xor eax,eax; mov al`**, as MSVC 2.0/4.x
  (5.0/6.0 `and eax,0xff`, 7.0+ `movzx`).
- **8-byte struct returns round-trip the stack** (`83 c4 f8` + field stores),
  bcc32's encoding of the 2.0/4.x-style round-trip.
- `char` is signed (`c_cmp`: `cmp byte ptr [ebp+8],0; jge`).

## Probe14: statement idioms: verified

- **`g_counter++` increments the global IN MEMORY**: `inc dword ptr [g]`
  (`ff 05 00 00 00`) at -O2, the ONLY probed 32-bit toolchain doing so
  (MSVC/GCC/Watcom/Zig round-trip through EAX).
- **64-bit `× 7` calls `__llmul`** (`6a 00 6a 07 8b 45 08 8b 55 0c e8`;
  MSVC 5.0–9.0 use `__allmul`); 64-bit shifts inline `shld` like MSVC
  7.0+/GCC.
- **64-byte memcpy is a libcall** (`6a 40 … e8`), never `rep movsd`.
- **Zero-compare**: `cmp dword ptr [ebp+8],0` + `setz` + `and eax,1`
  (immediate compare, unlike MSVC's zero-register form).

## Probe15: function boundaries: verified

- **setcc = compare + `setcc` + `and eax,1`** (`a < b` = `mov eax,[ebp+8];
  cmp eax,[ebp+0xc]; setl al; and eax,1`): the `0f 9c c0 83 e0 01` tail,
  unlike MSVC/GCC `setcc` + movzx/zero-extend.
- **Wide compare via memory-immediate**: `wchar >= 0x100` = `cmp word ptr
  [ebp+8],0x100` + `setae` + `and eax,1` (`66 81 7d 08`, matching MSVC
  2.0–8.0's `66 81 7c 24 04`).
- **Wide-literal sums load from memory** (`L"AB"` = `movzx`-word loads + add),
  NOT folded (MSVC 7.0+/GCC/Zig fold).
- **No stack cookies**: the buffer-copy function opens a plain frame (`/GS`
  cookies are MSVC 8.0+ only).

## Probe16: 64-bit division + C++: verified

- **64-bit division calls `__lldiv`/`__llmod`** (MSVC `__alldiv`/`__allrem`);
  probe16 compiles cleanly at -O2.
- **C++ mode compiles cleanly**: the probe16.cpp class + vtable +
  `new`/`delete` build succeeds; vtable dispatch pushes register-loaded args
  (ebp frame), similar to MSVC 5.0/6.0. The C++ OMF object resists standard
  symbol extraction (recorded).

## Probe17: conventions + allocator behaviors

- **Verified negative**: the convention markers (A5 promotion, register forms)
  hold for bcc32's shared conventions; no new bcc32 marker; corpus pointer.

## Probe22: guild-rule verification (round 19)

bcc32 compiled Probes 22–28. The OMF objects resisted symbol listing and were
retained as raw code. The Probe22 wrapper sets `INCLUDE` for the `string.h`
cases.

## Probe23: Findings 23-36 shapes (round 20)

Compiled and retained via the raw extraction above.

## Probe24: Findings 37-43 primitives (round 21)

Compiled and retained via the Probe22 raw extraction.

## Probes 25–28: verification results

All four used the raw fallback described under [Probe22](#probe22-guild-rule-verification-round-19).

## Probe29: round-29 markers (bcc32 5.5)

- **`ebp` frames at /O2 on every new shape** (`55 8b ec … 5d c3`, even
  `mul5_`/`udiv4_` one-liners), real `idiv` for `%10`/`/7` (`b9 0a … f7 f9`,
  `b9 07 … f7 f9`), `fld [arg]; call __ftol`-style cvt helpers (own symbol),
  branchy `test; jns; neg` abs, `mov al` byte handling. The framed one-liners
  are distinctive here. The corpus-wide Probe29 scan found 595
  single-toolchain byte groups. `fastcall4_`/`stdcall5_` use frame + `ret N`
  (`c2 08 00`/`c2 14 00`). See RULES.md A11.

## Probe30: round-30 markers (bcc32 5.5)

- **Real `idiv` for every new divisor** (`b9 05 00 00 00 … 99 f7 f9` for
  `/5`, `b9 09 00 00 00 … 99 f7 f9` for `/9`), `ebp` frames at /O2 on every
  new shape, branchy min/ternary, `mov al` byte handling, `fld`-staged FP. The
  corpus-wide Probe30 scan found 572 single-toolchain byte groups. See
  RULES.md C42.

## Verification

Probe `-O1`/`-O2` via `rebrew/borland:5.5-win32` (`probe.obj`,
`out3/bcc55/probe3.obj`, `out3/bcc55o2/probe3.obj`), disassembled with objconv.
Real `div`/`idiv` in every function at both levels; `__llmul`/`__lldiv`/
`__llshl` calls in the 64-bit functions; `fld tbyte` in `ldadd`; 18×
`55 8b ec` frames.

See [Decompilation idioms](../DECOMP_IDIOMS.md) and applicable records for probes 19–30.
