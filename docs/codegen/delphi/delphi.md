# Delphi 1.0: codegen patterns

Borland Delphi 1.0 (1995, `DCC.EXE`): 16-bit Windows 3.x Pascal compiler
producing genuine NE 6.01 executables. The `delphi-1.0` profile builds the NE
through `DCC`, but C byte matching cannot reproduce Delphi codegen, so doctor
reports the family as unmatched for C comparison (documented blocker). The
codegen itself is **probe-verified**: a Pascal probe (`probe.dpr`: `add`,
`div3`, `fmul`, `fadd1`, `loopy`, referenced from the program body so the
linker retains them) compiled with `DCC.EXE` through `rebrew/delphi:1.0-win16`,
with the NE output disassembled. Findings come from the linked NE unless
marked.

**Profiles:** `delphi-1.0`; image `rebrew/delphi:1.0-win16` (DCC
wrapper, DOSBox).

## Prologue & frame pointer: the stack-check call

Each probe function opens `push bp; mov bp,sp` (`55 89 e5`), then makes the
[RTL stack-check call](#stack-probes); locals allocate with `sub sp,N`
(`83 ec 08`). Args at `[bp+4]`/`[bp+6]` (Integer is 16-bit): the same frame
shape as the 16-bit C compilers.

## Epilogue: `leave; ret N`

Functions end **`leave` (`c9`) + `ret N` callee cleanup** (`c2 04 00` for two
Integer args, `c2 02 00` for one, `c2 08 00` for a Double), verified in every
probe function. Near `ret N` cleanup for plain Integer args is the
distinctive Delphi trait (Watcom also cleans in the callee, but uses near `ret N`
  only for FP args). RTL
functions use `retf` (`cb`) or `retf N` (`ca` plus a 16-bit immediate).

## Integer division

- Real 16-bit `idiv`: `div3` → `mov ax,[bp+4]` · `cwd` (`99`) · `mov cx,3`
  · `idiv cx` (`f7 f9`); divisor in CX, no magic constants.

## FPU

- x87 with **`wait` (`9b`) before each FPU op** (`wait; fld qword [bp+0xc];
  wait; fmul qword [bp+4]; wait; fstp qword [bp-8]`), like the 16-bit C
  compilers.
- Double args at `[bp+4]`/`[bp+0xc]`; results round-trip through a local
  temp (`fstp [bp-8]` then reload), the Pascal result idiom.

## Result passing

- Results go through a local temp: `add` does `mov [bp-2],ax; mov ax,[bp-2]`
  before `leave; ret 4` (result variable materialized, reloaded, returned in
  AX). `LongInt` (32-bit) results return in `dx:ax`.

## case / set / for / LongInt (probe2.dpr)

- **`case` = linear compare chain, NOT a jump table**: `casesel` emits
  `cmp ax,N; jne next; mov [bp-2],result; jmp end` per case (verified for 4
  cases); no jump tables for `case` in the probe.
- **Set membership `x in s`** (`setop`): `mov cl,[bp+4]` (element) ·
  `cmp cl,0x10` (range bound) · `jae` (out of range → false) ·
  `mov ax,1; rol ax,cl` (`d3 c0`, **16-bit `rol`**) · `test [bp+6],ax` (set
  bitmask word) · `jne` → true. Verified; TC/MSVC16 never emitted `rol` in any
  probe.
- **Set/record copy via `rep movsw`** (probe3.dpr): `setadd`'s 4-byte
  `Set of 0..31` argument copy emits `cld` (`fc`) · `les di` · `lds si` ·
  `mov cx,4` · `rep movsw` (`f3 a5`), the Borland Pascal bulk-copy idiom.
- **`for` loop**: `loopy2` (`for i := n downto 1`) keeps the counter in
  memory (`mov [bp-4],ax; dec word ptr [bp-4]; cmp word ptr [bp-4],1; jne`),
  no register induction.
- **`LongInt` arithmetic**: `longadd` loads `ax:[bp+8]`/`dx:[bp+0xa]`, does
  `add ax,[bp+4]; adc dx,[bp+6]` (32-bit-in-16-bit `adc`), result in `dx:ax`,
  `ret 8`.

## probe3 leftovers: PChar walk and LongInt multiply

- **`pchar_len`**: `les di,[bp+4]` · `cmp byte ptr es:[di],0` · `je` exit ·
  `inc word ptr [bp+4]` (OFFSET word only, no segment carry) · `jmp` loop;
  char tested via ES:DI, counter in `[bp-4]`, ends `leave; ret 4`. Verified in
  probe3.dpr (`probe3.EXE` seg0 @ 0x81).
- **`longmul`**: one **far call to the RTL helper** `lcall 0,0xffff` (the
  `@LDmul` entry), operands in `ax:dx` (a) and `cx:bx` (b), 32-bit result in
  `ax:dx`, `leave; ret 8`. LongInt multiply goes to the RTL while `longadd`
  inlines `add; adc`. Verified in probe3.dpr (`probe3.EXE` seg0 @ 0xb6).

## RTL / startup (segment 1)

- Classic Borland 16-bit library code: memory-manager walks, `int 0x21` DOS
  calls, string helpers using real **`loop`/`loope`** (`e2 f4` at 0x5c9,
  `e1 f7` at 0x654) and `lodsb`/`scasb`. `loop`-family use is verified in the
  Delphi RTL (and NOT found in the TC probe bodies at -O1).

## Stack probes

- The **prologue stack-check far call** is Delphi's stack mechanism in all
  five functions: after setting BP, `mov ax,<frame size>` (`b8 08 00` in the
  example) then `lcall <rtl>` (`9a ff ff 00 00`); the size is the local frame
  the Borland RTL probe must cover. Distinct from Watcom's `push N; call
  __CHK`, MSVC 1.5x's `mov ax,N; call __aNchkstk` (near) and MinGW's
  `___chkstk_ms`.

## 100% unique to this version

- **Prologue stack-check far call**: `b8 <size>; 9a` in all five functions
  (see the [stack-probe comparison](#stack-probes)).
- **`leave; ret N` callee cleanup for Integer args**, verified
  (`c9 c2 04 00` / `c9 c2 02 00`). Among these 16-bit compilers only Delphi
  does this (TC 2.0/3.1 and MSVC 1.5x use plain `ret` for cdecl-like calls;
  MSVC 1.5x uses `leave` but plain `ret`).
- `fwait` FPU style is shared with TC/MSVC16, NOT a marker.

## Version deltas

- Not applicable (single preserved version; Delphi 2+ is 32-bit and out of
  scope).

## probe13.dpr: packed records + Char: verified

- **Packed-record fields = individual byte loads**: `bf_get` reads
  `p^.c`/`p^.b`/`p^.a` as `mov al, byte ptr es:[di+2]` / `es:[di+1]` /
  `es:[di]` with `xor ah,ah` zero-extension, then adds; no masking or shifts
  (no range-checking codegen by default). Verified in probe13.dpr
  (`probe13.EXE` seg0 @ 0x2).
- **`Char < #0` is NOT constant-folded**: `c_cmp` keeps a runtime
  `cmp byte ptr [bp+4],0` (0/1 via the Pascal if/else shape) although Char is
  unsigned; Watcom folds `char < 0` to 0 for its default-unsigned char.

## Probe14: statement idioms: not applicable (Pascal)

- Probe14 is a C-statement probe. Pascal probes cover case chains, set
  membership and for-loop induction (Probe2/3), and packed records and Char
  compares (`probe13.dpr`).

## Probe15: function boundaries: not applicable (Pascal)

- probe15's C dimensions (setcc census, wide-char literals, stdcall cleanup)
  have Pascal counterparts in probe2/3 (`case` chains, `LongInt` results in
  dx:ax, `ret N` cleanup).

## Probe16: 64-bit division + C++: not applicable (Pascal)

- Delphi 1.0 has no 64-bit integer type and no C++ mode; the probe16 C/C++
  cases are inapplicable.

## Probe17: conventions + allocator behaviors

- Probe17 tests C fastcall and varargs; inapplicable to Delphi 1.0 Pascal.

## Probes 22–28: applicability

These C probes have no Delphi 1.0 Pascal counterpart. Probe22 had no Pascal
source.

## Probe29: round-29 markers (Delphi 1.0)

- First probe29 Pascal build (`delphi29/probe29.dpr`, via
  `rebrew/delphi:1.0-win16`): integer div/mod, abs, min/max, FP neg/×2,
  bitfield; NE user-segment row folded (fn_0000, `55 89 e5` push-bp frames +
  `9a` far-call staging). 16-bit LongInt codegen keeps the documented style;
  corpus delphi rows stay heuristic (ret-boundary split).

## Probe30: round-30 markers (Delphi 1.0)

- probe30.dpr built (div3/div5, mod7, mul7, g_inc, bf1_get): NE user-segment
  row folded; 16-bit LongInt codegen keeps push-bp frames + real idiv.

## Verification

`probe.dpr` compiled via `rebrew/delphi:1.0-win16` (`probe.EXE`, NE 6.01, 3
segments: 330B code + 1740B RTL + 168B data), disassembled with capstone
(16-bit) through `rebrew.formats.binary_loader`. The five user functions were
located by `push bp; mov bp,sp` prologues lacking the RTL's `push ds`;
`begin..end` references retain them (the linker dead-strips unreferenced
functions).

See [Decompilation idioms](../DECOMP_IDIOMS.md) and applicable records for probes 19–30.
