# Turbo C / Turbo C++: codegen patterns

Turbo C 2.0 (1988) and Turbo C++ 3.1 (1992): classic 16-bit DOS game compilers (`TCC.EXE` under DOSBox).

**Profiles:** `borland-3.1` (3.1), `borland-2.0` (2.0); images
`rebrew/borland:{3.1,2.0}-win16` (tcc wrapper).

**Probe3 workaround:** after preprocessor errors, the Turbo C 2.0 run used a
pre-resolved, directive-free source variant. The wrapper invokes `TCC.EXE`
without setting `PATH=C:\BIN`. The [Probe16 investigation](#probe16-tc-2-0-depth-verified)
isolated the failing directive.

## Prologue & frame pointer

- **Frame pointer ALWAYS**: `push bp` (`55`) `mov bp,sp` (`8b ec`) in every
  function, args at `[bp+4h]` (`8b 46 04`); the Borland 16-bit style (also
  bcc32's 32-bit style).

## Epilogue

- **`pop bp; ret`**, never `leave` (`c9`): zero `leave`s in both probes vs 25
  in the MSVC 1.52 probe. The absence is the Borland half of the
  discriminator; MSVC's `leave` is the positive half.

## Register conventions

- 16-bit registers; **divisor in BX**: `mov ax,[bp+4]; mov bx,3; xor dx,dx;
  div bx`. MSVC 1.52 also uses `div bx`, so register choice does NOT separate
  the two 16-bit lines.
- `si/di` for pointer temps (`mov si,[bp+4]` in `csum`), `xor di,di`
  counters.

## Integer division

- Real `div`/`idiv` (`div bx`, divisor in BX); signed `cwd; idiv bx`. No
  magic constants.

## FPU

- x87 with **`fwait` (`9b`) before each FPU op** (`fwait; fld qword [bp+4];
  fwait; fadd …`), shared with MSVC 1.52 (both 8087-era); not a
  discriminator.

## Loops / Switch

- `dec`/`jnz` loops at `-O1`; **no `loop` instruction in the probe** (the
  `loop`-mnemonic heuristic is NOT reliable for TCC at -O1). Jump tables are
  `dw` word arrays.

## Stack probes

- None for the probe's 6 KB frame (`sub sp,6000`-style allocation, no
  `__CHK`/`__chkstk` call). Not further verified.

## Memory model / OMF

- Borland-dialect 16-bit OMF; `DGROUP _DATA/_BSS`; `FIDRQQ` FPU init extern.
  Objects parse via rebrew's OMF path.

## 100% unique to this version

- **None proven per minor**, but the two ARE distinguishable (probe3, same
  `#`-free source at default flags; probe1's earlier "identical" finding was
  limited to its simpler function set):
  - **Register strategy**: TC 3.1 loads operands into `si`/`di` and pushes
    both for simple functions (`mmax`/`mmin`: `push si; push di;
    mov si,[bp+4]; mov di,[bp+6]`); TC 2.0 uses memory operands directly
    (`cmp ax,[bp+6]`).
  - **Test idiom**: TC 2.0 uses memory-immediate `cmp word ptr [bp+4],0`
    (`83 7e 04 00`); TC 3.1 loads then `or si,si` (`0b f6`).
  - **Jump tables**: TC 2.0 emits `mov bx,ax; shl bx,1; jmp word ptr
    cs:[table+bx]` with a `dw` table and separate case bodies; TC 3.1 folds
    the `mov bx` away and packs cases tighter (`sws`: 25 vs 18 instructions).
  - **32-bit division** (`unsigned long`/`long` in 16-bit mode): both call
    library helpers with different argument setup and names (TC 3.1:
    `call N_LUDIV@`/`N_LDIV@`, dividend pushed from `[bp+4]`; TC 2.0:
    `mov dx,1; mov ax,<seg>; push dx` style).
  These are function-shape differences, not raw-byte signatures: verified TC
  2.0 vs 3.1 discriminators only when the same function shape is present.
- **32-bit `long` multiply helper, far vs near**: TC 2.0 emits
  `call far ptr LXMUL@`, TC 3.1 `call N_LXMUL@` (near) with a different
  argument-setup order (probe6 `lmul`). `LXMUL@` vs `N_LXMUL@` is a clean
  2.0-vs-3.1 marker. Both inline 32-bit `long` add/sub identically as
  `add; adc`. MSVC 1.52 calls its own long-op helpers (push-args + call).
- **`-1` (8086) vs `-2` (80286): byte-identical**, verified negative on the
  probe3 set (Turbo C++ 3.1's instruction-selection flags change nothing for
  the tested code).
- Frame-pointer-always + `pop bp; ret` (no `leave`) is Borland-16-bit-unique
  vs MSVC 1.5x in this set (other half: [msvc-1.md](../msvc/msvc-1.md)).

## Version deltas

- 2.0 → 3.1: the register-strategy, test-idiom, jump-table and div-helper
  differences above (probe3-verified). Probe1's simpler set showed none; both
  share the base 16-bit idioms (frame, `div bx`, `fwait` FPU).

## Probe12: 16-bit switch: verified

Probe12 (`sw8`) re-confirms TC 3.1's jump table: `shl bx,1` (`d1 e3`) +
`jmp word ptr cs:[table+bx]`, where MSVC 1.52 emits `add ax,ax; xchg bx,ax`.
`shl` scaling is the TC/Watcom-16 family trait; `xchg bx,ax` is
MSVC-1.5x-specific (see README).

## Probe13: 16-bit char/bitfield forms: verified (TC 3.1)

- **`char * 7` = `cbw` + `imul dx`**: `mov al,[bp+4]; cbw; mov dx,7; imul dx`
  (Watcom16: `shl ax,3; sub ax,dx`; MSVC 1.52: plain word ops).
- **Zero-extension via `mov ah,0` / `mov dh,0`**, no `movzx` on the 8086 line
  (`uc_add`: `mov al,[bp+4]; mov ah,0; mov dl,[bp+6]; mov dh,0; add ax,dx`).
- **Byte-in-memory compares**: `c_cmp` = `cmp byte ptr [bp+4],0; jge`
  (signed), `uc_cmp` = `cmp byte ptr [bp+4],0xc8; jbe` (unsigned); char is
  SIGNED (unlike Watcom16's fold).
- **Bitfield set = byte RMW**: `bf_set` uses `and byte ptr [si],0xf8;
  or byte ptr [si],al`.

## Probe14: statement idioms: verified (TC 3.1)

- **`g += 7` adds in memory**: `add word ptr [g],7; mov ax,[g]`, the 16-bit
  analog of bcc32's memory inc; MSVC 1.52 round-trips AX.
- **`a == 0` branches**: `cmp word ptr [bp+4],0; jne; mov ax,1; jmp;
  xor ax,ax` (MSVC 1.52: compare-against-1 + sbb).
- **Ternary `a ? 7 : 13` branches**: `cmp [bp+4],0; je; mov ax,7; jmp;
  mov ax,0xd` (no cmov/sbb trick).
- **64-byte memcpy is a libcall**: `mov ax,0x40; push ax; push [bp+6];
  push [bp+4]; call` (3-arg near call).

## Probe15: 16-bit compares + address forms: verified (TC 3.1)

- **Compares branch with the second operand in memory**: `a < b` =
  `mov ax,[bp+4]; cmp ax,[bp+6]; jge; mov ax,1` (signed `jge`, unsigned
  `jae`, wide-eq `jne`).
- **Wide-literal sums load from memory**: `L"AB"` = `mov si,0; mov ax,[si];
  add ax,[si+2]` (reloc'd absolute), NOT folded.
- **16-bit address form**: `p[i*4+3]` = `shl ax,1; shl ax,1; add ax,3;
  shl ax,1` (no lea-scale).
- **No stack cookies**: plain frame + `sub sp,0x40` + `push si/di`.

## Probe16: TC 2.0 depth: verified

- **TC 2.0 `char * 7` = `cbw` + UNSIGNED `mul dx`** where TC 3.1 uses
  `imul dx` (`mov al,[bp+4]; cbw; mov dx,7; mul dx`): a verified 2.0-vs-3.1
  discriminator for the same source.
- **TC 2.0 keeps the loop pointer IN MEMORY**: `str_len_manual` increments
  `word ptr [bp+4]` where TC 3.1 holds it in SI (`inc si`).
- **TC 2.0 rejects `defined()` in `#if`**: `#if defined(...)` fails with
  "Illegal character '#'" / "Expression syntax" (numeric `#if 1` works).
  Guard-free probe13 compiles; probe14/15 (`#if defined(...)` guards) do not,
  so the probe13 idiom set is the TC 2.0 comparison surface.

## Probe17: conventions + allocator behaviors

- **Probe17 conventions (A2/A8)**: TC 2.0/3.1 LACK the `__fastcall` keyword
  (declaration-syntax error; documented negative); struct returns pass the
  hidden pointer as a far stack arg (I-style). See RULES.md A2/A8.

## Probe22: guild-rule verification (round 19)

- **Probe22 (TC 3.1)**: compiles with `-IZ:\opt\tc31\INCLUDE`; 26 records
  folded (objconv path). See RULES.md E14.

## Probe23: Findings 23-36 shapes (round 20)

TC 3.1 compiled this and the next five probes; the corpus retains their
16-bit records. See RULES.md C27.

## Probe24: Findings 37-43 primitives (round 21)

Word-operation comparison: RULES.md C29.

## Probes 25–28: verification results

See RULES.md C30 (Probe25), F25 (Probe26), C32 (Probe27), and D10 (Probe28).

## Probe29: round-29 markers (TC 2.0/3.1, 16-bit)

- **`idiv` with a `bx` divisor on the new shapes** (`bb 07 00 99 f7 fb`; real
  division for /7 /12 /1000, mirroring Watcom); TC 2.0 `mul dx` (`f7 e2`) vs
  3.1 `imul dx` (`f7 ea`) for `*5`/`*9` (the C16 signedness split); FP via
  `fld; …; ret` with x87 staging; branchy min/max/ternary; byte ops via `8a`
  loads. TC 2.0 vs 3.1 differ on `arr_fwd` loop staging and `mul5_` multiply
  signedness, consistent with C16. See RULES.md.

## Probe30: round-30 markers (TC 2.0/3.1, 16-bit)

- **Real idiv for the new divisors** (`bb N 99 f7 fb`), TC 2.0 `mul dx`
  (`f7 e2`) vs TC 3.1 `imul dx` (`f7 ea`) for ×11/×13, byte ops via `8a`
  loads, branchy everything. See RULES.md.

## Verification

Probes via `rebrew/borland:{3.1,2.0}-win16`: probe1 (`-O1`: `probe.OBJ`,
`borland-2.0/probe.OBJ`) and probe3 (default flags, `#`-free source:
`out3/tc31/probe3_notc.OBJ`, `out3/borland-2.0/probe3_notc.OBJ`; TC 3.1 also
at `-O2`), disassembled with objconv and diffed instruction by instruction;
census compared against the MSVC 1.52 probe (`leave` counts: 0 vs 25).

See [Decompilation idioms](../DECOMP_IDIOMS.md) and the applicable probe 19–30 corpus records.
