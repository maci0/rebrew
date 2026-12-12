# MSVC 10.0: codegen patterns

MSVC 10.0 (VS 2010, CL 16.00.30319; SP1 = 16.00.40219).  Early probe shared many patterns with VC 9.0; later probes distinguish specific shapes.

**Profiles:** `msvc-10.0`, `msvc-10.0-sp1`; Rich builds 30319, 40219;
linker 10.0.

## Prologue & frame pointer

- `/O2`: no frame pointer for simple functions; `ebp` as scratch in the
  unrolled `bsum` (as in 9.0).

## /GS security cookie

- Same pattern as [msvc-8.md](msvc-8.md)/[msvc-9.md](msvc-9.md):
  `a1 [cookie]; 33 c4; mov [esp+N],eax` prologue + `33 cc; call
  __security_check_cookie` epilogue (verified in `bigstack`, 72B).

## Loops

- Same unrolling as 9.0 (`bsum` 74B-style, `lea ebx,[ebx]` alignment);
  census identical to 9.0: `lea esp,[esp]`=2, `movsx`=2, `movzx`=5.

## Integer division

- Magic + post-shift division: unchanged from
  [msvc-9.md](msvc-9.md) (`0xAAAAAAAB; mul; shr edx,1`).

## FPU / SSE

- Pure x87: unchanged from [msvc-9.md](msvc-9.md); SSE2 arrives in
  VC 11.0.

## String ops / Padding / Switch

- `rep stosd`/`rep movsd`; dense jump tables, as in
  [msvc-9.md](msvc-9.md).

## Stack probes

- `mov eax,<size>; call __chkstk`: unchanged, see
  [msvc-6.md](msvc-6.md).

## 100% unique to this version

These arithmetic and clamp examples, shared by VC 10.0 and 11.0,
distinguish the later era from earlier compilers.

- **Memory-operand `imul` in signed-div magic**: `x/3`, `x/12`, `x/100`
  compile to `imul dword ptr [esp+4]` (`f7 6c 24 04`) with the magic
  constant loaded straight into EAX; VC 5.0–9.0 load the dividend into a
  register first (`mov ecx,[esp+4]; imul ecx`).  Verified in probe2:
  10.0 and 11.0 share the memory-imul form, 5.0–9.0 the register form.
- **`iabs` via cdq**: `x<0?-x:x` compiles to `cdq; xor eax,edx; sub
  eax,edx` (`99 33 c2 2b c2`) in 10.0+ (and, historically, 2.0/4.x);
  VC 5.0–9.0 emit `test eax,eax; jns; neg eax` (`85 c0 7d 02 f7 d8`).
  Verified in probe2: 10.0 and 11.0 share the cdq form.
- **`jns` for the `x<0` test** in clamps: `79` where 5.0–9.0 emit
  `jge` (`7d`); observed in `clamp` (10.0/11.0); micro-scheduling, not
  a strong standalone marker.
- **Service pack:** 10.0 SP1 is codegen-identical to 10.0 RTM (probes
  1–5, /O1 and /O2).  `fcmp2` keeps the `fucompp` style shared with
  7.0 RTM/7.1: the FP-equality style is not a 10.0 marker.
- The 10.0 probe otherwise matches 9.0's codegen (same sizes, census,
  unrolling).  Identity via Rich build 30319/40219 + linker 10.0.

## Version deltas

- From VC 9.0: early probe patterns shared; later probes differ.
- To VC 11.0: SSE2 FP ops appear (addsd/mulsd/divsd/addss alongside
  x87).

## Probe12: static-helper inlining: verified positive

Small static helpers inline at /O2 and /O1 (VC 7.0+ era marker);
10.0 SP1 identical to RTM (SP spot-check).  Verified in probe12 (`f1`/`f2`/`fl`).

## Probe13: string intrinsics + promotion: verified

- **strlen manual scan loop** at /O2 (`8d 50 01 8a 08 40 84 c9 75 f9
  2b c2`), the 7.0+ form.
- **memcmp(8B) dword-compare loop** with `83 e8 04`/`83 c1 04`/
  `83 c2 04` decrement+advance at /O2: the 9.0/10.0 pair (8.0 uses
  an ESI counter, 11.0 a 2-dword + byte-tail form).
- **signed-char compare against the zero register in memory**
  (`33 c0 38 44 24 04 0f 9c c0`): 8.0+ form.

## Probe14: statement idioms: verified

- **64-bit `× 7` inlines a `shld`-based decomposition** (`0f a4 c2 03
  c0 03 c0 03 c0 2b c1 1b d6`): VC 10.0 drops the `__allmul` call
  (5.0–9.0: `6a 00 6a 07 50 51 e8`).
- **`i64` abs is branchless**: `99 33 c2 2b ca 1b c2` (cdq/xor/
  sub) from 10.0 on (cdq-abs extended to 64-bit).
- **zero-compare**: `a == 0` = memory compare against the zero
  register (`33 c0 39 44 24 04 0f 94 c0`), the 8.0+ form.
- **64-byte memcpy = `rep movsd`**: shared by every MSVC version.
- **SP spot-check**: 10.0 SP1 byte-identical to RTM on probe14.

## Probe15: /GS + address forms: verified

- **`/GS` cookie prologue**: `sub esp,0x44; mov eax,[__security_cookie];
  xor eax,esp; mov [esp+0x40],eax` (`a1 <abs> 33 c4 89 44 24 40`),
  the 8.0+ cookie-mix form.
- **address form** (`p[i*4+3]` = `add eax,eax` + `mov eax,
  [ecx+eax*8+0xc]`) the 10.0/11.0 add-self + scale-8 decomposition
  (5.0: lea-scale; 6.0–9.0: shl + scale-1).
- **signed setcc compares in memory**: `cmp ecx,[esp+8]; setl al`,
  the 8.0+ form (shared memory-form with GCC/Zig).
- **stdcall args load in REVERSE order**: the 5.0–9.0 form.
- **SP spot-check**: 10.0 SP1 byte-identical on the probe15 set.

## Probe16: 64-bit division: verified

- **64-bit division = register-load + 4-push helper call** (5.0–10.0
  form, `8b 44 24 10 … 51 52 50 e8`); /O1 uses the compact 4×
  memory-push in every version.  10.0 SP1 byte-identical on probe16.

## Probe17: conventions + allocator behaviors

- Probe17 uses the register form for `-1` stores. At `/O2` the `alloc_addr`
  summation loop saves EBX, EBP, ESI and EDI.

### Probe17 alloc_addr reproduction

This reconstruction takes an array pointer and a count and reproduces all
63 bytes of the VC 10.0 SP1 `_alloc_addr` corpus row with CL 16.00.40219.01
for x86 and `cl /c /O2 probe.c`.

```c
int alloc_addr(int *p, int n)
{
    int i, sum = 0;
    for (i = 0; i < n; ++i)
        sum += p[i];
    return sum;
}
```

The original probe source has not been recovered. The corpus records `/O2`
and the emitted bytes show frame-pointer omission, with EBP holding the
element count. The record does not preserve the full command line or whether
`/Oy` was explicit.

Adding `/Oy-` to the reproduction keeps the two-way unroll. EBP becomes the
frame pointer, EDI holds the count and loop bound, and the compiler reloads
the count after the unrolled loop. EBX, ESI and EDI are saved in addition to
the frame pointer. The loop bytes are identical with the full reported flags
`/c /O2 /Oy- /GS /MT /arch:SSE2 /EHsc /D_ITERATOR_DEBUG_LEVEL=1`.
Under those flags the three [issue #98 probes](https://github.com/maci0/rebrew/issues/98)
also reproduce byte-for-byte. The control saves ESI beyond the EBP frame
save. The two probes that pass the address of a parameter use only the EBP
frame save, including the variant with a local buffer and a `/GS` cookie.

## Probe22: guild-rule verification (round 19)

- **Probe22 (10.0)**: C24 `sete`+`neg` memory-compare era; 36B memset unrolled + GS cookie (`a1 <cookie> 33 c4`); SP1 byte-identical.  See RULES.md C24/E14/J1.


## Probe23: Findings 23-36 shapes (round 20)

- **Probe23 (10.0)**: `idx12` via `lea*3; add; ×8-SIB`, and `idx24` via `lea*3; shl eax,5`; division magic with `imul [mem]` operand; SP1 byte-identical.  See RULES.md C27/C28.


## Probe24: Findings 37-43 primitives (round 21)

- **Probe24 (10.0)**: size-dispatch dec-chain (not sub; 8.0/9.0 only); word compares movzx; SP1 byte-identical.  See RULES.md F24/F23.


## Probe25: Finding 44 primitives (round 22)

- **Probe25 (10.0)**: `clamp_le0` uses `setle cl; dec ecx; and eax,ecx`. `clamp_lt0` uses `sets` (`0f 98`; sign-flag preference); byte-arg movzx.  See RULES.md C30/C22.


## Probe26: Finding 45 early-return placement (round 23)

- **Probe26 (10.0)**: inline early returns; `jns`-based checks; -1 tail or.  See RULES.md F25.


## Probe27: Findings 46-50 primitives (round 24)

- **Probe27 (10.0)**: mirrors 8.0/9.0 (memory or, sub-over-dec); SP1 byte-identical.  See RULES.md C32.


## Probe28: decompedia/CODEGEN_PATTERNS claims (round 25)

- **Probe28 (10.0)**: mirrors 9.0 (mov eax short return, memory compares).  See RULES.md C34.

## Probe29: round-29 era markers (10.0)

- **10.0 returns to the branchless cdq-abs** (`99 33 c2 2b c2`; the
  U-shape, C38, sharing with 2.0/4.1 and 11.0); `fp_f2d` roundtrip;
  fldz-jne fpcmp; %10 magic; `movzx`-chain ld24; memory-add fastcall.
  See RULES.md.

## Probe30: round-30 era markers (10.0)

- **10.0 opens the inline shld era**: `a*5` → `shld`-decomposition
  (`0f a4 ce 02 …`, H6; the __allmul→inline boundary), while keeping
  the 8.0-era lines (% magic, memory-add 64-bit add, movzx bitfield).
  See RULES.md.

## Verification

`/O1`/`/O2` via `rebrew/msvc:10.0-win32`
(`msvc1000_{O1,O2}.obj`); probe2 (`msvc1000_O2.obj`; memory-imul div
magic, cdq-abs, `jns` clamp) diffed against 9.0 and 11.0; smoke
`msvc-10.0/t.obj`, `msvc-10.0-sp1/t.obj`.

See [Decompilation idioms](../DECOMP_IDIOMS.md) and applicable records for probes 19–30.
