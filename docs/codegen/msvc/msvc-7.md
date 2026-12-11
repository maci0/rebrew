# MSVC 7.0: codegen patterns

MSVC 7.0 (VS .NET 2002, CL 13.00.9466). First to emit **`lea esp,[esp]`
loop-alignment nops inside function bodies**; unsigned reciprocal division
shifts `edx` before moving the result to `eax`.

**Profiles:** `msvc-7.0`, `msvc-7.0-rtm`, `msvc-7.0-sp1`; Rich builds 9466 (RTM), 9955
(SP1); linker 7.0.

## Prologue & frame pointer

- Simple `/O2` probes omit the frame pointer and use `[esp+4]` onwards
  for arguments. Probe7 `_seh1` and `_seh2` keep the frame.
- Unoptimized: `55 8b ec`.

## Argument passing

- Direct `[esp+N]` loads; same /O1//O2 wrapper styles as 6.0.

## Register conventions

- Callee-saved `ebx/esi/edi`.
- **Unsigned char sum switches to `movzx`**: `movzx edi, byte ptr
  [ecx+esi]` (`0f b6 3c 31`) where VC 5.0/6.0 emit `mov dl,[mem]; add
  eax,edx`.  Verified in `bsum` (32B vs 33B in 6.0).

## Integer division

- **Shift before moving the result**: `x/3u` → `mov eax,0xAAAAAAAB; mul [esp+4];
  shr edx,1; mov eax,edx`.  `x/10u` → `shr edx,3`, `x/100u` → `shr
  edx,5`. In these unsigned cases, VC 5.0/6.0 move the result first and
  shift `eax`.

## FPU / SSE

- Pure x87 (`fld`/`fadd`, `.rdata` constants): SSE2 default arrives in
  VC 11.0.

## Loops

- **`lea esp,[esp]` (`8d 64 24 00`) loop-alignment nop inside function
  bodies**: 2–3 per optimized function in `bigstack` and `csum`; zero in
  VC 2.0–6.0 probes. The clean "VC 7.0+" marker; the nop *register*
  varies by version (`esp` here, `lea ebx,[ebx]` in places in VC 9.0).
- `dec/jnz` induction, `rep stosd` memset inlining: unchanged.

## String ops

- `rep stosd`/`rep movsd` inlining unchanged.

## Padding & nops

- Adds intra-body `8d 64 24 00`; inter-function padding stays `90`/`8b
  ff`/`8d 74 26 00`. The 2-byte `mov edi,edi` (`8b ff`) pad also appears
  after 7.0, so it is not a 7.0 marker.

## Stack probes

- `mov eax,<size>; call __chkstk`: unchanged.

## Switch dispatch

- Dense jump table, unchanged.

## Optimization fingerprints

- Same wrapper styles.  `csum` (char scan) shows the loop head aligned
  with `8d 64 24 00` at /O2.

## 100% unique to this version

- **None proven per minor** (7.0 and 7.1 match in probe1/probe2: object
  sizes, nops, tails).
- **Shared with 7.1+ (era markers, first appearance in 7.0):**
  - `lea esp,[esp]` (`8d 64 24 00`) loop-alignment nops inside function
    bodies; zero in every VC ≤6.0 probe;
  - the division tails: unsigned `shr edx,N; mov eax,edx` (`c1 ea N 8b
    c2`) and signed `sar edx,N; mov eax,edx; shr eax,31; add eax,edx`
    (`c1 fa N 8b c2 c1 e8 1f 03 c2`); 5.0/6.0 shift the *low* register
    instead (see [msvc-5.md](msvc-5.md));
  - `movzx` for unsigned char loads (5.0/6.0 use `mov dl;add`).
  - **`imul` for constant multiply**; `x*100` → `imul eax,eax,100`
    (`6b c0 64`) and `x*1000` → `imul eax,eax,1000` (`69 c0 e8 03 00
    00`); VC 5.0/6.0 build these from `lea`×5 chains, VC 2.0/4.x use
    a different lea order.  Verified in probe4 (`m100`/`m1000`).
  - **strcmp → tail `jmp strcmp`**: `strcmp(a,b)` compiles to a bare
    `jmp strcmp` (`e9` reloc) from VC 7.0 on; VC 2.0–6.0 push the args
    and `call` + clean up.  Verified in probe4 (`strc`).
  - **tail call `jmp g`**: `return g(x)` compiles to a bare `jmp g`
    (`e9` reloc) from VC 7.0 on (VC 2.0–6.0: `call g; add esp,4; ret`;
    bcc32 also does not tail-call; GCC and Watcom do).  Verified in
    probe5 (`tc`).
  - **`__fastcall` register fusion**: `__fastcall` args `ecx`/`edx`
    fuse via `lea eax,[ecx+edx]` (`8d 04 11`) from VC 7.0 on (VC
    2.0–6.0: `mov eax,[esp+4]` first).  Verified in probe5 (`fc1`).
  - **FP-loop unrolling ×4**: FP accumulation loops peel 4 iterations
    (`cmp esi,4; jl`) from VC 7.0 on; VC 5.0/6.0 keep the tight x87
    loop in st0, VC 2.0/4.x keep the accumulator in memory.  Verified
    in probe8 (`fs1`/`fs2`).
  - **combined divmod**: `x/N + x%N` compiles to a SINGLE division
    (`idiv ecx; add eax,edx` / `div` + remainder arithmetic) from VC
    7.0 on; VC 2.0–6.0 emit TWO separate divisions.  Verified in
    probe9 (`dm3`/`udm3`); the magic-based forms of 8.0+ derive the
    remainder from the quotient.
  - **64-bit compares: direct memory operands**; `__int64` `<`/`==`/
    `!=`/`>=` compare the high and low dwords directly against
    memory (`3b 44 24 10 … 3b 4c 24 0c`, 31B) from VC 7.0 on; VC
    5.0/6.0 load both operands into registers first (35B); VC 4.1
    uses `39 44`-forms.  Verified in probe10 (`i64lt/eq/ne/ge`).
  - **FP libcall args: `fstp`-temp vs `push`-pair**; `floor(a)`/
    `ceil(a)` pass the double via `fld; fstp [esp]` in 7.0 RTM and via
    `push`-pair in 7.0 SP1 (marshalling change).
  - **indirect tail call `jmp [mem]`**; `(*fp)(x)` compiles to a
    bare `jmp [fp]` from VC 7.0 on (VC 2.0–6.0: `call [fp]; add
    esp,4; ret`).  Verified in probe8 (`indirect`).
  - **static-helper inlining at /O2**: small static helpers called
    once/twice/in a loop are inlined from VC 7.0 on;
    VC 2.0–6.0 keep the call at both /O2 and /O1.  Verified in probe12
    (`f1`/`f2`/`fl`).
  - (Not unique: `imul eax,eax,7` for `x*7`; Watcom shares it; the
    `/O1` `lea eax,[eax+eax*2]` for `x*3`; GCC shares it.)
  Distinguish 7.0 from 7.1 via Rich build (9466/9955 = 7.0, 3077/6030
  = 7.1) and linker (7.0 vs 7.10).

## Service packs

- **VC 7.0 SP1 differs from RTM in 32 corpus rows** (the early-probe
  differences below are a subset; VC 8.0 SP1 also differs on probe17
  `_alloc_flags`). See the
  [current corpus comparison](../README.md#machine-readable-corpus-codegen-corpus-json).

- `==`/`!=` FP (`fcmp2` `a==b`, `fc5` `a!=0.0`, `fc8` `a!=b`, `fc9`
  `a==0.0`) switch from two-load `fucompp` (`da e9`) to memory-operand
  `fcomp [mem]` (`dc 5c 24 0c`, 2 bytes shorter).
- FP loops `fs1`/`fs2`/`fs3`/`ff1` and char-array `cb16`: register
  allocation (edx↔ecx swaps, same sizes).
- Stack-probe functions `sp1024`…`sp8192`: scheduling/layout.
- Probe10 FP-libcall marshalling `_fl`/`_cl`.
- **Probe14 `_s64_ret` (64-byte struct return): stack offsets
  (`[esp+0x48]` vs `[esp+0x50]`, same size).**
- Also probe18 `_scan_recipe`, both probe22 constant-memset functions,
  probe23 `_div24`/`_div60`, four probe29 and five probe30 functions,
  taking the 18 differences through probe14 to 32. Matched `/O1` rows are
  identical.
- fucompp is shared by 7.1 and 10.0 (RTM+SP1), fcomp by 2.0–6.0, 8.0 and
  9.0, so the flip is a genuine SP fingerprint: `da e9` = 7.0 RTM,
  `dc 5c 24 0c` = 7.0 SP1.

## Version deltas

- From VC 6.0: `lea esp,[esp]` loop-alignment nops; unsigned division
  shifts `edx` before `mov eax,edx`; `movzx` unsigned char loads. `rep
  stosd` inlining and `/O1`/`/O2` wrappers unchanged.
- To VC 7.1: nothing verified in codegen.

## Probe13: string intrinsics: verified

- **strlen is inlined as a manual scan loop** at /O2: `lea edx,[eax+1];
  mov cl,[eax]; inc eax; test cl,cl; jnz; sub eax,edx`
  (`8d 50 01 8a 08 40 84 c9 75 f9 2b c2`), the 7.0+ form; `repne scasb`
  ends at 6.0.
- **memcmp(8B) keeps `repe cmpsb` (`f3 a6`)** at /O2: 7.0/7.1 are the
  last rep-string versions (8.0+ use a dword-compare loop).

## Probe14: statement idioms: verified

- **64-bit shifts inline `shld`/`shrd`**: `i64 << 4` = `shld
  edx,eax,4; shl eax,4` (`0f a4 c2 04 c1 e0 04`): from 7.0 on
  (shared with GCC/bcc32/Zig; the 5.0/6.0 `jmp __allshl` tail-call
  is MSVC-unique to them).
- **64-byte memcpy = `rep movsd`** (`b9 10 00 00 00 f3 a5`), shared
  by every MSVC version.
- **zero-compare era**: `a == 0` = load + `test` + `setz` at /O2
  (5.0–7.1 form; 8.0+ compares in memory against the zero register).
- **`g_counter++`** round-trips EAX at /O2 (`a1 … 40 … a3`).

## Probe15: setcc + wide literals: verified

- **setcc loads BOTH operands**: `a < b` = register-form `cmp
  ecx,edx; setl al` (the 5.0–7.1 form; 8.0+ compare in memory).
- **wide-literal sums are CONSTANT-FOLDED from 7.0**: `L"AB"[0] +
  L"AB"[1]` compiles to `mov eax,0x83` (`b8 83 00 00 00`); VC 2.0–6.0
  (and bcc32/Watcom/TC) load the literal from memory.  Shared with
  GCC/Zig: family-level era marker.
- **stdcall args load in REVERSE order**: the 5.0–9.0 form.

## Probe16: 64-bit division + C++: verified

- **64-bit division = register-load + 4-push helper call**: the
  5.0–10.0 form (`8b 44 24 10 … 51 52 50 e8`); /O1 uses the compact
  4× memory-push in every version.
- **C++ `new`/`delete` TAIL-JUMP from 7.0**: `new int` = `push 4;
  jmp <operator new>`-style and `delete` = `jmp <operator delete>`
  (the compiler reuses the incoming stack slot; 5.0/6.0 call + ret
  instead).  Vtable dispatch is uniform `mov eax,[ecx]; call [eax]`.

## Probe17: conventions + allocator behaviors

- **Probe17 allocator/conventions**: `-1` register form (`83 c8 ff` + `a3`); zero in EAX; 7.0+ inline the 12-byte sret construction (direct register stores).  See RULES.md A8/B5.

## Probe22: guild-rule verification (round 19)

- **Probe22 (7.0)**: zero-extend becomes `movzx` in every form; C24 uses `sete`+`neg` (register compare); constant-memset 36B unrolls to dword stores, and **7.0 SP1 still emits `rep stosd`** (a J1 SP-difference).  See RULES.md C23/C24/E14/J1.


## Probe23: Findings 23-36 shapes (round 20)

- **Probe23 (7.0)**: **idx7 uses `imul eax,eax,0x1c` (`6b c0 1c`); the 7.x marker**; SIB index-addressing begins (`cmp word [ecx+eax*2],0`); if-conversion via `sete`+`lea`; `argslot` switches to the `push ecx` frame; FPU clamp `fcomp`+`test ah,5`; SP1 differs on `_div24` and `_div60`.  See RULES.md C27/E15/E16/F19/J1.


## Probe24: Findings 37-43 primitives (round 21)

- **Probe24 (7.0)**: **word zero-extend becomes `movzx` (`0f b7 00`)**; size-dispatch dec-chain; in-place and; byte or-mask register round-trip.  See RULES.md C29/F24.


## Probe25: Finding 44 primitives (round 22)

- **Probe25 (7.0)**: branchless clamp via `setle cl; dec ecx; and eax,ecx`; **×589 becomes `imul 0x24d`**; byte-arg zero-extend (`xor;mov cl`); tail-call byte-arg wrappers (`e9`).  See RULES.md C30/C31/E21.


## Probe26: Finding 45 early-return placement (round 23)

- **Probe26 (7.0)**: inline early returns; -1 tail `or eax,-1`.  See RULES.md F25.


## Probe27: Findings 46-50 primitives (round 24)

- **Probe27 (7.0)**: `|=0x1000` becomes `or ecx,0x1000` (`81 c9`); shared fail tail; entry-push.  See RULES.md C32.


## Probe28: decompedia/CODEGEN_PATTERNS claims (round 25)

- **Probe28 (7.0)**: mirrors 6.0 (fadd const, setcc encodings, setne+dec).  See RULES.md D10/C33.

## Probe29: round-29 era markers (7.0)

- **7.0 opens the movzx era**: `bitf_get` `movzx eax,byte ptr [mem]`
  (`0f b6 40 01`, E24); `sat_add` `movzx` pair (C40); `ld24_combine`
  partial movzx (byte 0 only, `0f b6 10`, E25); the 7.0+ magic-division
  tail (`mul; add edx,ecx; sar edx,2`, C37); `fpcmp_lt0` still the
  const-based form.  **7.0 SP1 re-schedules the arithmetic tails**
  (C41): `/7` `/12` `/1000` swap register roles (`mov edx,eax; sar
  eax,N; mov ecx,eax; shr ecx,31; add eax,ecx` vs RTM's `sar edx`),
  `fpcmp_eq0` swaps FP operand order; 4 new shapes join the known
  SP1-difference set.  See RULES.md.

## Probe30: round-30 era markers (7.0)

- **7.0 opens the inline-strlen era** (E26: `8d 50 01 8a 08 40 84 c9
  75 f9`; repne scasb dropped), the **7.0+ magic tails** (C42:
  `sar edx`-form `d1 fa`), **imul for mul11/13/100/1000** (C44), the
  **memory-operand cmp_chain** (F53), `movzx`-adjacent 16-bit bitfield
  still `and 0xffff` (E28; the 16-bit movzx boundary is 8.0),
  loop-body `lea esp,[esp]` alignment (G8).  **7.0 SP1 adds 5 more
  diffs** (C41/C44): div3/5/6/9 magic-tail register-role swaps +
  **mul17 `imul eax,eax,17` (`6b c0 11`) where RTM does `shl 4; add`**.
  See RULES.md.

## Verification

Probe `/O1`/`/O2` via `rebrew/msvc:7.0-win32` (`msvc700_{O1,O2}.obj`);
smoke `msvc-7.0-rtm/t.obj` and `msvc-7.0-sp1/t.obj`.  Census: `lea esp,[esp]`
= 3 at /O2 (0 for every VC ≤6.0 probe), `8b ff` = 2 (operand noise;
see [msvc-6.md](msvc-6.md) for the padding caveat).

See [Decompilation idioms](../DECOMP_IDIOMS.md) and the applicable probe 19–30 corpus records.
