# MSVC6 codegen hints

Use only for manual flag selection or to weigh a blocker against further GA.

## Read the codegen before sweeping

These observations came from an MSVC6 C++ project. Use the patterns to choose
a first experiment with `/O2` or `/O1`, then check the result against native
evidence before changing flags, types, or calling conventions.

- `mov eax, [mem]` + `push eax` (or first global load into ECX/EDX instead of EAX) → **/O2-style** in the tested build.
- `push dword ptr [mem]`, `inc word ptr [mem]` (direct memory inc) → **/O1**.
- `mov eax, 1` vs the 3-byte `push 1; pop eax` → /O2 vs /O1 return constant.
- Zeroing a global: `and dword ptr [mem], 0` (7B) is /O1; `/O2` emits `mov dword ptr [mem], 0` (10B).
- Arg cleanup after cdecl: `add esp, 4` (/O2) vs `pop ecx` (/O1); `pop ecx; pop ecx` after a call can mean 2-arg cdecl cleanup.
- `rep stosd`/`repne scasb` with `push N; pop ecx` → **/O1 + /Oi** (`/O1 /Oi /Gd /Oy`). Constant-size `memset` under /Oi inlines to rep-stos (trailing `stosb` after `rep stosd` = size not multiple of 4, or merged adjacent byte write).
- `shr` vs `sar` on a shift → unsigned vs signed index; `(x >> N) * 4` compiling to `sar 0xb; and -4` instead of `shr 0xd` + scale-4 means `int*` indexing, not a shifted multiply.
- Imports must be `__declspec(dllimport)` (declspec FIRST for MSVC6) or the compiler emits `e8` instead of `ff 15 [IAT]`, shifting later branch offsets by one.
- `__int64` returns use EDX:EAX. For a virtual call with a pushed argument and no `add esp,4`, check callee stack cleanup and the rest of the calling convention before choosing `__stdcall`.
- **Post-decrement loops**: `mov r1, r2; dec r2; test r1; jcc` is `while (x-- > 0)`: put the decrement IN the condition. `jne` after the test means `while (m-- != 0)`; a `je` guard means `if (n != 0)`.
- **`movsx reg, byte ptr [mem]`** when passing a char shows sign extension. Inspect the callee before choosing an `int` or `char` parameter.
- **`test ax, imm16` / `and al, imm8` on a 32-bit field**: MSVC6 mask-size optimization; try `unsigned short` field types before giving up.
- **Param-slot spills**: `mov [esp+X], al` then reload + `and eax, 0xff`: parameter reassignment or MSVC reusing a dead param slot for an out-local.

For direct-memory increments such as `inc word ptr [abs]`, try a named global.
A raw address cast can generate a load, increment, and store. Compare the object
with `rebrew test` and verify the raw link when checking for linked EXACT.

When the manual flag guess lands within a few bytes, remaining diffs are usually expression shape (member in a local vs re-read global, control-flow placement); iterate those before the GA.

## Patterns that resisted the tested C forms

These observations came from MSVC6 x86 targets, including `smygb.exe` and
`e2e_32.exe`. Use them to guide experiments and document a blocker when the
tested forms still differ from the reference.

- CRT assembly: `strlen`/`strcpy` word-at-a-time (`0x7efefeff`), `strrchr` (repne scasb + `std`), `_chkstk` probe loop, `_aulldiv`/`_aullrem`. MSVC6 *calls* the library from C, so inline forms are asm.
- SEH prologues (`push -1; push handler; …; mov reg, fs:[0]`) and RtlUnwind helpers: compiler-generated.
- Caller-ebp helpers: `mov reg, [ebp+8]` with no own frame + `ret 4`.
- HeapCreate-style argument push order: the tested C forms produced MSVC6's `cmp/sete/push` sequence instead of the observed order.
- `memset` intrinsic expansion variant: build-specific.
- Register-scheduling class: first-global load register, callee-saved cache vs stack reload, `movzx` vs `xor;mov al`, `and`-before-`sar` ordering, branch layout, frame elimination. Try 2–3 C formulations, then document.

If the function has no source, generate a STUB with `rebrew skeleton 0x<VA>`,
which records SIZE in metadata. Record the observed blocker with
`rebrew blocker set 0x<VA> "<class note>"`.

## GA scoring (lower = better)

| Component | Weight or bonus | Measures |
|-----------|--------|----------|
| Length penalty | 3.0 | `abs(candidate_size - target_size)` |
| Weighted byte differences | 1000.0 | Prologue differences count 3x and missing bytes count once. Supplied relocation offsets exclude those bytes |
| Relocation-normalized byte differences | 500.0 | After masking relocatable fields |
| Mnemonic differences | 200.0 | Via capstone disassembly |
| Prologue bonus | -100.0 | Fixed bonus when all 20 prologue bytes match |

Weights live in `src/rebrew/matcher/core.py` (`WEIGHT_*`) + `src/rebrew/matcher/scoring.py` (prologue weight/bonus); re-check there before tuning against them.

## Declaration-only changes in historical MSVC

In the [MSVC 4.2 control](https://github.com/isledecomp/reprobit/tree/c54b7a48/examples/grind),
one of four declaration shapes reproduced the 137-byte reference body on a
fresh compile. Similar trials left Notepad's `GetPrinterDC` (MSVC 5.0) and
The Guild's `gm_GetEntityTableEntry` (MSVC 6.0 SP5 Processor Pack) unchanged
but altered 12 other functions in the Guild translation unit.

Compile the baseline twice. Try declarations in scratch with the same compiler
and flags. Recompile a winner from scratch and check sibling bodies and
relocations before adopting it.
