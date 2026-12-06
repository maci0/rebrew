# MSVC6 Codegen Patterns

Use these MSVC6 code generation patterns to explain structural byte mismatches
(`**` lines) in `rebrew diff`.

Cross-references: [MATCH_TYPES.md](MATCH_TYPES.md) explains the match status
categories; [GA_MUTATIONS.md](GA_MUTATIONS.md) lists the mutation operators the GA
uses to explore these patterns automatically.
For how each *compiler version* behaves (registers, prologues, division magic,
padding, probes), including non-MSVC toolchains, see the per-version
reference in [codegen/](codegen/README.md).

---

## C89 Source Rules (MSVC6)

MSVC6 implements C89 with Microsoft extensions enabled by default. Keep source
within the selected language mode; the rules below preserve C89 compatibility.

**Variable declarations:**
- Declare ALL variables at the top of each block, before any statements
- No `for(int i=0; ...)`: declare `int i;` separately above the loop

**Comments:**
- Prefer `/* */` for C89 portability. MSVC6 also accepts `//` comments with its
  default Microsoft extensions; `/Za` rejects them. See the
  [Visual C++ 6.0 Language Reference](https://ftpmirror.your.org/pub/misc/bitsavers/pdf/microsoft/visual_c%2B%2B/Visual_C%2B%2B_6.0_1999/Visual_C%2B%2B_6.0_Language_Reference_Vol_5_1998.pdf#page=18),
  printed pages 3-4.

**Unsupported C99 features:**
- No `_Bool`, `restrict`, variable-length arrays, designated initializers

**Calling conventions:**
- Game functions: `__cdecl` (default with `/Gd` flag)
- Win32 API imports: `__stdcall` with `__declspec(dllimport)` for IAT calls;
  plain `__stdcall` prototype (no dllimport) for thunk-style calls
- Symbol decoration: `_funcname` for cdecl, `_funcname@N` for stdcall

**Typical skeleton structure:**

```c
/* Extern declarations for globals */
extern int g_some_global;
extern void *DAT_10035000;

/* Extern declarations for called functions */
extern int __cdecl SomeOtherFunc(int param);

int __cdecl my_func(int param_1, char *param_2)
{
    int result;       /* declare all vars first */
    char *ptr;
    int i;

    ptr = *(char **)(param_1 + 0x5d);
    if (ptr == 0)
        return -1;

    for (i = 0; i < 10; i++) {
        /* loop body */
    }

    result = SomeOtherFunc(*(int *)(param_1 + 8));
    return result;
}
```

---

## Known MSVC6 Codegen Patterns

These patterns affect whether your source produces matching bytes. Check the target
disassembly with `rebrew binary asm show` or `rebrew diff` to determine which apply.

| Pattern | Effect | Solution |
|---------|--------|----------|
| Variable declaration order | Changes register allocation | Match Ghidra's variable order |
| `for` vs `do-while` loops | The loop form can change where the condition is tested. Probe18’s plain `do-while` has no entry test and did not peel | Match the target’s control flow. See [codegen/RULES.md](codegen/RULES.md) F7 for the context-dependent Guild case |
| `char` vs `int` return type | `char` uses `mov al,N` (2B), `int` uses `mov eax,N` (5B) | Match target's return instruction size |
| Store ordering | Controls parameter load scheduling | Match Ghidra's assignment order |
| FPU operand order | `fld [a]; fmul [b]` vs `fld [b]; fmul [a]`, both mathematically equal but produce different bytes | Try swapping the source operands and compare the x87 sequence under the target flags |
| `BOOL retcode = TRUE` | Extends live range, affects register pressure | Initialization at declaration matters |
| Frame pointer (`push ebp; mov ebp,esp`) | Indicates `/Oy-` flag needed | Check prologue for `push ebp` |
| Switch with jump table | Table may follow the function body | Compare the stored function extent; table bytes within that span are not automatically ignored. Audit tables outside it separately |
| `signed` vs `unsigned` shift | `(int)x >> n` = `sar`, `(unsigned)x >> n` = `shr` | Check target's shift instructions |
| `>= N` vs `> N-1` constants | `x >= 1` → `cmp ecx,1; jl` (exact constant); `0 < x` → `test ecx,ecx; jle` (optimized away) | Compare the emitted threshold and branch opcode under the target flags |
| `<= 0` vs `< 1` encoding | `<= 0` → `test reg,reg; setle` (2B test); `< 1` → `cmp reg,1; setl` (3B cmp) | `<= 0` saves 1 byte; check target for `test` vs `cmp ,1` |
| Byte param zero-extend | `mov dl,[reg+off]` vs `xor edx,edx; mov dl,[reg+off]`: compiler decides based on register liveness | Liveness-dependent: try the measured C shapes first ([codegen/RULES.md](codegen/RULES.md) C23 and E21, the `mut_preinit_byte_load` and `mut_call_prototype_view` mutations); an unresolved gap is a limit of the shapes tried on that function |
| `if/else` nesting order | First checked condition becomes the fallthrough path; reversing nesting changes branch targets | Match the original nesting order exactly: `if (ptr != NULL)` first, not `if (ptr == NULL) { } else` |
| `unsigned char *` vs `char *` | Signedness affects sign or zero extension. Register liveness affects the instruction sequence | Compare the target sequence and see C23 in the [codegen rules](codegen/RULES.md) |
| Short vs near conditional branch | `jne rel8` (2B) reaches −128 to +127 bytes from the instruction end. `jne rel32` (6B) reaches farther with the same condition | Reorder blocks to reduce branch distance |
| `if (x == -1) return -1;` idiom | MSVC 2.0/4.1 use the `inc/sbb` family. The MSVC6 `probe28` corpus emits identical bytes for this form and `(x != -1) - 1`: 12B with `/O1`, 14B with `/O2` | Neither spelling is inherently shorter; compare the actual function and surrounding context. See [codegen/RULES.md](codegen/RULES.md) F25 |
| `memcpy()` inlining | `memcpy()` inlines to `rep movsd/movsw/movsb`; explicit loops do NOT | Use `memcpy()` when target has `rep movs`; never hand-roll byte loops |
| `goto` for shared error tail | `goto label;` at end of if-block controls block ordering in output | Use `goto` to merge duplicate return paths and match block layout |
| Eliminating intermediate pointers | Removing a temp pointer var in loops can fix register allocation | If loop uses extra callee-saved reg, try inlining `arr[i].field` directly |
| `__stdcall` without `__declspec(dllimport)` | Produces `CALL thunk` instead of `CALL DWORD PTR [IAT]` | For Winsock/DLL imports, declare as plain `__stdcall` prototypes |

---

## Compiler Flag Knobs

When the pattern table doesn't explain the mismatch, try these flag combinations
with `rebrew match run`:

| Module | CFLAGS | Notes |
|--------|--------|-------|
| GAME | `/O2 /Gd` | Full optimization, cdecl calling convention |
| MSVCRT | `/O1` | Size optimization. Some need `/O1 /Oy-` (frame pointer) or `/O1 /Oi` (intrinsics) |
| ZLIB | `/O2` | Full optimization (no `/Gd` needed; zlib uses default cdecl) |

MSVC-style profiles default to `[compiler].base_cflags = "/nologo /c /MT"`.
POSIX profiles default to an empty string. See [compiler configuration](CONFIG.md#compiler-configuration).

Common knobs: `/O1` vs `/O2` (size vs speed), `/Gd` (cdecl), `/Oy` vs `/Oy-`
(frame pointer omission), `/Oi` (intrinsics), `/Gy` (COMDAT).

---

## SEH (Structured Exception Handling) Helpers

SEH helper functions in MSVCRT are **not matchable from pure C89 source**. These
functions manipulate the exception handling frame directly in ways outside
standard C89. MSVC SEH extensions can generate their own frame setup.

**Identified SEH helpers (example from a typical target binary):**

| VA | Size | Name | Description |
|----|------|------|-------------|
| 0x1001e726 | 24B | `__local_unwind2` | Core unwinder for local exception frames |
| 0x1001e899 | 27B | `FUN_1001e899` | SEH frame restore helper |
| 0x1001e8ba | ~20B | `FUN_1001e8ba` | Exception filter helper |

**Why they're unmatchable:**

1. **Frame pointer manipulation**: These functions load `ebp` from a saved value in
   an exception frame structure, not from the normal stack:
   ```asm
   push ebp
   mov ecx, [esp+8]      ; get frame pointer from parameter
   mov ebp, [ecx]        ; load ebp from exception frame - NOT possible in C
   mov eax, [ecx+0x1c]   ; get saved value
   push eax
   call __local_unwind2
   ```

2. **Non-standard control flow**: SEH functions use `ret N` (stack-cleaning return)
   with custom calling conventions that don't match `__cdecl` or `__stdcall`.

3. **Exception registration manipulation**: These functions directly modify the Windows
   exception registration chain (`fs:[0]`), which cannot be done portably in C.

Confirm whether the CRT supplies these helpers before adding game C. Check
the linked archive when available. See [library matching](CLI.md#rebrew-library-match)
and [parked functions](MATCH_TYPES.md#skip).

**Verification pattern**: If a function:
- Loads `ebp` from `[reg]` or `[reg+offset]` instead of `mov ebp, esp`
- Uses `ret N` with N > 0 but isn't `__stdcall`
- References `fs:[0]` or exception-related structures
- Has `__local_unwind` or `except` in the call graph

These are clues to check against the runtime code and calling convention.

> The todo start-work collectors use `detect_unmatchable` in `naming.py` to
> skip functions starting with `mov eax, fs:[0]` (`64 A1 00 00 00 00`).
> Treat this as a heuristic. The VC 2.0 and 4.1 Probe7 `_seh1` rows show
> the same prefix in C compiled with MSVC SEH extensions.

---

## Non-Matchable Functions

> Use `rebrew todo --category start-function` to list new function candidates
> after the collector applies its heuristics.

- **IAT thunks**: 6-byte `jmp [addr]` stubs, not C code
- **ASM builtins**: `memset`, `strcmp`, `strstr`, `strchr`, `strlen`, `strncpy`,
  `strpbrk`, `strcspn`, `__local_unwind2`, `__aulldiv`, `__aullrem`; hand-written assembly
- **Single-byte stubs**: `ret` alignment padding, not real functions
- **SEH helpers**: see section above

---

## Reference Sources for CRT / Library Functions

| Source | Example location | Use for |
|--------|----------|---------|
| MSVC6 CRT source | `toolchain/msvc/6.0-win32/VC98/CRT/SRC/` under the project root | Heap, I/O, startup functions |
| CRT source (extended) | github.com/shihyu/learn_c/tree/master/vc_lib_src/src | Missing CRT files |
| zlib 1.1.3 | `references/zlib-1.1.3/` | All zlib functions |

`rebrew cfg detect-crt show` recognizes the project layout above. For CRT
sources kept elsewhere, set the target's
[`crt_sources`](CONFIG.md#what-the-config-loader-provides) explicitly.
Use `rebrew library crt-match` to find the reference source:

```bash
rebrew library crt-match 0x<VA>
rebrew library crt-match --all --fix-source
```
