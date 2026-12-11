# GA mutation engine reference

The genetic algorithm (GA) explores MSVC6 code generation with **128 built-in C
source mutation operators**. Each transforms syntactically valid C89 source into
a candidate, which the GA compiles with the configured backend and scores by
function bytes against the target.

Operators live in [`mutations/`](../src/rebrew/matcher/mutations/) (`basic`,
`structural`, `logical`, `codegen`, `pragmas`, plus `runtime` helpers and
`queries`), assembled into
`ALL_MUTATIONS` by [`matcher/mutator.py`](../src/rebrew/matcher/mutator.py).
They use [tree-sitter](https://tree-sitter.github.io/) AST queries (new
operators must be tree-sitter-only); a few older ops keep regex for
multi-statement patterns predating the query migration.

---

## How the GA works

```
Source (.c) ──→ mutate_code(source, rng, track_mutation=True)
                  ├─ Pick random mutation from ALL_MUTATIONS (128 built-ins plus extensions)
                  ├─ Apply AST-level transform to source text
                  ├─ Reject obvious syntax errors (quick_validate)
                  └─ Return (mutated_source, mutation_name) or (source, "none")
                        │
                        ▼
                  build_candidate_obj_only(source, ...)   # default; linked-exe uses build_candidate
                  ├─ Check in-memory same-run memo and, for image-less profiles, the shared compile cache
                  ├─ Compile through the configured backend, such as CL.EXE in an MSVC image
                  ├─ parse_obj_symbol_bytes() → extract function bytes + relocs
                  └─ Return BuildResult {ok, obj_bytes, reloc_offsets}
                        │
                        ▼
                  score_candidate(candidate_bytes, target_bytes, relocs)
                  ├─ Mask relocation slots, align mnemonics
                  ├─ Byte-level + mnemonic-level similarity
                  └─ Return Score (lower = better; exact is 0, or -100 with
                     the prologue bonus; EXACT_SCORE_THRESHOLD = 0.1)
                        │
                        ▼
                  [Repeat: mutate → compile → score for N generations]
```

### Key mechanics

- **Population**: candidate pool (default 64) evolved over generations
- **Selection**: the top `elitism` distinct candidates carry over unchanged; a child already in the next generation is dropped. Parents are drawn by tournament (best of 3) from the whole scored population, so breeding is not bottlenecked on the elite
- **Mutation**: a selected child receives [one or more mutations](#multi-mutation). The per-child rate rises 0.05 per generation without a new best, up to +0.25, never past 0.95
- **Crossover**: line-level: one parent's prefix joined to the other's suffix at a cut where their lines align (rapidfuzz `LCSseq`), so a changed line count never drops or repeats a line
- **Scope**: mutations query only the target function, located afresh in each source
- **Stagnation**: after half the stagnation budget (20 generations by default) without improvement, a quarter of the population is reseeded from the seed, at most twice per run; the run stops after 40 flat generations
- **Caching**: the same-run memo is an in-memory dict. Native (image-less) toolchains also reuse the shared compile cache (`.rebrew/compile_cache/`) across runs; image-backed candidates compile in a fresh directory and skip it.

### Measuring a change to the GA loop

Judge a change by recovery, not one run. Take already-matching functions, apply a few seeded `mutate_code` steps to each, keep and save perturbations that compile but miss, then run `BinaryMatchingGA` on every saved seed with old and new code: same `rng_seed`, population, generations, flags, `compile_cache=None`. Compare best score and whether and when each run reached `EXACT_SCORE_THRESHOLD`, over at least three seeds: across seeds, one version's best on a hard function varied 2–11×.

Measured for the 2.7.0 scope, crossover, elite, and operator fixes (guild-rebrew `server.dll`, msvc-6.0-sp6, 8 functions of 97–197 bytes, 3 perturbation steps, population 32, 30 generations; the new code's seed-1 run predates the byte-offset scope fix): on seed 1, 4 functions recovered in generation 0 with both versions, except one that took the old code 1 generation; on the 4 harder ones over seeds 1–3, each version won 5 of 12 pairs (2 ties) and reached 2 exact recoveries. No search-quality change is measurable at that size; the fixes rest on their correctness tests.

---

## Mutation categories

Tables group search operators by targeted code generation. A byte score
measures agreement with the target; review candidate behavior before using a
transform as a source refactor (for example replacing a conditional assignment with
`&=` can change which bits survive).

### 1. Commutative & logic rewriting

MSVC6 codegen is noncommutative: swapping operands changes register allocation
and instruction selection.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_swap_eq_operands` | `a == b` → `b == a` | Changes which value the `cmp` instruction uses as source vs destination |
| `mut_swap_ne_operands` | `a != b` → `b != a` | Same as `==` for inequality comparisons |
| `mut_swap_or_operands` | `a \|\| b` → `b \|\| a` | Changes short-circuit evaluation order: affects branch layout and fall-through |
| `mut_swap_and_operands` | `a && b` → `b && a` | Same as `\|\|`: different short-circuit order means different jump targets |
| `mut_reassociate_add` | `(a + b) + c` → `a + (b + c)` | Reassociation changes intermediate register lifetimes |
| `mut_demorgan` | `!(a && b)` ↔ `(!a \|\| !b)` | De Morgan's law: produces different branch structure in the compiled output |
| `mut_commute_float_operands` | `a * b` → `b * a` (float context) | MSVC6 float operations are **not** commutative at the codegen level due to x87 FPU stack ordering |
| `mut_commute_bit_or` | `a \| b` → `b \| a` | Swapping bitwise OR operands changes temporary register allocation order (left-to-right eval) |
| `mut_commute_bit_and` | `a & b` → `b & a` | Same as `\|`: different register gets the first operand computation |
| `mut_commute_bit_xor` | `a ^ b` → `b ^ a` | Same as `\|` and `&`: XOR operand order affects scratch register assignment |
| `mut_commute_add_general` | `(w >> 8) + (w << 8)` → `(w << 8) + (w >> 8)` | Generalized `+` swap for arbitrary sub-expressions: discovered via **SwapBytes** |
| `mut_commute_mul_general` | `(a + 1) * (b + 2)` → `(b + 2) * (a + 1)` | Generalized `*` swap for complex expressions beyond simple identifiers |

### 2. Comparison & Boolean

Comparison idiom changes that yield different instruction sequences (for example
`test` vs `cmp`, `setz` vs `setnz`).

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_flip_eq_zero` | `x == 0` ↔ `!x` | `cmp eax, 0` vs `test eax, eax`: different encodings, different byte sizes |
| `mut_flip_lt_ge` | `a < b` ↔ `!(a >= b)` | Negated comparisons invert the jump condition (`jl` vs `jge`), changing branch layout |
| `mut_comparison_boundary` | `a < b` ↔ `a <= b - 1` | Boundary adjustment changes the immediate operand in `cmp` instructions |
| `mut_toggle_bool_not` | `!!x` → `x` | Double-negation removal: removes an unnecessary `test`/`setnz` sequence |
| `mut_negate_condition` | `if (a > b)` → `if (!(a > b))` | Wrapping in negation swaps the if/else fall-through direction |

### 3. Control flow

Branch and goto changes affecting MSVC6 basic block layout and jump threading.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_swap_if_else` | Swap if/else bodies, negate condition | Reverses fall-through direction: the "likely" path changes |
| `mut_reorder_elseif` | Swap two branches in else-if chain | Changes the order of comparisons and branch targets |
| `mut_extract_else_body` | `if (a) { X } else { Y }` → `if (!a) { Y; return; } X` | Converts to early-exit (guard clause) pattern: eliminates a branch entirely |
| `mut_guard_clause` | Full if/else → negated guard + fall-through | Changes which path is the "common" (no-jump) path |
| `mut_hoist_return` | `return expr;` → `ret = expr; goto end;` | Accumulate return value in a variable + single return point: changes stack usage |
| `mut_sink_return` | `ret = expr; goto end;` → `return expr;` | Inverse: direct returns reduce register pressure |
| `mut_return_to_goto` | `return 0;` → `goto ret_false;` | Explicit goto to a label: changes basic block structure |
| `mut_goto_to_return` | `goto ret_false;` → `return 0;` | Inverse: direct return instead of goto |
| `mut_while_to_goto_loop` | `while (cond) { body }` → label + explicit `if/goto` | Explicit forward exit and backward jump to the loop label |

### 4. Loop transforms

Loop forms produce different prolog/test/branch patterns; MSVC6 emits
measurably different code for `while`, `do-while`, `for`, and loops with or
without `break`.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_for_to_while` | `for(init; cond; inc)` → `init; while(cond) { body; inc; }` | `for` and `while` generate different loop header placement |
| `mut_while_to_for` | `while(cond) { body }` → `for(; cond;) { body }` | Inverse: `for` form may inline the update |
| `mut_while_to_dowhile` | `while(c)` → `if(c) do { } while(c)` | Do-while puts the condition at the bottom: loop body is the fall-through path |
| `mut_dowhile_to_while` | `do { } while(c)` → `while(c) { }` | The entry test can skip the first iteration |
| `mut_duplicate_loop_body` | Loop body × 2 (manual unrolling) | Adds a second body copy and changes the loop-control sequence |
| `mut_invert_loop_direction` | `for(i=0; i<n; i++)` → `for(i=n-1; i>=0; i--)` | Reversed iteration changes comparison and the `dec`/`jns` vs `inc`/`jl` pattern |
| `mut_remove_loop_break` | Remove `break;` from loop body | Discovered via **HandleCommDlgError**: removing `break` matches MSVC6's fall-through branch layout |
| `mut_add_loop_break` | Insert `break;` at end of loop body | Inverse: adding `break` creates an explicit loop exit branch |

### 5. Ternary & branch folding

Switching between `? :` and `if/else` can change branch layout; MSVC6 can use
branchless arithmetic such as `sbb` for some constant selections.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_if_to_ternary` | `if (c) x = a; else x = b;` → `x = c ? a : b;` | The ternary can change branch layout or enable branchless arithmetic |
| `mut_ternary_to_if` | `x = c ? a : b;` → `if (c) x = a; else x = b;` | Inverse: branch-based may be preferred for complex expressions |
| `mut_if_false_to_bitand` | `if (!e) v = FALSE;` → `v &= e;` | Bitwise AND avoids a branch entirely: single `and` instruction |
| `mut_bitand_to_if_false` | `v &= e;` → `if (!e) v = 0;` | Inverse: explicit branch may match target's codegen |
| `mut_if_else_call_to_ternary_arg` | `if (c) F(a, X); else F(a, Y);` → `F(a, c ? X : Y);` | Discovered via **NpPrintDlgProc**: collapsing into ternary arg reduces AST use-count, stopping MSVC6 from enregistering `hwnd` into ESI |
| `mut_ternary_arg_to_if_else_call` | `F(a, c ? X : Y);` → `if (c) F(a, X); else F(a, Y);` | Inverse: split back out when ternary produces worse register allocation |

### 6. Cast & type manipulation

Type changes affect register width, sign extension, and zero extension.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_add_cast` | Wrap expression in `(BOOL)` or `(int)` | Explicit casts force `movsx`/`movzx` or `test`+`setnz` sequences |
| `mut_remove_cast` | Strip `(TYPE)` cast | Removing a cast lets the compiler choose its own widening strategy |
| `mut_toggle_signedness` | `int` ↔ `unsigned int` | Changes sign-extension (`movsx` vs `movzx`) and comparison instructions (`jl` vs `jb`) |
| `mut_toggle_char_signedness` | `char` ↔ `unsigned char` | Byte-width sign-extension differences in MSVC6 |
| `mut_change_return_type` | `int` ↔ `BOOL` ↔ `void` etc. | Return type affects whether `eax` is explicitly set on all paths |
| `mut_widen_local_type` | `short` ↔ `int`, `BYTE` ↔ `DWORD` | Type width changes affect register sizing and memory access patterns |
| `mut_retype_local_equiv` | `int` → `DWORD` → `long` → `char*` (cycle) | Same-size type cycling influences MSVC6's internal register weighting heuristics |

### 7. Variable layout & declaration order

Swapping declarations can change which variable gets which `[ebp-N]` offset.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_swap_adjacent_declarations` | Swap two adjacent `TYPE var;` lines | Different stack offset assignments change `mov [ebp-X]` encoding sizes |
| `mut_reorder_declarations` | Swap any two declarations in compound body | Broader reordering for larger stack frame permutations |
| `mut_split_declaration_init` | `int x = 5;` → `int x; x = 5;` | Split init moves the assignment later: changes register pressure at declaration point |
| `mut_merge_declaration_init` | `int x; x = 5;` → `int x = 5;` | Inverse: merged init may allow immediate folding |
| `mut_swap_adjacent_stmts` | Swap two adjacent assignment statements | Statement reordering changes register lifetimes and available registers |

### 8. Expression rewriting

Algebraically equivalent rewrites yielding different instruction sequences.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_compound_assign_toggle` | `x = x + n` ↔ `x += n` | Compound assignment may use `add [mem], imm` vs `mov reg, [mem]; add reg, imm; mov [mem], reg` |
| `mut_postpre_increment` | `i++` ↔ `++i` / `i--` ↔ `--i` | Post-increment may need a temp register to preserve the old value |
| `mut_xor_zero_toggle` | `x = 0` ↔ `x ^= x` | `xor eax, eax` (2 bytes) vs `mov eax, 0` (5 bytes): different instruction encodings |
| `mut_zero_to_bitand` | `x = 0` ↔ `x &= 0` | `and [mem], 0` vs `mov [mem], 0`: triggers different instruction form when register is known zero |
| `mut_add_redundant_parens` | `x` → `(x)` | Redundant parens should be no-ops but can change AST structure in edge cases |
| `mut_fold_constant_add` | `a + 1 + 1` → `a + 2` | Constant folding reduces instruction count |
| `mut_unfold_constant_add` | `a + 4` → `a + 1 + 1 + 1 + 1` | Unfolding may produce different `inc`/`add` sequences |
| `mut_combine_ptr_arith` | `p = p + 2; p = p + 3;` → `p = p + 5;` | Merging consecutive pointer additions drops an `add`/`lea` |
| `mut_split_ptr_arith` | `p = p + 6;` → `p = p + 3; p = p + 3;` | Splitting a constant addition can change register choice and scheduling |

### 9. Pointer & array access

Pointer/array idioms map to different x86 addressing modes
(`[base + index*scale + disp]`).

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_change_array_index_order` | `a[i]` → `i[a]` | Same address with base and index swapped |
| `mut_struct_vs_ptr_access` | `p->field` → `(*p).field` | Same access spelled as an explicit dereference |
| `mut_array_to_ptr_arith` | `p[i]` → `*(p + i)` | Array syntax uses scaled indexing; pointer arithmetic may use `lea` + `mov` |
| `mut_ptr_arith_to_array` | `*(p + i)` → `p[i]` | Inverse: array form uses built-in scaling |
| `mut_decouple_index_math` | `a[i*4+j]` → `tmp = i*4+j; a[tmp]` | Breaking `lea` folding by computing the index in a separate register |

### 10. Calling convention & parameters

Call mechanics directly affect prologue/epilogue code and parameter passing.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_toggle_calling_convention` | Add/remove `__cdecl`/`__stdcall`/`__fastcall` | `__stdcall` callee-cleans (uses `ret N`); `__cdecl` caller-cleans (uses `add esp, N`) |
| `mut_change_param_order` | Swap two parameter declarations | Changes which parameter is at which stack offset (`[ebp+8]`, `[ebp+C]`, ...) |
| `mut_pointer_to_int_param` | `void* p` → `int p` | Changes parameter width and sign-extension behavior |
| `mut_int_to_pointer_param` | `int p` → `char* p` | Inverse: pointer type enables dereference optimization |
| `mut_register_param` | Add `register` to function parameter | Discovered via **HandleSetupFlag**: `register LPCWSTR lpCmdLine` forces param into ESI, suppressing `push ebp` frame entirely |
| `mut_unregister_param` | Remove `register` from function parameter | Inverse: let the compiler decide register allocation for the parameter |

### 11. Stack frame manipulation (MSVC6-specific)

MSVC6 has stack frame decision thresholds; adding or removing stack variables
can cross them.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_inject_dummy_var` | Insert unused `int __dummy_N;` | Grows the stack frame past 4/8/16-byte alignment thresholds, changing prologue code |
| `mut_inject_dummy_array` | Insert unused `char __pad_N[K];` | Larger padding: pushes past bigger alignment boundaries |
| `mut_scope_variable` | Move declaration into `{ }` nested block | Variables in nested scopes may share stack slots (MSVC6 reuses space) |
| `mut_inject_block_register` | Wrap loop/stmts in `{ register int _reg_N; ... }` | C89 block-scoped register delays allocation, rotating ESI/EDI/EBX assignment |

### 12. Register pressure (MSVC6-specific)

MSVC6's register allocator has exploitable `volatile` and `register` behaviors.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_toggle_volatile` | Add/remove `volatile` on local | `volatile` forces stack spills: the variable is always loaded/stored through memory |
| `mut_volatile_access` | `*(T*)p` → `*(volatile T*)p` (and back) | Qualifies one *access* rather than the declaration. The store stops sinking past the computation producing the value (`fstp [eax]; add eax,0xc` vs `add eax,0xc; fstp [eax-0xc]`), and a qualified load keeps the memory-operand fold from collapsing a compare: levers a declaration-level qualifier cannot reach |
| `mut_hoist_repeated_deref` | `*(T*)0xADDR` used N times → `void *_p = *(T*)0xADDR;` + use `_p` | Repeated absolute derefs re-read memory N times; hoisting keeps the pointer live in a register: the MSVC6 `mov eax,[mem]; test eax,eax` form (campaign finding: smygb 0x401370 register-only gap) |
| `mut_add_register_keyword` | Add `register` to local variable | Hints to use ESI/EDI/EBX: MSVC6 respects this hint strongly |
| `mut_remove_register_keyword` | Remove `register` from local | Let compiler choose: may use stack instead |
| `mut_swap_register_keywords` | Swap `register` between two locals | Changes ESI vs EDI assignment: different register encoding sizes |
| `mut_add_volatile_intermediate` | `a = expr;` → `volatile tmp = expr; a = tmp;` | Forces an intermediate stack spill, breaking register chains |
| `mut_reorder_register_vars` | Reorder `register` variable declarations | Declaration order can change the assignment of ESI, EDI, and EBX |
| `mut_inject_dummy_registers` | Inject 1–3 dummy `register int` locals | Consumes volatile registers (eax/ecx/edx) so real variables land in ESI/EDI/EBX, changing the prologue/epilogue push/pop sequence and code layout |

### 13. Zero-extension patterns (MSVC6-specific)

Byte-width zero-extension tricks MSVC6 uses.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_preinit_byte_load` | `int val = 0; val = *p;` before byte loads | Triggers `xor reg, reg` before `mov al, [mem]`: pre-clearing the full register |
| `mut_cast_to_bitmask` | `(BYTE)x` → `x & 0xFF` | Explicit bitmask vs cast: may produce `and eax, 0FFh` instead of `movzx` |

### 14. Branch merging (MSVC6-specific)

Moving code between if/else branches and surrounding context changes how MSVC6
merges or splits return paths.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_hoist_common_tail` | Move identical last statement out of both if/else branches | Discovered via **GetPrinterDC**: hoisting `MessageBoxW` let the compiler merge return paths into a single epilogue |
| `mut_sink_common_tail` | Move post-if/else statement into both branches | Inverse: duplicating into branches may improve instruction cache locality |

### 15. Temporary variables & aliasing

Adding or removing temporaries changes the allocator's view of value lifetimes.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_introduce_temp_for_call` | `f(g(x))` → `tmp = g(x); f(tmp);` | Separating the call forces the return value into a specific register before the outer call |
| `mut_remove_temp_var` | `tmp = expr; var = tmp;` → `var = expr;` | Removing the temp reduces register pressure: one fewer live variable |
| `mut_introduce_local_alias` | `var = id;` → `alias = id; var = alias;` | Extra alias adds a register copy that may spill to stack |
| `mut_extract_condition_to_var` | `if (complex)` → `int cond = complex; if (cond)` | Forces the condition into a variable: may change branch vs `test` patterns |

### 16. Accumulator & return patterns

Ways to structure "check and return" patterns.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_early_return_to_accum` | `if (!e) return 0;` → `ret &= e;` | Replaces branches with bitwise AND accumulation: branchless validation chains |
| `mut_accum_to_early_return` | `ret &= e;` → `if (!e) return 0;` | Inverse: early return may be faster for common failure cases |

### 17. Switch/case transforms

MSVC6 `switch` codegen varies sharply with case density, ordering, and
structure.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_reorder_switch_cases` | Swap two `case` clauses | Case ordering can change the layout of the dispatch and case bodies |
| `mut_switch_to_if_chain` | `switch (x) { case A: ... }` → `if (x == A) { ... }`; stacked labels share one branch. Skipped when a case falls through or a `break` before its last statement leaves the switch | If-chain avoids jump table overhead for sparse switches |
| `mut_if_chain_to_switch` | `if (x == A) ... else if (x == B)` → `switch (x) { ... }` | Inverse: switch enables jump table optimization |
| `mut_split_switch` | Split switch into two nested switches by range | Reduces jump table size: may use binary search instead |
| `mut_move_switch_default` | Move `default:` to top or bottom | Changes fall-through behavior and default path optimization |
| `mut_switch_add_explicit_default` | Add `default: break;` if missing | Explicit default may change jump table generation |
| `mut_switch_break_to_return` | `case X: ...; break;` → `case X: ...; return;` | Direct return avoids the break-to-end jump |

### 18. Condition splitting & merging

Transforms on compound boolean conditions.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_split_and_condition` | `if (a && b)` → `if (a) { if (b) }` | Splits lazy AND into nested ifs: different short-circuit behavior |
| `mut_split_or_condition` | `if (a \|\| b)` → `if (a) { ... } else if (b) { ... }` | Splits lazy OR into else-if chain |
| `mut_merge_nested_ifs` | `if (a) { if (b) }` → `if (a && b)` | Inverse of split: merges back into compound condition |

### 19. Miscellaneous

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_insert_noop_block` | Insert `if (0) {}` before a statement | Dead code that MSVC6 may not fully eliminate: changes basic block boundaries |
| `mut_loop_condition_extraction` | Extract loop condition to a temp variable | Forces the condition evaluation outside the loop header |
| `mut_wrap_in_else` | `if (c) { X } Y;` → `if (c) { X } else { Y; }` | Wrapping the fall-through in an explicit else changes branch structure |
| `mut_toggle_dllimport` | Add/remove `__declspec(dllimport)` on extern | Essential for Win32 API calls: produces direct IAT jumps vs thunks |
| `mut_memcpy_to_loop` | `memcpy(d, s, N)` → explicit byte-copy loop | Inline loop vs library call: completely different codegen |
| `mut_loop_to_memcpy` | Explicit byte-copy loop → `memcpy()` | Inverse: library call may be more compact |

### 20. MSVC6 codegen quirks

Targeted MSVC6 codegen behaviors: De Morgan branch inversion, stack frame
padding, argument evaluation order.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_invert_if_else` | `if (a == b) { X } else { Y }` → `if (a != b) { Y } else { X }` | Negates the comparison operator and swaps bodies. Changes `je`/`jne` branch direction, changing the fall-through path |
| `mut_dummy_stack_vars` | Insert `volatile int __pad_N = 0;` at function top | Grows stack frame past MSVC6 alignment thresholds (4/8/12/16/20/24/32/48/64 bytes), changing prologue strategy between `push ecx`/`push edx` and `sub esp, N` |
| `mut_extract_complex_args` | `F(g(x), a+b)` → `tmp1 = g(x); F(tmp1, a+b);` | Extracting nested calls and complex expressions from function arguments changes C evaluation order, which MSVC6 respects strictly: affects which value is in which register at the `push` sequence |

> Note: `mut_loop_convert` was removed: it duplicated
> `mut_while_to_dowhile`/`mut_for_to_while`/`mut_while_to_for`, and its
> do-while → while branch silently changed semantics.

---

### 21. Constant tuning

Adjust numeric literals (field offsets, sizes, magic numbers) by small deltas.

| Mutation | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_tweak_integer_literal` | `+ 0x70` → `+ 0x6c` (small ±deltas) | Without this mutation the GA can never FIX a wrong constant: structural mutations leave an off-by-N offset stuck at the seed score forever (a broken field offset plateaued at 5000 for 960 evals).  Small-biased deltas (±1/±2/±4/±8/±0x10) cover the off-by-N mistakes decompilation actually makes; hex vs decimal radix is preserved.  With it, the same search converges to `exact: True`. |
| `mut_materialize_constant` | `x + 0x1000` → `int _mk_N = 0x1000;` + `x + _mk_N` | A literal folds into an immediate; a named local must be materialized into a register first.  The local's *width* is the lever (at most 0xff `unsigned char`, at most 0xffff `unsigned short`, else `int`), matching a byte-wide comparison against `0xff` that an immediate `cmp byte ptr [mem], 0xff` cannot express.  The declaration is hoisted to the function body top (C89); literals where C requires a constant expression (case labels, enum values, array bounds, bitfield widths, `static` initializers) are skipped. |

---

### 22. Pragma levers (`#pragma optimize` / `intrinsic` / `check_stack` / `auto_inline`)

Source-level pragmas changing one function's codegen: switches compiler flags
cannot reach, and a separate GA search dimension (flags are per-compile;
pragmas are per-function and coexist with any flag set).

**Research basis** (MSVC 6.0 documentation; `#pragma optimize("", off)`, a
staple of MSVC decompilation, appears in ~24k GitHub repos):

| Operator | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_add_optimize_pragma` | wraps the function in `#pragma optimize("X", on\|off)` … `#pragma optimize("", on)` (X ∈ `""`, `"a"`, `"y"`, `"g"`, `"s"`, `"t"`) | `("", off)` turns **all** of a/g/s/t/y off: the classic lever that forces the unoptimized full-stack-frame layout (complete `push ebp; mov ebp,esp` prologue, every local on the stack) that many original builds exhibit.  `("a", on)` drops the aliasing assumption, which lets the scheduler move a load across a store to the same object and is the only lever for a transposed field read/write pair.  `("y", off)` keeps the frame pointer, `("g", off)` disables global opts, `("s"/"t", on)` favor size/speed.  The closing `("", on)` resets to the `/O` baseline.  The pragma must sit **outside** the function (MS requirement); the closing reset is hygiene for any following code. |
| `mut_remove_optimize_pragma` | strips an existing `#pragma optimize(...)` wrapper | Reverts the above; the two form a toggle pair like any add/remove mutation. |
| `mut_add_intrinsic_pragma` | inserts `#pragma intrinsic(memcmp, memcpy, memset, strcmp, strcpy, strlen, abs, labs, fabs)` before the function | Enabling intrinsics with the pragma or `/Oi` lets supported calls compile to **inline instructions** (`memcpy` → `rep movs`, `memset` → `rep stos`, `strlen` → `repne scasb`) a big codegen difference for string/memory-heavy functions whose original was compiled with intrinsics.  Harmless when the function calls none of them (the pragma only affects listed functions). |
| `mut_remove_intrinsic_pragma` | strips the `#pragma intrinsic(...)` line | `#pragma function(...)` (force calls) is the inverse lever; not mutated: remove covers the common direction. |
| `mut_toggle_check_stack_pragma` | toggles `#pragma check_stack(off)` | Suppresses `/Gs` stack probes.  A target with a large stack frame compiled **without** probes needs the pragma; one compiled with probes does not. |
| `mut_add_auto_inline_pragma` | wraps the function in `#pragma auto_inline(off)` … `#pragma auto_inline(on)` | `auto_inline(off)` stops MSVC from auto-inlining functions **defined after the pragma** into their callers.  In the usual single-function compile the target has no callers, so it only bites when the TU defines helper stubs the function calls (the classic DllMain shape: entry point + `sub_XXXX` shims), without it MSVC inlines the helpers into the target, with it the calls stay `call` instructions.  The closing `("on")` restores auto-inlining for any following code. |
| `mut_remove_auto_inline_pragma` | strips an existing `#pragma auto_inline(...)` wrapper | Reverts the above; the two form an add/remove pair. |

**Why pragma mutations stay with the body**: `split_preamble_body` attaches
function-level pragmas (`optimize`/`intrinsic`/`function`/`check_stack`/
`auto_inline`) to the function body, not the file preamble, so add/remove
mutations see the full wrapper and a removed pragma never lingers invisibly in
the preamble. File-level pragmas (`pack`, `warning`, `once`) stay in the
preamble.

**Documented, deliberately not mutated**:

- `#pragma pack`: changes struct member offsets; it is data layout, lives in
  headers/preamble, and affects every function touching the struct.
- `#pragma inline_depth` / `#pragma inline_recursion`: control *callers'*
  inlining depth of this function, not its own bytes; useless for
  per-function byte matching (`auto_inline` *is* mutated: placed before helper
  stubs in the same TU, it stops them being inlined INTO the target, a real
  codegen lever).
- `#pragma code_seg` / `#pragma data_seg`: section placement only; bytes
  unchanged.
- `#pragma function(...)`: the intrinsic inverse; rare in matching, and
  `mut_remove_intrinsic_pragma` covers the frequent direction.

**Toolchain note**: MSVC 6 accepts all the above; mingw-16.2.0 (posix) ignores
them with a warning. The GA does not filter them by flag style, so on posix
targets they can still be selected, spending attempts and compiles without
changing codegen.

---

### 23. C-shape levers from a real 2002 build

Five operators from measured findings in the *Europa 1400: The Guild*
`server.dll` reconstruction (a `/O2 /MT /Gd` MSVC6 build), each shown to change
codegen without changing what the C computes: levers a register-only diff
otherwise leaves unreachable.

| Operator | Transform | MSVC6 Rationale |
|----------|-----------|-----------------|
| `mut_ternary_lift_constant` | `p + (c ? K : K)` → `(c) ? (p + K) : (p + K)` | Equal constant arms fold, which kills the byte's liveness and yields the `xor`-form preamble.  Lifting the conditional over the enclosing expression keeps the comparison and the byte live, producing the `and reg,0xff` preamble the reference uses.  Probed: 8 → 10 bytes on a minimal function. |
| `mut_compare_negate_to_ternary` | `-(a != b)` → `(a != b ? -1 : 0)`, `-(a == b)` → `(a == b ? -1 : 0)` | The negated comparison compiles to `setne` plus `neg`; the ternary spelling reaches the fused `sub`/`neg`/`sbb` compare-and-negate.  Probed: 15 → 12 bytes.  Both rewrites yield the same 0 or -1 as the negation. |
| `mut_walk_in_parameter` | `cur = cursor + 0x14; ... cur = cur + 0x14;` → the same walk written into `cursor` | A local copy is a second live range over one pointer, so MSVC6 spends a callee-saved register on it and rotates every assignment in the function.  Advancing the parameter merges the ranges. |
| `mut_home_byte_in_param_slot` | `unsigned char b; ... b ...` → `((unsigned char*)&arg)[0 or 1]` | A byte that must survive across a loop has no register home, so it gets a fresh spill dword and the frame grows by four.  A parameter the body no longer reads already owns a dead slot, and its spare bytes are legal homes.  Byte 2 loses the frame instead, so only bytes 0 and 1 are used. |
| `mut_call_prototype_view` | `f(a, b)` → `((int (*)(int, unsigned char)) f)(a, b)` | The caller-side prototype decides how an argument is materialized: a raw byte load for `unsigned char`, `movsx` for `char`, `xor` plus a byte load for an explicit cast.  Reproduces a prototype view the callee's current definition no longer declares.  Argument types are inferred, so a wrong guess costs one failed compile. |

`mut_walk_in_parameter` and `mut_home_byte_in_param_slot` remove a declaration,
so they fire only when nothing is declared after it in the same block (a
statement before a declaration is `error C2143`). The byte home also requires a
parameter the body never reads, so the rewritten slot cannot change an
observable value.

The first two, probed against the real toolchain, moved the object; the last
three compiled but gave byte-identical objects on the minimal probe shapes.
They are context-dependent levers, not general rewrites: expect them to bite
only on a function already near a register or frame boundary.

---

## Discovery origins

Many mutations came from manual decompilation of real MSVC6 binaries; the
table traces each to its inspiring function.

| Function | Problem | Mutation | Result |
|----------|---------|----------|--------|
| **HandleSetupFlag** | `push ebp` frame not suppressed | `mut_register_param`: `register LPCWSTR` forced param into ESI | Frame omission → EXACT |
| **HandleCommDlgError** | Wrong branch layout in loop | `mut_remove_loop_break`: removed `break` to match fall-through | 0 structural diffs → EXACT |
| **NpPrintDlgProc** | `hwnd` enregistered into ESI | `mut_if_else_call_to_ternary_arg`: ternary arg reduced AST use-count | Register allocation fixed → EXACT |
| **GetPrinterDC** | Return paths not merged | `mut_hoist_common_tail`: hoisted `MessageBoxW` out of branches | Compiler merged returns → NEAR_MATCHING |
| **SwapBytes** | Register allocation wrong for `(w >> 8) + (w << 8)` | `mut_commute_add_general`: swapped to `(w << 8) + (w >> 8)` to match eval order | Correct register assignment → EXACT |

---

## Mutation selection

`mutate_code()` picks uniformly from `ALL_MUTATIONS` by default; bias it with
`mutation_weights`. `track_mutation=True` returns source and mutation name;
otherwise only the source string. After 10 failed attempts it returns the
original source (tracked: `(source, "none")`). `quick_validate` rejects obvious
syntax errors; the compiler still checks the candidate.

```python
from random import Random

from rebrew.matcher import mutate_code

source = "int choose(int x) { if (x) return 1; else return 2; }"
rng = Random(0)
weights = {"mut_swap_if_else": 3.0, "mut_for_to_while": 2.0}
mutated, name = mutate_code(source, rng, track_mutation=True, mutation_weights=weights)
```

### Multi-mutation

A child selected for mutation has a 35% chance of two or three chained
mutations; otherwise it gets one.

---

## Adding a new mutation

See the Mutations section of [`src/rebrew/matcher/AGENTS.md`](../src/rebrew/matcher/AGENTS.md#mutations).


## Revertible-effect tracking (inverse machinery)

`matcher/mutator.py` also exposes framework-level inverse support
(`MutationLog`, `mutate_chain`) implementing the revertible-effects model of
the Cordis paper ("A Programming Paradigm for Spatiotemporal Composability",
§3.1): each applied mutation records its inverse (the pre-mutation source,
captured at application), inverses accumulate LIFO, and each fires at most
once. After `mutate_chain(src, rng)`, `log.undo_all()` restores the original
bytes if the log holds an inverse; an empty log returns `None`.

- `MutationLog.apply(src, rng, mutation_weights=...)`: mutate and record the
  inverse; returns `(mutated, name)`.
- `MutationLog.undo()` / `undo_all()`: revert the last / all mutations (LIFO);
  returns the restored source, `None` when the log is empty.
- `mutate_chain(src, rng, max_steps=..., guard=...)`: apply up to `max_steps`
  mutations; an optional `guard(current_src) -> bool`, checked before each
  step, stops the chain at a step boundary (the paper's step-boundary
  interruption, §4.3.2).

The inverse is generic, not per-operator: restoring the exact pre-mutation
text satisfies the witness condition of the paper's Definition 8 for every
operator without changing any `mut_*` signature. The GA loop builds each child
from immutable parent strings (a tournament pick or a crossover of two), so
rollback there equals keeping the parent; the log is for code that chains
mutations on a live buffer and needs to unwind them.

---
