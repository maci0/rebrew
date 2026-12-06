# Reccmp Adaptations

Rebrew reimplements reccmp's toolset natively (see [ECOSYSTEM.md](ECOSYSTEM.md)).
Four source adaptations fill gaps without a reccmp dependency: three modules and
the jump-swap check in `near_analysis`. Each carries its attribution
(MIT License, © reccmp contributors).

| Module | Adapted from | What it adds |
|---|---|---|
| `compare/pinned_diff.py` | `compare/pinned_sequences.py` | difflib-compatible matcher seeded with known line pins |
| `compare/near_analysis.py` (`jump_swap_ok`) | `compare/asm/fixes.py` | mirrored-jump check for a swapped `cmp` operand order |
| `c_syntax/vtordisp.py` | `analysis/vtordisp.py` | multiple-inheritance thunk (vtordisp) detection |
| `c_syntax/float_const.py` | `analysis/float_const.py` | float-constant pool discovery from code references |

---

## pinned_diff: pinned sequence matching

`SequenceMatcherWithPins(a, b, pinned_lines)` diffs two string sequences
where some `(a_index, b_index)` associations are known. Each pin bounds an
independent island diffed with a plain `SequenceMatcher`, so one big
mismatch cannot scramble the alignment of surrounding known-good spans.

```python
from rebrew.compare.pinned_diff import SequenceMatcherWithPins

m = SequenceMatcherWithPins(target_mnemonics, compiled_mnemonics, pinned_lines=[(4, 4), (12, 11)])
for op in m.get_opcodes():  # DiffOpcode(tag, a_start, a_end, b_start, b_end, a, b)
    ...
```

- Invalid (out-of-range) pins are dropped; non-monotonic pins raise
  `ValueError`.
- `ratio()` is the size-weighted mean of the island ratios.
- There is no difflib-style opcode-grouping helper here: renderers trim long
  `equal` runs to *n* lines of context themselves.

**near-diag integration.** `align_and_classify` uses `_auto_pins` to find
instructions with byte-identical encodings that occur once on each side.
It drops crossing candidates so the remaining pins advance in order on
both sides. The pin-partitioned opcodes feed the per-pair classifier
(`match` / `register` / `encoding` / `equivalent` /
`reloc` / `structural`).

## near_analysis jump_swap: instruction equivalences

`jump_swap_ok(a, b)` checks two `"mnemonic operands"` lines: both are
conditional jumps compatible with a flipped `cmp` operand order
(`ja`↔`jb`, `jg`↔`jl`, `je`↔`je`, …). reccmp's whole-pattern fixes
(`patch_cmp_jmp`, `patch_mov_cmp_jmp`, `patch_mov_commutative`,
`patch_fld_fmul`) are not ported: no command consumes their orig-line
index sets.

**near-diag integration.** `classify_pair` treats a mirrored conditional
jump pair with the same destination operand as `equivalent`, a heuristic
instruction-family candidate. The classifier does not check the preceding
`cmp` or prove that control flow is unchanged; review the surrounding semantics.
Its `mov`/`lea` family also needs review because loading memory and computing an
address differ. This check precedes the same-mnemonic branch because `ja`/`jb`
differ by mnemonic.

## vtordisp: MI thunk detection

MSVC multiple-inheritance thunks subtract the vtordisp value loaded from
`[ecx + disp8]` from `this` (`2b 49 <disp8>`, `sub ecx, [ecx + disp8]`), apply an
optional constant adjustment, and jump to the base implementation. Three shapes: `{disp, 0}` (8 bytes),
`{disp, +addend}` (14), `{disp, -addend}` (11).

```python
from rebrew.c_syntax.vtordisp import find_vtordisps

for t in find_vtordisps(code, base_addr):
    t.disp, t.addend  # MSVC spells this thunk "vtordisp{16, 0}"
    t.func_addr  # resolved jump target
```

Byte-pattern scan (no disassembly): thunks are 8-14 byte islands the
linker may place between functions. Exposed in the `rebrew binary analyze` dossier
as the `vtordisp` section (VA, target, disp, addend, size).

## float_const: float constant pool

Capstone (x86-32) walks each code region. `find_float_consts` recognizes an
allowlist of x87 loads, arithmetic and comparisons with absolute 32-bit
displacements (`D8`/`DC` arithmetic and comparisons, `D9`/`DD` loads).
The entire 4- or 8-byte value must fit inside one read-only span. When
`reloc_sites` is supplied, the displacement operand must begin at one of
those VAs. Short reads are skipped.

```python
from rebrew.c_syntax.float_const import find_float_consts

consts = find_float_consts(
    code_regions,  # [(va, bytes)] per executable section
    const_regions,  # [(start_va, end_va)] read-only spans
    read_at,  # (va, size) -> bytes over the image
    reloc_sites=None,  # optional set of relocation VAs
    byte_order="<",  # struct byte-order prefix for constant data
)
# Yields FloatConstant(address, size=4|8, value).
```

Complements `rebrew source inline-strings` (strings, not floats) for data
annotation. Exposed in the `rebrew binary analyze` dossier as `float_consts`.

---

## Verification

`tests/test_reccmp_adaptations.py` covers every module: pin partitioning
and error cases, all three vtordisp shapes, float discovery filters
(writable-data rejection, dedup), and the near-diag wiring (jump-swap →
`equivalent`, pins keeping anchor alignment).
