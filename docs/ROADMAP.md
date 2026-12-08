# Multi-Arch Roadmap

Extend onboarding, annotation, and **byte-matching** beyond x86. Prove support
first on **MIPS 32-bit** (N64/PS1), then target PPC/ARM.

- **Status**: Roadmap proposal. The MIPS ELF milestone shipped.
- **Date**: 2026-08 (updated 2026-09)
- **Owner**: rebrew team

The [architecture milestone](#phase-0-core-architecture-milestone-shipped)
and [MIPS ELF milestone](#phase-1-mips-32-bit-first-class-target-proof-of-pipeline-done)
record shipped work. The [detailed console roadmap](#6-detailed-console-roadmap)
tracks proposed native-container support and end-to-end checks separately
from disassembly and compiler availability. The two phase sequences use
independent numbering.

The original audit and example commands are dated design records. Use
[CLI.md](CLI.md) for current commands. The original `gcc-mips` proposal
shipped as the `gcc-*-mipsel` and `gcc-*-psx` profile families.

## State at the original audit

### Already arch-agnostic (no work needed)

- Byte-compare loop: `verify/test.py` / `verify/cli.py` / `compare/diff.py` /
  `compiler/compile.py` compare bytes, not instructions; architecture-independent.
- GA core: `matcher/scoring.py` takes `cs_arch`/`cs_mode`/`pointer_size` params;
  `matcher/mutator.py` is tree-sitter C, arch-neutral.
- Coverage/reporting: catalog, reports, status, dashboards, and
  [coverage export](CLI.md#rebrew-coverage-export) (called `build-db` at the audit).
  Also decomp.dev reports, objdiff, `symbol_addrs`, and context exports.
- `binary/cfg_ged.py` (CFG structural). `matching/prove.py` is not: angr supports
  MIPS/PPC/ARM, but rebrew's prover sets up an x86 blob project, ESP/EBP and
  ECX/EDX argument state, so it belongs in the architecture-specific work.
- `binary_loader` format detection (PE/ELF/Mach-O via LIEF), `compiler/toolchain.py`
  image/spec pattern (every shipped profile; see ADR 016).

### Arch-specific surfaces (the work list)

| Surface | Where | What's hardcoded |
|---|---|---|
| Arch presets | `config/constants.py::ARCH_PRESETS` | Fourteen presets: `x86_16/32/64`, `arm32/64`, `mips32/64`, `ppc32/64`, `sh2`, `xtensa`, plus PE-only layout rows `alpha`, `alpha64`, `ia64` (the installed Capstone cannot disassemble them; `xtensa` likewise needs `CS_ARCH_XTENSA`, else the `xt-objdump` decoder) |
| Arch detection | `binary_loader._arch_maps` | done: LIEF-enum-keyed PE/ELF/Mach-O maps cover MIPS/PPC/SH |
| Function extent walker | `binary_loader.function_extent_from_disasm` | done: per-arch terminator/jump table incl. MIPS delay slots |
| Reloc masking | `compare/coff_reloc.py::smart_reloc_compare` | Typed MIPS and PPC support shipped. See [supported relocation fields](#supported-relocation-fields). ISA-specific fallback heuristics remain open. |
| Object reloc parsing | `matcher/parsers.py` | done: `_parse_elf_symbol_bytes` is machine-agnostic (section-local reloc filter) |
| Function discovery | `binary/discover.py::_capstone_sweep` | x86 padding and prologue heuristics; non-x86 discovery seeds the .text base and direct calls whose targets lie in .text |
| Stack frames | `compare/stack_cmp.py` | The CLI rejects non-x86 targets. MIPS frame analysis remains open. |
| Jump tables | `catalog/registry.py::is_jump_table` | done: arch-dispatched (`arch`/`endian` params); the `0x90/0xCC` prefix and `8BFF` hotpatch skip are x86-only |
| Flags | `flag_data.py` | Generic GCC presets ship. Dedicated MIPS/PPC axes such as `-mabi` and `-march` remain open. |
| Toolchain specs | `compiler/toolchain_spec.py::ToolchainSpec` | Carries `bits`. Architecture is recorded in registry data, and architecture-aware alignment and detection remain open. |
| Import/PE lane | `round_trip`, `gen_layout`, `postlink`, `link_sweep`, `imports.py`, `formats/pe_headers.py` | PE-specific: N/A for ELF targets (gate or ELF equivalents later) |
| Known arches | `doctor/checks.py::KNOWN_ARCHES` | done: all fourteen presets (`set(ARCH_PRESETS)`), including Xtensa and the PE-only rows |

### Supported relocation fields

`coff-i386` plus `elf-i386`, `elf-mips`/`elf-mipsel`, and `elf-ppc` type tables.

MIPS ELF `R_MIPS_26`/`HI16`/`LO16` bind against the catalog and mask only
the relocated field. An operand against the function's own section (a
`jal` to a static function) resolves from the function VA. The GA and
flag sweep mask that field when they have no VA. GP-, GOT-, literal- and
PC-relative 16-bit fixups (`GPREL16`, `LITERAL`, `GOT16`, `PC16`, `CALL16`,
`GOT_DISP`/`PAGE`/`OFST`, `GOT_HI16`/`LO16`, `CALL_HI16`/`LO16`) mask the
immediate only when the opcode and registers agree, without binding it.
Other MIPS fixups (`R_MIPS_16`, `GPREL32`, `JALR`) compare as whole words.

Big-endian PPC32 masks the recorded fields when the rest of the
instruction agrees. ELF `ADDR32` binds as a big-endian DIR32. Unlisted
PPC types are never masked. PPC64 and little-endian PPC objects carry
no typed records.

- ELF (`elf-ppc`): branch fields `ADDR24`, `REL24`, `PLTREL24`,
  `LOCAL24PC`, `ADDR14`, `REL14` and their hint forms. Halfword fields
  `ADDR16*`, `GOT16*`, `SDAREL16`, plus `EMB_SDA21`.
- POWERPCBE COFF (`coff-ppc`): `REL24`, `ADDR24`, `REL14`, `ADDR14` and
  their hint flags, `TOCREL14`, the 16-bit `ADDR16`, `REFHI`/`REFLO`,
  `SECREL16`/`LO`/`HI`, `TOCREL16`, `GPREL`, and whole-word `ADDR32NB`
  and `SECREL`.
- PowerPC Mach-O (`macho-ppc`): `BR24`, `BR14`, `HI16`/`LO16`/`HA16`,
  `LO14`, their `_SECTDIFF` forms, `SECTDIFF`, `LOCAL_SECTDIFF`, and a
  4-byte `VANILLA`.

## Phase 0: Core architecture milestone shipped

Small, behavior-neutral; unblocks every later phase. Exit was met: full suite
green, **zero change to x86 behavior**.

> The [console foundation checklist](#phase-0-foundation-decouple-the-x86-assumption-12-weeks)
> records the broader proposal and remaining work.
> The list below gives the design rationale and the affected per-arch tables.

1. `config/constants.py`: ~~add `mips32` (CS_ARCH_MIPS + CS_MODE_MIPS32, ptr 4, padding
   `[0x00]`), `mips64`, `ppc32` (CS_ARCH_PPC + CS_MODE_32), `ppc64`, `sh2`
   presets~~ *(DONE)*.
2. `binary_loader`: ~~extend the three machine→arch maps (ELF: MIPS=8, PPC=20,
   SH=42; PE: THUMB/ARMNT as available)~~ *(DONE)*.
3. `binary_loader.function_extent_from_disasm`: ~~replace the x86 terminator list
   with a per-arch table driven by the loaded `BinaryInfo` arch~~ *(DONE)*:
   - x86: `ret/retf/iret/iretd/int3`, `jmp`
   - MIPS: `jr $ra` / `jr $t9` (tail), `j`/`jal` NOT terminators, padding `0x00`
   - PPC: `blr`, `bctr`/`b` (tail), padding `0x60 00 00 00` nop
   - ARM: `bx lr`, `mov pc,lr`
4. `coff_reloc.py`: ~~refactor the reloc-type constants into a per-arch table
   (COFF-i386 keeps `DIR32/REL32`; add ELF-MIPS `R_MIPS_26/LO16/HI16/REL32`,
   ELF-PPC `R_PPC_ADDR32/REL24`)~~ *(DONE)*. The masking *algorithm* (validate → mask) is
   unchanged; only the type constants + address extraction vary.
5. `binary/discover.py`: `_capstone_sweep` seeds the .text base and in-section
   direct call targets on non-x86 targets. Non-x86 prologue and padding
   heuristics remain open.
6. `binary/asm.py` uses the configured architecture for basic disassembly.
   Its function-pattern detector still uses x86-32.
7. ~~`doctor/checks.py::KNOWN_ARCHES` + `catalog/registry.is_jump_table` arch gate~~ *(DONE; `KNOWN_ARCHES` derives from `ARCH_PRESETS`; `is_jump_table` takes `arch`/`endian`, reads pointer-width/byte-order tables, and applies the x86 prefix heuristics only when `arch.startswith("x86")`)*.
8. ~~Tests: extent walker on synthetic MIPS/PPC bytes; `detect_format_and_arch` on
   tiny MIPS/PPC ELF fixtures; reloc masking with MIPS reloc records; the full
   existing suite stays green~~ *(DONE)*.

## Phase 1: MIPS 32-bit first-class target (proof of pipeline): DONE

Delivered: *a MIPS ELF binary can be onboarded, annotated, and matched with
`gcc-*-mipsel`/`-psx` profiles*; the end-to-end milestone that validated the
arch layer. The single `gcc-mips` name planned here shipped instead as the
per-version `gcc-<version>-mipsel`/`gcc-<version>-psx` profiles (see the
header note).

1. ~~Toolchain specs `gcc-<version>-mipsel` / `gcc-<version>-psx`~~ *(DONE; shipped name;
   the planned single `gcc-mips` was split per version)*: native Linux cross
   compiler (`mipsel-linux-gnu-gcc` for PS1 / `mips-linux-gnu-gcc` BE for N64;
   per-target endianness in the spec), copying the `gcc-14.2.0`/`mingw-16.2.0`
   image-spec pattern (Dockerfile in the recompile-toolchains checkout,
   wrapper that `rebrew_exec`s the compiler); `bits=32`.
2. The generic GCC flag sets ship. Dedicated MIPS `-march` and `-mabi`
   sweep axes remain open.
3. ~~`matcher/parsers.py`: MIPS ELF object + reloc support (R_MIPS_26/JUMP26/
   LO16/HI16) feeding the Phase-0 reloc table~~ *(DONE)*.
4. `compare/stack_cmp.py` now rejects non-x86 targets explicitly. A MIPS
   frame analyzer for sp/fp/ra slots remains proposed.
5. ~~`catalog/registry.py::is_jump_table`: MIPS variant (word-pointer tables)~~ *(DONE)*.
6. **MIPS ELF fixture** shipped. `tests/test_multi_arch_p0.py` exercises
   detection, discovery, extent walking, byte extraction, and CFG similarity
   on `tests/fixtures/mini_mips32.elf`. The native-console proof in
   [Phase 1A](#1a-n64-the-beachhead-ship-first) includes compiling a candidate
   and verifying it against a ROM.
7. ~~Ecosystem integrations: decomp.dev report (arch-agnostic ✓), objdiff target
   synthesis (`write_coff_object(machine=...)` mapped by `cfg.arch` including `0x0166` MIPS, plus native `write_elf_object` emission for `elf` targets), `symbol-addrs`, `context`~~ *(DONE)*.

Caveat (like Zig under `mingw-16.2.0`, [TOOLCHAIN.md](TOOLCHAIN.md)): `gcc-*-mipsel`
gives **structural** matches; byte-exact matching for console titles needs
the original compiler → Phase 2.

## Phase 2: Console-era toolchains + ecosystem interop

Byte-exact for N64/PS1/GC requires the actual compilers:

1. ~~**IDO (SGI) reimplementation** (MIPS, N64)~~ *(DONE; `ido-5.3`/`ido-7.1`,
   images `rebrew/ido:5.3-linux`/`:7.1-linux`, in the smoke gate)* and **MWCC
   PPC** (GC/Wii) via the recompile-toolchains image pattern: wine/wibo under
   the image, same as MSVC.  IDO uses the decompals/ido-static-recomp
   native-Linux binaries (no wine).  Image-backed `mwcc-*` profiles now ship for PPC. Native
   container loaders and end-to-end validation remain separate work.  Vendored trees in
   `<family>/<version>-<arch>/source`.
2. ~~**m2c as a decompiler backend**~~ *(DONE)*: m2c is MIPS/PPC-native; the `m2c`
   backend is registered in the decompiler registry (`rebrew skeleton
   --decompiler m2c`), feeding it the `rebrew export context` output (`--context
   ctx.c`); the m2c `--valid-syntax`/`--stack-structs` workflow is available
   for MIPS/PPC/ARM/SH targets.  PPC is fed to m2c's `ppc-mwcc-c` target
   (`_M2C_TARGETS` in `decompiler.py`).
3. **FLIRT for console libs**: ~~`gen_flirt_pat` ELF archive support + `identify_library` console SDK presets (`libultra`/`libgultra`, `psyq`/`psx_libc`, `dolphin`)~~ *(DONE; `rebrew library signatures` dispatches on COFF `.lib` vs ELF `.a`, and `identify.py` maps console SDK stems and unambiguous `os*`/`gu*`/`alSyn*`/`ResetGraph`/`SpuInit`/`OSInit`/`GX*`/`PAD*`/`DVD*` prefixes to `LIBULTRA`/`PSYQ`/`PSX_LIBC`/`DOLPHIN`)*. Remaining open: distributable console signature DB packs.
4. ~~`imports.py` / `import_table.py`: ELF import reading (`.dynsym` + `.gnu.version_r` + GOT/PLT relocations) and `.plt`/`.plt.sec`/`.MIPS.stubs` import-stub resolution~~ *(DONE)*.

## Phase 3: Broadening + ELF link lane

1. Adopt PPC32, ARM32, SuperH targets as demand arrives (presets, terminators,
   reloc tables, flag axes all parameterized by Phase 0/1; additive only).
2. **ELF link lane**: ~~`round-trip` ELF object splicing (ELF `.rodata*`/`.data*`/`.sdata*` string symbol extraction, `image_base == 0` ELF/PIE allowance, arch-aware padding, non-PE `--fix-headers` skip) and `objdiff` native ELF target object synthesis (`write_elf_object`)~~ *(DONE)*. Remaining open: full ELF linker-script generation (`gen_layout`) and re-link parity (`postlink`).
3. Multi-arch fixture matrix in CI (one fixture per arch with a matching +
   non-matching function pair).

## Cross-cutting decisions / risks

- **Reloc-masking refactor (Phase 0 #4) is the risky one**: it's the core of
  RELOC matching. Mitigation: keep COFF-i386 constants byte-identical, add new
  arch entries alongside, lean on the existing test suite + new MIPS reloc tests.
- **Byte-exact requires the original compiler**: structural-only matches with
  cross GCC can help find candidates. Some original-compiler images have
  shipped, and matching validation still depends on the target and compiler.
  Record the limits per target in [TOOLCHAIN.md](TOOLCHAIN.md).
- **16-bit DOS lane (OMF16/NE/MZ) stays separate**: the arch work targets
  ELF/COFF 32/64-bit; do not entangle the 16-bit paths.
- **Naming**: new presets follow `mips32`/`ppc32` convention; `cfg.arch` is the
  single source of truth feeding capstone + extent + reloc + discovery tables.

---

## Appendix: Consoles dossier (5th gen onwards)

> This proposal covers console games with reproducible C or C++ builds.
> The dossier records the original platform research and scope estimates.
> Confirm platform assumptions with vendor documentation or fixtures
> before using them as implementation requirements.

---

## 1. Executive Summary

| Question | Answer |
|----------|--------|
| **Which games fit?** | Games with reproducible C or C++ builds and an identifiable compiler are the focus. |
| **Does Rebrew's model apply?** | Directly.  The loop `C source → cross-compile → obj bytes → reloc-aware compare → STATUS` is compiler-agnostic.  What changes is the *backend*: CPU arch, binary container, object format, flag set, and relocation model. |
| **Closest win** | **N64 (IDO) and GameCube (CodeWarrior)**, both already have decomp.me-grade toolchains, deterministic codegen, and active matching decomp communities to borrow flag definitions from. Next cheapest: **Wii** (GC's twin, ~3 days) and **Switch/GBA** (`arm64`/`arm32` already in config). |
| **Hardest** | **Saturn SH-2 dual-CPU** (shared-memory synchronization) and **PS1 Psy-Q** (proprietary SDK media; Rebrew now includes image-backed `psyq-*` profiles). PS3 SPU deferred entirely (vector microcode, not C). |
| **Recommended order** | MIPS (N64→PS1→PS2) → PPC (GC→Wii→360) → SuperH (Saturn→DC) → ARM (GBA→DS→3DS→Switch) → Cell (PS3 PPU, SPU deferred). |

---

## 2. Why Rebrew Transfers

Rebrew's value is not "MSVC6": it is the *compiler-in-the-loop workbench*:

| Rebrew capability | Console use |
|-------------------|-------------|
| **Function catalog + coverage grid** (`catalog/`, `coverage export`, `status`, `todo`) | ROMs/DOLs have no PDB: catalog is the only source of truth. Overlay-aware catalog is needed (N64, Saturn, PS2). |
| **Skeleton generation** (`skeleton.py`; decompile → typed C stub) | Console SDKs have rich headers (libultra, libgcm, SGL, Katana): skeleton + `library_*.h` works identically. |
| **Byte-exact compare** (`compiler/compile.py` → `compare/coff_reloc.py::smart_reloc_compare`) | Reuse byte comparison with relocation typing for the target object format. Determinism depends on the target build. |
| **Diff + structural similarity** (`compare/diff.py`, `compare/similar.py`, `compare/near_diag.py`, `matcher/scoring.py`) | Reuse mnemonic similarity with the target's Capstone mode. Verify instruction encoding and relocation heuristics per ISA. |
| **GA code mutations** (`matcher/mutator.py` 120+) | Most mutations are C-level (loop form, const folding, type punning) and transfer as-is. ~15% are x86 codegen idioms and need arch notes. |
| **Flag sweep** (`matcher/compiler.py` + `flag_data.py`) | Console compilers have *smaller* flag spaces than MSVC: often just `-O0..2` + a few codegen toggles. Sweeps are cheaper. |
| **FLIRT / CRT matching** (`flirt.py`, `crt_match.py`) | Every console SDK shipped as a static lib (libultra, libgcm, SGL, Katana): FLIRT-identifiable. Already the primary way console decomps filter SDK code. |
| **Prove / symbolic** (`matching/prove.py` via angr) | Rebrew's symbolic proof uses the x86-32 ABI. A console port would need its own calling convention, state model, and proof fixtures. |
| **Round-trip** (`matching/round_trip.py`, splices matched functions) | A console port would compare function bytes in the inner executable before repackaging the ROM or disc image. |
| **Ghidra sync** (`ghidra/`) | Ghidra has first-class MIPS/PPC/SH/ARM processors; ReVa MCP works for any ISA. |

Architecture presets, binary loaders, toolchain detection and object
parsers are the main extension points considered by the original proposal.

---

## 3. Per-Console Research Dossier

### 3.1 PlayStation 1 (PS1): MIPS R3000 (MIPS-I), 33.8688 MHz

Clock figures in this dossier are published console specifications, not
measurements from this repo. Sony's published PS1 CPU clock is 33.8688 MHz
(the "33.8 MHz" rounding drops the part that CD-ROM timing depends on).
Nintendo's published figures are 93.75 MHz for the N64 VR4300 and 485 MHz
for the GameCube Gekko. Re-check a figure against the vendor page before a
toolchain profile uses it.

| Field | Detail |
|-------|--------|
| **CPU** | MIPS R3000A (Sony CXD8530): MIPS-I ISA, little-endian, no FPU interlocks (load-delay slot), 32-bit. |
| **SDK** | **Psy-Q SDK** (SN Systems, later Sony): `CCPSX` compiler (proprietary MIPS C compiler, GCC-derived optimizer), `CCPSX` + `ASMPSX` + `LINKER` (`psylink`). Versions Psy-Q 3.2–4.7 dominate commercial games (1995-2000). |
| **Language** | C89 (libs in C, some inline ASM for GTE / MDEC / CD-ROM). C++ rare. |
| **SDK libs** | `LIBGTE`, `LIBGPU`, `LIBSPU`, `LIBCD`, `LIBMCRD`, `LIBDS`, `LIBCARD`: all static `.LIB` (Psy-Q link format), FLIRT-signaturable. |
| **Binary format** | **PS-X EXE**: `0x80010000`-based flat executable (`"PS-X EXE"` magic, 2KB header + code at `0x80010000`, not ELF). Shipped inside ISO9660 (`SYSTEM.CNF` → `cdrom:\SLUS_XXX.X;1`). |
| **Object format** | Psy-Q object: proprietary `LINK` format (not ELF, not COFF; SN `PSYOBJ`). Second-phase toolchain uses standard ELF via `psx-gcc` (homebrew). Commercial = PSYOBJ; modern matching decomp uses `maspsx` (assembler that preserves Psy-Q codegen) + GCC cross. |
| **Decomp precedents** | Very active: `psxdecomp`, Crash Bandicoot, Spyro, FF7, Tomb Raider; most use Ghidra + `maspsx`/`gcc-mipsel` to match. `decomp.me` has `ps1`/`psyq` compilers. The registry includes `psyq-*` profiles. Some projects use `maspsx` with GCC instead. |
| **Rebrew fit** | `PS-X EXE` loader + MIPS little-endian disasm is the only new primitive. Object parsing is the bottleneck (PSYOBJ). Pragmatic path: match via `mipsel-linux-gnu-gcc` + `maspsx` for ASM stubs, document PSYOBJ as future work. |

### 3.2 Nintendo 64: MIPS R4300i (MIPS-III, 64-bit, used as 32-bit), 93.75 MHz

| Field | Detail |
|-------|--------|
| **CPU** | MIPS R4300i: MIPS-III, big-endian (N64 is BE!), 32-bit mode (64-bit regs available but games use 32-bit ABI `o32`). |
| **SDK** | **N64 SDK `libultra`** + **SGI IDO / MIPSPro** toolchain (IRIX). Canonical versions: **IDO 5.3** (early, 1996-98), **IDO 7.1 / MIPSPro 7.1** (late, 1998-2002), plus **EGCS 1.x / GCC 2.7-2.95** for third parties (Rare used GCC). |
| **Language** | C (C89, `ultra64` headers), C++ late (Factor 5, Rare). |
| **SDK libs** | `libultra` (`os*`, `vi*`, `pi*`, `si*`), `libgultra`/`libgL`, `libaudio`. Overlays are `libultra` objects linked per-level. |
| **Binary format** | **N64 ROM**: big-endian, 64-byte header (PI BSB / IPL3 bootcode at `0x0000`), then monolithic ROM. Not ELF/PE: parsed via build linker script. The community uses `splat` / `splat64` YAML to split ROM into sections + overlays (each overlay is a relocatable code segment loaded to RAM at runtime). Compression common (Yaz0/MIO0). |
| **Object format** | **ELF o32** (MIPS ELF). IDO emits `mips` ELF with `mdebug` + IDO-specific relocs. LIEF already parses MIPS ELF: half the work is done. |
| **Decomp precedents** | Gold standard: SM64, OOT, MM, Perfect Dark, Paper Mario; all **IDO matching decomp** with `decomp.me` `ido-5.3` / `ido-7.1` compilers. `splat` is the intake tool, `asm-processor`/`mips-dis` for matching. Flag space tiny (`-O1`/`-O2`/`-g` + `-non_shared`/`-G0`/`-mgpopt`). |
| **Rebrew fit** | Best fit: ELF objects (LIEF works), LIEF + Capstone already handle `CS_ARCH_MIPS` with `CS_MODE_MIPS32` and binary-derived endianness. Biggest addition: **ROM + overlay loader** + **splat YAML import** as an alternative catalog source (equal to `function_structure.json`). The original estimate was 2-3 flag axes. |

### 3.3 Nintendo GameCube: PowerPC Gekko (750CXe), 485 MHz

| Field | Detail |
|-------|--------|
| **CPU** | PowerPC 750 "Gekko": 32-bit PPC (based on 750CXe/CX), big-endian, paired singles (PS) SIMD extensions, 32 GPRs + FPRs. |
| **SDK** | **Dolphin SDK / GCN SDK + Metrowerks CodeWarrior**: `mwcceppc.exe` (Win32) compiler versions **GC 1.x / 2.0 / 2.5 / 2.6 / 2.7** dominate (2001-06). Each version has distinct codegen (inlining heuristics, `__va_arg` layout, float scheduling). Early SDK used `gcc ppc-eabi`. |
| **Language** | C++ (heavy; full STL-free C++ with vtables, RTTI disabled, `__declspec` class layouts), C for drivers. |
| **SDK libs** | `libdolphin.a` (`GX`, `VI`, `PAD`, `OS`, `AR`, `DSP`, `DVD`), `libogc` (homebrew), `REL` (relocatable modules loaded at runtime; REL relocation format is custom). |
| **Binary format** | **DOL** (GameCube executable; 18 text+data segments, BSS, entry point, load addresses) + **REL** (relocatable modules, used for almost everything beyond the DOL). Shipped inside **GCM ISO** (GC disc format, FST filesystem). DOL = flat; REL = has custom PPC reloc table. |
| **Object format** | CodeWarrior object = **ELF** (PowerPC, big-endian, DWARF): LIEF-parseable. `mwcc` can also emit `SOM` on older hosts. Modern matching decomp drives `mwcceppc.exe` under Wine (same runner pattern as `CL.EXE` under Wine today). |
| **Decomp precedents** | Very active: `doldecomp` (Melee, Sunshine, Wind Waker, TTYD, F-Zero GX), `decomp.me` `mwcc_247_92` etc., `cw` Docker images that bundle every CodeWarrior version. `decomp.me/mwcc` flag axes are already curated (opt level, inline, scheduling, interproc). DOL matching is the canonical example of Rebrew's problem on a different ISA. |
| **Rebrew fit** | Second-best after N64. DOL/REL loader + PPC BE disasm + Wine-wrapped `mwcceppc.exe`. Vtable/dispatch analysis (`rebrew data dispatch`) directly relevant: GC games are C++ vtable-heavy. |

### 3.4 Sega Saturn: Dual Hitachi SH-2 (SH7604), 28.6 MHz ×2

| Field | Detail |
|-------|--------|
| **CPU** | 2× Hitachi SH-2 (SuperH SH7604): 32-bit RISC, **big-endian**, 16-bit fixed-width + 32-bit ops, 16 GPRs, very small register file, split master/slave with shared RAM + SCU synchronization. Optional 68000 + SH-1 for CD block, VDP1/VDP2, SCSP. |
| **SDK** | **SGL** (Sega Graphics Library) + **SBL** (Saturn Basic Library) + **Hitachi SH C Compiler** (`shc`/`shcpp`, later Renesas `SHC 7.x`). GCC `sh-elf-gcc` used by homebrew and some third parties (Traveller's Tales). C usually, C++ rare. |
| **Language** | C (SH C), assembly for VDP/SCU sync loops. |
| **SDK libs** | `libsgl.a`, `libsbl.a`, `libgte` equivalents (`libsn`, `libper`, `libscl`, `libcd`). Dual-CPU coordination via `SBL` message passing. |
| **Binary format** | **ISO9660 + `0WLDEXE.BIN` / `1ST_READ.BIN`-style flat binary** loaded to `0x06004000` (work RAM High). Format varies by publisher: often a flat binary or **COFF/ELF** that the IPL copies. Some use **Sega's COFF** (Hitachi SH COFF, distinct from MS COFF). The Saturn IP boot record + security ring is out of scope (extract after ISO parse). |
| **Object format** | Hitachi SHC object = **SH COFF** (Microsoft-like COFF with SH relocs, type `0x014C`-family distinct). GCC SH = **ELF sh**. Community `saturn-sdk-gcc` ships modern `sh-elf-gcc`. |
| **Decomp precedents** | Small but growing: `saturn decomp` (VF2, Nights, Panzer Dragoon), `Jo Engine` (homebrew SDK), Ghidra SH-2 processor + `saturn_tool` for ISO split. SH-2's 16-bit encoding makes recompilation matching unusually sensitive (small flag changes flip delay-slot / literal-pool placement). |
| **Rebrew fit** | Medium difficulty. Single biggest blocker: **dual-CPU catalog** (two SH-2s share one address space but have distinct entry points; a flat `function_structure.json` carries no CPU affinity). The original GCC SH ELF proposal used `sh-elf-gcc -m2 -mb`. Image-backed Hitachi `shc-*` profiles also ship. Capstone `CS_ARCH_SH` + `CS_MODE_SH2` / `CS_MODE_BIG_ENDIAN` covers disasm. LIEF parses SH ELF; SH COFF needs a new parser. |

### 3.5 Sega Dreamcast: Hitachi SH-4 (SH7750) + ARM7, 200 MHz

| Field | Detail |
|-------|--------|
| **CPU** | Hitachi SH-4 (SH7750): 32-bit SuperH, superset of SH-2, **little-endian** on Dreamcast (Katana), 200 MHz, FPU + 128-bit FPU vector, 5-stage pipeline. Co-CPU: **ARM7DI** (AICA sound, 45 MHz, little-endian, `armv4t`). GPU: PowerVR2 (PVR, not CPU). |
| **SDK** | **Katana SDK** (Sega, official): **Hitachi SH C/C++ Compiler** (`shc` 5.x/6.x, `shcpp`) + **KallistiOS** (homebrew, `sh-elf-gcc` + `arm-eabi-gcc`). Katana also bundles Microsoft VC for tools and `sh-elf-ld` for final link. GCC SH-4 used by open toolchains; Katana's compiler is Wine-runnable. |
| **Language** | C (C89/C99 late), C++ common (Dreamcast era games are C++: Sonic Adventure, Shenmue, Crazy Taxi). |
| **SDK libs** | `libkatana.a` (`kamui` graphics, `aica` sound, `gd` disc, `pvr` 3D), `libdream.a` (KallistiOS). SH-4 FPU intrinsics matter (`fmac`, `fipr`). |
| **Binary format** | **`IP.BIN` (boot, 16 sectors) + `1ST_READ.BIN` (main executable, scrambled)**: `1ST_READ.BIN` is a **SH-4 ELF** (little-endian) scrambled by `scramble.exe` (byte interleave) after link; descrambled = plain ELF (LIEF-parseable). Entrypoint `0x8c010000` (P2 cached RAM). ARM7 binary is a separate raw blob loaded to AICA RAM. Shipped inside GD-ROM / ISO (`IP.BIN` + `1ST_READ.BIN` + assets). |
| **Object format** | **ELF sh** (little-endian). Same as Saturn GCC path: LIEF already handles it. Hitachi SHC may emit COFF; descrambled ELF is the canonical artifact. |
| **Decomp precedents** | Active but fragmented: `dreamcast decomp` (Sonic Adventure, Shenmue splits), `KallistiOS` + `dc-tool` for ELF extraction, `ghidra-dreamcast-loader` (descramble + load). SH-4 decomp leans heavily on Ghidra's SH-4 processor + `sh4-dis`. Matching decomp pattern mirrors GC: `sh-elf-gcc` with `-m4-single -ml -m4-nofpu` flag sensitivity. |
| **Rebrew fit** | High (shared with Saturn SH path). Discriminated by **SH-4 LE vs SH-2 BE** + FPU codegen. Simplification: use KallistiOS `sh-elf-gcc` ELF (LIEF works) and treat Hitachi SHC as an optional Wine profile (same pattern as `mwcceppc`). Dreamcast's descramble step parallels Rebrew's "header parity": `round-trip --fix-headers` analogue is `descramble → patch → rescramble → GD-ROM rebuild`. |

### 3.6 6th-gen carry-over: PS2, Xbox, PSP

| Target | CPU | Compiler | Binary container | Notes |
|--------|-----|----------|------------------|-------|
| **PS2** | MIPS R5900 (EE, MIPS-III + 107 new EE opcodes + VU0/VU1) | `ee-gcc` 2.9/3.2 (Sony SN toolchain), `ee-g++` | **ELF** (EE ELF, `0x00100000`, little-endian; `IOP` is MIPS-I EL ELF): LIEF parses directly | PS2 decomp is the natural sequel to PS1/N64 MIPS work; `ee-gcc` flag space tiny. Promoted to **Phase 1C** in §6. |
| **Xbox** | x86 Pentium III (Coppermine) | MSVC 6/7 (same as Rebrew today!) | **XBE** (Xbox Executable; PE-derived, `XBEH` instead of `MZ`) | Proposed loader: read the XBE section table and map sections into Rebrew. |
| **PSP** | MIPS R4000 (Allegrex, VFPU) | `psp-gcc` 4.x | **ELF/PRX** (PRX = relocatable PSP ELF with `~PSP` magic) | Same MIPS EL family as PS1/PS2. Promoted to **Phase 5C**. |

The original estimate placed PS2/Xbox/PSP ahead of Saturn because they reuse parts of the ISA, object format, or toolchain pipeline. The work is tracked in the [detailed console roadmap](#6-detailed-console-roadmap).

### 3.7 New: Wii, Xbox 360, GBA / DS / 3DS, Switch, PS3

> The original plan schedules these targets in console Phases 5–7.
> The effort estimates assume reuse of earlier ISA, container and toolchain work.

| Target | Gen | CPU | Compiler | Binary container | Why it belongs | Rebrew cost |
|--------|-----|-----|----------|------------------|----------------|-------------|
| **Wii** | 7 | PPC Broadway (Gekko+, 729 MHz, BE) | **CodeWarrior 3.x** (`mwcceppc`, same as GC 2.7+) | **DOL** `main.dol` inside **WBFS** (`WBFS` magic, WII `6` header) / `RVL` disc | Reuses the proposed DOL/REL pipeline and big-endian PPC support. CodeWarrior 3.x needs its own compiler profile. | **~3 days**: `wbfs` magic + a versioned CodeWarrior profile. |
| **Xbox 360** | 7 | PPC Xenon (3× PowerPC, BE) + Xenos | **MSVC 8/9** (`CL 14/15`, `msvc-8.0`/`msvc-9.0` via `archaic-msvc`) + `X360 XDK` | **XEX** (`XEX2` container with an embedded PE image; native loading is proposed) | GC→Wii→360 is the PPC lineage; huge 360 library (Halo 3, Gears). MSVC 8/9 are already in `archaic-msvc`. | **~1 week**: `xex` loader + X360 compiler investigation (no new Capstone). |
| **GBA** | 5 | ARM7TDMI (ARMv4T, LE) | `agbcc` / `arm-none-eabi-gcc -mthumb -mcpu=arm7tdmi` | **Flat ROM** `0x08000000`, `GBA` header (`0x96 00` entry) + `Nintendo` logo CRC | Gold-standard matching decomp (`pokeemerald`, `pokefirered` via `agbcc`); deterministic, community FLIRT for `libgba`. | **~1 week**: `gba` flat loader + `agbcc`/`arm-gba` profile. |
| **DS** | 6 | ARM9 + ARM7 (dual-binary, LE) | `arm-none-eabi-gcc -mcpu=arm946e-s / arm7tdmi` + Nitro SDK `mwccarm` | **NDS** Nitro header → `arm9.bin` + `arm7.bin` (dual-binary, same Saturn dual-CPU problem) | DS is the canonical dual-binary Rebrew project (like Saturn §3.4); Nitro header (`NTRJ`/`NDS` magic at `0x00`) directly parallels GC GCM FST. | **~1 week** after GBA: `nds` header → two `BinaryInfo` views. |
| **3DS** | 8 | ARM11 + ARM9 (CXI/CIA, NCCH) | `arm-none-eabi-gcc -mcpu=mpcore` + CTR SDK `mwcc` | **CXI/CIA** (`NCCH` magic) → `Code` (`.code` ELF, `0x00100000`) | 3DS homebrew/decomp (citra lineage) uses same GCC ARM as GBA/DS; one Capstone `ARM/THUMB` dispatch covers all three. | **~1 week**: `cxi`/`cia` loader. |
| **Switch** | 8 | ARM64 Cortex-A57 (LE) | LLVM/Clang `aarch64-none-elf-clang` (`aarch64-none-elf-ld`) | **NRO** (`NRO0`) + **NSO** (`NSO0`) inside **NSP/XCI** (`PFS0`/`HFS0`); `NRO`/`NSO` = ELF with `MOD0` | Modern but is Rebrew's sweet spot: `arm64` preset already exists, `NRO/NSO` = ELF deterministically linked; massive decomp scene. Future-proofs roadmap beyond retro. | **~1 week**: `nro`/`nso` loader (ELF) + `clang-aarch64` profile. |
| **PS3** | 7 | Cell: **PPC PPU** + 6× **SPU** (vector) | `ppu-gcc` (PPC64) + `spu-gcc` (SPU ELF) | **SELF / ELF**: PPU = `elf64-powerpc` (BE), SPU = `SPU` ELF (`e_machine 0x17`) | Prestige target (MGS4, Demon's Souls); PPU→SPU offload is the only "not C" seam (like PS2 VU). | **3–4 weeks**: `ppu-elf` + `spu-elf` dual catalog (like Saturn). **Phase 7**: defer SPU byte-matching (doc as ASM blocker). |

Excluded (deliberately): MD/SNES/PC Engine/Jaguar/3DO/CD-i; 68000/ARM hand-ASM era, not C/C++ Rebrew targets. PS2 VU0/VU1 also stays an ASM blocker (console Phase 5 deferrals).
The `x86_64` preset can disassemble x86-64 code. PS4, Xbox One and Series X container loading, compiler compatibility, and end-to-end matching have not been established by the preset.

---

## 4. The Common Platform Trait (Why One Engine Covers Them All)

The proposed workflow assumes a console build that follows this model:

```
C/C++ source  ──►  cross-compiler (host = x86 Win32 IRIX)  ──►  ELF/COFF obj
                                                            ─┬─► static libs (SDK)
                                                             └─► linker script
                                                                  ──► flat ROM / DOL / PS-EXE / BIN
```

*Deterministic codegen*: a matching workflow needs the original compiler and settings, including any link-time transformations. Confirm the assumptions for each target.
*Flags matter*: `-O2` vs `-O1`, `-G0` vs `-G8`, `-inline off` vs `auto`, `-m4-single`, etc., produce predictable byte deltas: exactly what `flag_sweep` and `near_diag` exploit.
*SDK headers*: match the target's declarations and ABI during skeleton generation.
*Static libraries*: matching signatures can help attribute SDK code when the archive build and target agree.

This is why console matching communities ended up recreating Rebrew's loop with shell scripts + `splat` + `decomp.me`.  Rebrew's job is to make that loop first-class and *portable across ISAs*.

---

## 5. Original gap inventory

Grouped by the four seams that need work.  Ordered by dependency (1 → 4).

> The inventory and the "State at the original audit" table record the starting
> point and include some later observations. See the Phase 0 and Phase 1
> milestones above for shipped work.

### 5.1 Architecture Presets & Disassembly (`config/constants.py`, `matcher/scoring.py`, `binary/asm.py`)

| Gap | Audit observation | Proposed work |
|-----|---------|--------|
| **No console arch presets** | `ARCH_PRESETS` already ships `mips32/64`, `ppc32/64`, `sh2`; what is still missing is the endian- and revision-split names. | Add (beyond the shipped `mips32/64`, `ppc32/64`, `sh2`) `mipsel`, `ppc_gekko`, `sh2eb`, `sh4`, `sh4le`, `arm7`, `armv4t`, `allegrex`, `r5900`. Each needs `capstone_arch/mode`, `pointer_size` from the target ABI, `padding_bytes` (mostly `0x00`). Capstone mappings: `CS_ARCH_MIPS + CS_MODE_MIPS32+CS_MODE_LITTLE_ENDIAN/BIG_ENDIAN`, `CS_ARCH_PPC+CS_MODE_32`, `CS_ARCH_SH+CS_MODE_SH2/SH4+CS_MODE_BIG_ENDIAN`, `CS_ARCH_ARM+CS_MODE_ARM`. |
| **Endian-aware scoring** | `matcher/scoring.py`: `_zero_reloc_fields` covers x86-32 (`call rel32`, `mov abs32`, `ModR/M`); `_normalize_reloc_non_x86` masks MIPS `j`/`jal`, PPC `b`/`bl`, SH `bra`/`bsr` targets. | Remaining gaps: MIPS `lui`/`addiu` hi/lo pairs, PPC `lis`/`addi` immediates, SH literal-pool `mov.l`. Typed relocs (`reloc_offsets`, already supported) bypass the heuristic where obj parsers supply them. |
| **Register masking** | `_apply_register_mask` masks `ModR/M`. | Extend or generalize: MIPS/PPC/SH register fields are simpler. `near_diag`'s `RR` class should become ISA-aware. |
| **Instruction-level diff** | `diff_functions` assumes 32→32 diff. | Works once capstone produces correct mnems; only the reloc/register heuristics are ISA-specific. |

### 5.2 Binary Loader & Format Detection (`formats/binary_loader.py`, `catalog/`, `analysis.py`)

| Gap | Audit observation | Proposed work |
|-----|---------|--------|
| **No native console containers** | The shipped built-in formats are `pe`, `elf`, `macho`, `ne`, and `mz`. | Proposed `format` values: `psexe`, `n64rom` (z64), `dol`, `rel`, `xbe`, `gdrom`, `prx`, and `saturnbin` (flat). SH ELF already uses the generic ELF path. |
| **LIEF limitations** | LIEF cannot parse PS-EXE, N64 ROM, DOL, REL, XBE, Saturn COFF, Katana scramble. | Custom section builders: synthesize `BinaryInfo` + `SectionInfo` from parsed headers (PS-EXE header → one `.text`; DOL header → 18 segment Sections; N64 ROM → `.text` + overlay Sections from `splat` YAML). Rom/EXE/REL data stays `info.data`; VA math is header-derived. |
| **No overlay model** | `function_structure.json` is flat. | Scope matching and coverage by overlay. The original sketch proposed `src/{target}/overlays/{overlay}/functions.txt` or `{va,size,overlay}`, `overlay_*.json`, and a field in `build_db`. That inventory and command were retired. The proposal now needs an identity model for N64 overlays, Saturn CPU contexts, and GameCube RELs before extending `function_structure.json` and coverage export. |
| **Section names not portable** | Saturn `_TEXT` vs `CODE` vs `.text`. | Normalize section-name checks (already partly handled for Watcom `_TEXT`). |
| **No ISO/GCM/GD-ROM filesystem walk** | Expected input is the inner binary, not the disc image. | `rebrew intake` should accept a disc image path, detect filesystem (ISO9660/FST/GD), and prompt/extract the inner `1ST_READ.BIN` / `SLUS_*` / `*.dol`. Do not embed a full ISO parser: shell out to `7z`/`gditools`/`ndstool` or document manual extraction and detect common containers. |

### 5.3 Toolchain Detection & Compiler Profiles (`toolchain_detect/`, `config/constants.py`, `matcher/compiler.py`, `flag_data.py`)

| Gap | Audit observation | Proposed work |
|-----|---------|--------|
| **Heuristics are PE/MZ-only** | `detect_toolchain` looks for `.buildid`, `msvcrt.dll`, Borland sections, MSVC nops, GNU ld signals. | Add console heuristics: PS-EXE magic / `Sony Computer Entertainment` strings / `libgte` markers; N64 `81000000` IPL3 + `libultra` symbols; DOL `00 00 00` entry-at-0 + `Metrowerks` string; SH `SH2`/`SH4` machine type in ELF `e_machine` (`0x2A`/`0x2C`) + `Hitachi`/`Renesas` strings. |
| **Compiler and flag coverage** | Registry snapshot (346 profiles, `rebrew toolchain list`): the PC-era lines `msvc-1.0` through `msvc-11.0` with SP variants (37 `msvc-*` entries, counting `msvc-12.0-u4` and two `msvc-ppc-*`), `borland-1.0`/`2.0`/`3.1`/`5.0`/`5.5`/`5.6`, `borland-tcpp-1.0`, `watcom-2.0-win32`/`-win16`, `delphi-1.0`, `gcc-12.3.0`/`14.2.0`/`16.2.0`, `clang-16.0.4`/`18.1.8`/`23.1.4`, `mingw-14.2.0`/`16.2.0`, `ido-5.3`/`7.1`; console lines `gcc-*-mipsel`/`-psx` (with `-maspsx` variants), `ee-gcc-2.9-*`/`2.95.*`/`3.2-*`, `mwcc-2.3.3-*`/`2.4.2-*`/`2.4.7-*`/`4.1-*`/`4.2-*`/`4.3-*` (version plus `-<build>` suffix; bare `mwcc-2.3.3` is not a profile name), `psyq-*`, `devkit*` and more (152 console-family entries by the same grep: `mwcc\|ee-gcc\|psyq\|gcc-2\|gcc-.*mipsel`); packaged profiles use images (the earlier local `borland-2.0` golden mismatch is recorded in [TOOLCHAIN.md](TOOLCHAIN.md)); `rebrew match flags` needs a registered flag set, which no console profile above registers yet. | `mwcc-*`, `shc-*`, and `psp-gcc-1.3.1` already ship. Review missing versioned profiles and add the needed `FlagSet` and `Checkbox` definitions using compiler-specific flag evidence. |
| **Flag sync is decomp.me-only** | `tools/sync_decomp_flags.py` pulls from `decompme/decomp.me`. | Console flag sets already live in `decomp.me` (`platforms/mwcc`, `platforms/ido`, `platforms/ps1`). Extend sync to pull `mwcc`/`ido` axes. Watcom `wcc386` already under research (`docs/OMF_NOTES.md`). |
| **No overlay linker scripts** | `matching/round_trip.py` splices PE or ELF. Header repair applies to PE. | Console round-trip would need overlay linker scripts (N64), DOL placement or a scramble step. The original sketch used `ld -T script.ld` or `ld.lld`/`sh-elf-ld` before ROM/DOL packaging. |
| **Compiler runtimes** | The original audit listed direct host invocations such as `wine CL.EXE`. | Packaged CodeWarrior (`mwcceppc.exe`), Psy-Q (`ccpsx.exe`) and SHC (`shc.exe`) profiles encapsulate their runtimes in images. IDO also has image-backed native Linux variants from `ido-static-recomp`. |
| **Compiler media acquisition** | The original audit recorded `toolchain/msvc/6.0-win32/` inside this repo. [ADR 011](adr/011-external-toolchains-checkout.md) moved build sources to a sibling checkout. | Follow the per-image media requirements. Use `rebrew toolchain pull <profile>` or `rebrew toolchain build <profile>` where available. Select a separate GCC profile when that compiler matches the target. |

### 5.4 Object Parsers & Relocation Model (`matcher/parsers.py`, `coff_reloc.py`)

| Gap | Audit observation | Proposed work |
|-----|---------|--------|
| **Only COFF/ELF/Mach-O** | `parsers.py` handles COFF, ELF, and Mach-O via LIEF, plus OMF via `objconv`; COFF detection accepts machine types `0x14C`, `0x8664`, `0x1C0`, `0xAA64`, `0x1F2` only. | Console objects are mostly **ELF** (IDO, GCC, CodeWarrior, sh-elf-gcc, ee-gcc), so *ELF consoles already work* for the compile side. The gap is **Psy-Q PSYOBJ** (custom) and **Hitachi SH COFF** (variant, machine `0x01A8` not yet accepted). Both are small parsers (record framing like OMF). Prioritize ELF consoles first to defer this work. |
| **Typed relocation coverage** | MIPS and PPC types shipped. See [supported relocation fields](#supported-relocation-fields). | Add SH types (`R_SH_DIR32`, `R_SH_REL32`, literal-pool `R_SH_CODE`) where supported by object fixtures. Track heuristic masking separately from typed records. |
| **Pointer widths vary by ABI** | The N64 o32 ABI uses 32-bit pointers on MIPS64 hardware. | Set `pointer_size` from the target ABI. See the ISA table for the eight-byte entries. |
| **Mutator ISA assumptions** | ~15/128 mutations emit or pattern-match x86 codegen idioms (`_asm { int 3 }`, `__try/__except`, `rep movs`, `fs:[0]`). | Tag mutations with `arch` applicability (e.g. `x86_only`, `generic`). Console matching doesn't need these filtered immediately: just disable `x86_only` when arch ≠ x86. Generic C mutations (loop form, const shape, branch order) transfer directly. |

---

## 5.5 Alignment with Adopted ADRs & Existing Docs

Every console feature added under the phases below must follow the ADRs and
the existing docs listed in the tables that follow.

### 5.5.1 ADR map: what each decision means for consoles

| ADR | Decision (1 line) | Console implication |
|-----|-------------------|---------------------|
| **001** Native NE parsing | Non-LIEF formats via a **native loader** (`formats/ne_loader.py`) + **synthetic flat VAs** `(segment<<16\|off)` so every downstream tool works without special-casing. | PS-EXE / N64 ROM / DOL / REL / `1ST_READ.BIN` follow the **same seam**: a dedicated loader module (`rebrew/psexe_loader.py`, `n64rom_loader.py`, `dol_loader.py`, …) that synthesizes `BinaryInfo`/`SectionInfo`. Do **not** bloat `formats/binary_loader.py` with inline parsers: import like `ne_loader`. BE headers must not use LE unpacks (new failure mode vs LE-only NE). |
| **002** Borland vs MSVC enumeration | Enumeration must **probe conditionally** (marker vs markerless); forcing one convention corrupts the other. | MIPS / PPC / SH enumeration (overlays, RELs, delay slots) will have the same two-convention problem. E.g. `splat` overlays vs flat ROM; SH BE vs LE literal pools; DOL's 18 segments vs REL's custom reloc table. Build a `probe_is_code(info, offset, arch)` gate and test both fixtures (one BE ROM + one LE ELF) before claiming coverage. The forced-start trick for markerless segments (ADR-002) is the model for "entry VA lives outside the sweep" on Saturn. |
| **003** Imports degrade to module list | Never fabricate per-API imports when the table is misplaced: **keep the module set, drop the detail**. | Disc-image extraction (ISO9660 → PS-EXE, GCM FST → DOL, GD-ROM → `1ST_READ.BIN`) must obey the same rule: when the FST/ISO directory is unreadable, report the container + module-level records (the disc is a `GCM` containing *a* DOL) and mark per-file VAs as missing; do not synthesize. The sanity gate `count ∈ 1..0x1000` has a console analogue: clamp overlay count / REL count / DOL segment count before synthesis. |
| **004** Intake prunes only exact auto-stubs | [ADR 004](adr/004-intake-prunes-stale-stubs.md) requires the exact generated stub. [ADR 030](adr/030-address-only-source.md) changed the original `// STUB: … 0xVA` form to an `ADDRESS` anchor plus the generated body. Intake keeps edited sources and protects history. | Extend ownership and pruning to overlay identity so each `function_structure.json` can retain a live definition at the same VA. Keep existing safety guards and check that no overlay still owns the file before deleting it. |
| **005** Toolchain detection order | **DIE → PDB (`S_COMPILE3`) → heuristics**. String evidence outranks marker evidence, with a linker-version fallback. | The proposed ELF-header step uses `e_machine` (`EM_MIPS`/`EM_PPC`/`EM_SH`) and `e_flags` to narrow ISA and ABI. Validate compiler-family hints separately using strings such as `Metrowerks`, `libultra`, `SEGASATURN` or `SEGAKATANA` and codegen probes such as SH `fmac` or MIPS `jal` delay slots. Container signatures (`IPL3`, PS-EXE magic, DOL offsets) identify a format. |
| **006** Docker-first toolchains (amended by 007/008/011/016) | One **container image per toolchain-version** (Godbolt model) with a wrapper inside; `rebrew.compiler.toolchain.ToolchainSpec` registry + `rebrew toolchain list/status/pull`. **The host fallback this decision originally described no longer exists**: [ADR-008](adr/008-docker-only-execution.md) removed implicit host fallback for packaged profiles; [ADR-032](adr/032-experimental-unshare.md) later added Podman and experimental unshare, and [ADR-011](adr/011-external-toolchains-checkout.md) moves the Dockerfiles to the sibling recompile-toolchains checkout. | IDO, CodeWarrior `mwcceppc`, Hitachi `shc`, Psy-Q `ccpsx` are **not** new glue: they are new `ToolchainSpec` entries + `<family>/<version>-<arch>/Dockerfile`s in the recompile-toolchains checkout. IDO is the IRIX→Linux-static-recomp analogue of DOSBox: prefer community `ghcr.io/decompme/ido-static-recomp` (Linux-native) over inventing an IRIX emulator. Each one needs an image; a PATH binary is not a fallback. |

### 5.5.2 Doc touchpoints: where existing docs constrain the plan

| Doc | What it already says | Patch for consoles |
|-----|---------------------|---------------------|
| `ARCHITECTURE.md` | Data flow `BIN → load_binary (LIEF) → BinaryInfo → catalog/CMP/diff`; module map lists every package. | Keep the shape: console loaders still produce `BinaryInfo`. Add rows to the module map (`formats/psexe_loader.py`, `formats/n64rom_loader.py`, `formats/dol_loader.py`, `formats/gdrom_loader.py`) and a one-line note that `format != elf/pe/macho/ne` flows through a native loader (ADR-001 pattern), not LIEF. |
| `TOOLCHAIN.md` | Toolchain standardization (ADR-006), MSVC archived toolchains, 16-bit NE support matrix (DONE/FUTURE), DIE/PDB/heuristics chain. | Append a **Consoles support matrix** mirroring the NE matrix covering PS-EXE, N64 ROM, DOL/REL, Saturn flat images, SH ELF, and Dreamcast descrambling. Add sub-section "IDO / CodeWarrior / SHC: vendor fetch" that mirrors the `archaic-msvc` codeload recipe: `docker pull` for IDO-static-recomp + `watcom-win32`-style vendored path for `mwcceppc.exe` / `shc.exe` (user-owned SDK dump, `.gitignore`d). |
| `CONFIG.md` | `format ∈ {pe,elf,macho,ne,mz}`, `arch ∈ {x86_16,x86_32,x86_64,arm32,arm64,mips32,mips64,ppc32,ppc64,sh2,xtensa,alpha,alpha64,ia64}`, preset table, profile table (`msvc-6.0`, `msvc-7.0`, `gcc-14.2.0`, `clang-18.1.8`, `watcom-2.0-win32`), validation (an unknown format or arch is a `ConfigError` at load). | Extend `KNOWN_FORMATS` and `ARCH_PRESETS` in place (proposed: keep unknown values fail-closed). Proposed arch names to reserve: `mips` (BE), `mipsel` (LE), `ppc_gekko`, `sh2eb`, `sh4`, `sh4le`, `armv4t`, `allegrex`, `r5900` (`mips64`, `ppc64`, and `sh2` already exist). Section 5.1's preset list is the source of truth: keep Capstone strings as `CS_ARCH_MIPS` + `CS_MODE_MIPS32` + target endianness etc. so validation messaging stays 1:1 with `detect_format_and_arch`. |
| `WORKFLOW.md` | Canonical iteration loop `todo→skeleton→decomp→write→test→diff→match→prove→verify`; JSON purity; multi-binary `shared/` wrapper pattern. | Console projects reuse the loop unchanged. Add a sibling **`CODEGEN_PATTERNS` per ISA** (not one mega-doc): `docs/CODEGEN_PATTERNS_MIPS.md`, `CODEGEN_PATTERNS_PPC.md`, `CODEGEN_PATTERNS_SH.md`; each seeded from community flag docs + `decomp.me` axes. `CODEGEN_PATTERNS.md` itself gets an index paragraph linking to them. |
| `ANNOTATIONS.md` + `METADATA_FORMAT.md` | `/* ADDRESS: MODULE 0xVA */` gives the source association. `rebrew-functions.toml` owns `MODULE.0xVA` records. E013 checks duplicate VAs within the same module. | Define distinct identities for functions at the same VA in different overlays. The original alternatives were a `MODULE.OVERLAY.0xVA` key or an `overlay = "boot"` field. A field on its own cannot distinguish duplicate keys. Decide identity, binding and E013 behavior together before adding overlay coverage fields. |
| `COVERAGE_DOCUMENT.md` | Clear-text per-target documents (`coverage-<target>.toml` from `rebrew coverage export --output`: `[sections]` with their cells, `[functions]`, `[globals]`, `[metadata]`, `[verify_results]`, `[history]`); every aggregate is derived at load, and the document carries a validated `version` (`_TOML_VERSION`). | Overlay-aware is a **document-format addition**: a stored function row gains `overlay`, and a section and its cells carry the overlay segment they belong to. Whether that bumps `version` is part of the proposal (CONTRIBUTING: a format bump is **Breaking**). Record the added fields in `COVERAGE_DOCUMENT.md`. |
| `OMF_NOTES.md` | Empirical OMF record framing research (Watcom) with sample bytes + "next steps": the pattern for non-LIEF formats. | Use the **same research-note template** for each console container: one committed tiny fixture per format (real PS-EXE header bytes, real DOL header, one `z64` header + splat YAML snippet, one SH ELF LE/BE pair, one descrambled GD blob) + a `docs/{PSEXE,N64ROM,DOL,REL,GDROM}_NOTES.md` per format when it graduates from TODO. Do not speculate record tables: ship fixtures first. |
| `AGENTS.md` + `pyproject.toml` | Build/test/lint conventions; `capstone>=5.0.9,<6`, `lief>=1.0.0,<2`, `tree-sitter`. | No new dep for Phase 0 (capstone already covers MIPS/PPC/SH/ARM). Phase 1+ should not add `pyelftools`/`r2pipe`: LIEF + Capstone + `shlex`-dispatched flag axes cover console objects. If ISO9660/FST parsing needs a dep, prefer shelling out to `7z` (already on most hosts) over vendoring `pycdlib`: see §5.2. |
| `IDEAS-GUILD.md` (replaces the deleted `IDEAS.md`) | Unchecked `- [ ]` idea entries, each with observed pain + proposed feature, sourced from the byte-identical `server.dll` campaign. | On merge, move the §8 brainstorm items that are accepted (overlay editing, GP-relative, vtable triage) into `IDEAS-GUILD.md` as `- [ ]` entries carrying `needs: Phase {N}`, so they appear in the normal triage flow rather than living only in the roadmap. |

### 5.5.3 Cross-cutting invariants to preserve

- **Config-driven + idempotent + no aliases** (`AGENTS.md` / `ARCHITECTURE.md` rules): console arch/format/profile additions must not introduce per-ISA config dialects or compat shims.
- **Metadata routing**: `STATUS`/`CFLAGS`/`BLOCKER` stay in `rebrew-functions.toml` (never inline). Store any future `overlay` field in metadata and define how it relates to address bindings.
- **Synthetic VA discipline**: console VAs must be stable across re-loads (ROM base + file offset, DOL segment base, `segment<<16|offset` for SATURN SH) so `BinaryInfo.va` round-trips and `extract_bytes_at_va` stays canonical.
- **Disc-image honesty**: rebrew's contract is to compare **function bytes**, not disc images. Disc extraction is a convenience on top of the inner binary: the comparison target remains `1ST_READ.BIN`/`*.dol`/decompressed ROM bytes, and `round-trip` verifies those bytes before any re-packaging step.

---

## 6. Detailed console roadmap

This dossier numbers its proposed console tracks independently of the
shipped milestones at the top of the document. A shipped compiler profile
satisfies the compiler prerequisite. Loader, flag coverage and end-to-end
verification checkboxes track separate work.

Each phase is shippable independently and ordered by (decreasing payoff) / (increasing effort + legal risk).

### Phase 0: Foundation: decouple the x86 assumption (1–2 weeks)

> Makes every later phase a *plugin*, not a rewrite. Follows ADR-001/005/006
> seams so nothing in Phase 1+ re-invents them.

- [x] **0.1 Arch preset registry** (`config/constants.py::ARCH_PRESETS`): configure
  Capstone mode and ABI-specific pointer width and padding. Configuration
  rejects unknown architectures. The first additions were `mips32`,
  `mips64`, `ppc32`, `ppc64`, and `sh2`.
- [x] **0.2 ISA-dispatched reloc heuristics** (`matcher/scoring.py`): `_normalize_and_mnems_x86_32`
  handles x86-32; `_normalize_reloc_non_x86` masks MIPS `j`/`jal`, PPC `b`/`bl`,
  and SH `bra`/`bsr` target fields on the heuristic fallback path (typed
  relocs still bypass it). Broader per-ISA field coverage remains open.
- [ ] **0.3 Mutator tagging**: add `arch` tag, mark x86-only mutations, filter in GA when `cfg.arch` != x86.
- [ ] **0.4 Console formats** (`config/constants.py::KNOWN_FORMATS`,
  `formats/binary_loader.py`): admit `psexe/n64rom/dol/rel/xbe/prx/saturnbin`
  as their loaders land. Use the existing loader registry and the
  `is_ne` pattern where applicable. Dedicated native loaders synthesize
  `BinaryInfo`/`SectionInfo` with stable VAs (ADR-001). The original file
  sketches were `psexe_loader.py`, `n64rom_loader.py`, `dol_loader.py`
  and `gdrom_loader.py`.
- [ ] **0.5 Toolchain spec stubs** (`rebrew/compiler/toolchain.py`, ADR-006): reserve `ToolchainSpec` entries + `<family>/<version>-<arch>/Dockerfile` placeholders in the recompile-toolchains checkout for IDO, CodeWarrior, SH GCC, Psy-Q and EE-GCC so every later phase is "fill the Dockerfile + flag axes" rather than new runner glue. *Partly landed: `ido-5.3` and `ido-7.1` ship (ADR-017 names); Psy-Q, EE-GCC, and MWCC profiles are now in the registry. Loader and end-to-end fixture work is tracked below.* The packaged cross toolchains require images. [ADR-008](adr/008-docker-only-execution.md) removed implicit host fallback, and [ADR-032](adr/032-experimental-unshare.md) records the later execution backends.
- [ ] **0.6 Documentation + fixtures-per-format policy** (`docs/CONFIG.md`, `docs/TOOLCHAIN.md`, `AGENTS.md`, `docs/OMF_NOTES.md` template): update arch/profile tables; record the "one tiny hex fixture + one NOTES.md per container" rule (OMF_NOTES.md pattern, see §5.5.2) so reviewers expect `docs/{PSEXE,N64ROM,DOL,REL,GDROM}_NOTES.md` on promotion. Unit-test the registry + capstone mode construction (no binary fixture needed yet).

**Deliverable:** `rebrew cfg target add` + `rebrew binary asm show --target` work for console arches; disassembly is correct, comparison falls back to explicit relocs; every later container/toolchain has a home per ADR-001/006.

### Phase 1: MIPS Family: PS1 + N64 (+ PS2) (3–5 weeks)

> One ISA, three containers.  ELF path already works: container is the novelty.

#### 1A. N64: the beachhead (ship first)

- [ ] **ROM loader** (`rebrew/n64rom_loader.py::_load_n64rom`, ADR-001 native-loader pattern): parse N64 header (PI BSB, checksum, IPL3 offset), synthesize `BinaryInfo` (`format="n64rom"`, one `.text` Section for the decompressed body; handle `z64` byte-swapped ROM via magic `0x80371240` / `0x37804012` / `0x40123780`). Commit a tiny `z64` header fixture + `docs/N64ROM_NOTES.md` (OMF_NOTES.md template). BE unpacks, not LE (risk §9).
- [ ] **`splat` YAML intake** (original proposal: `rebrew intake --splat splat.yaml` or autodetect `splat.yaml`): import an overlay list as multiple `BinaryInfo` views or in-process overlays. Define overlay-scoped identities and per-overlay `function_structure.json` data before extending the catalog and coverage export. Preserve the exact-stub deletion invariant from [ADR 004](adr/004-intake-prunes-stale-stubs.md) as amended by [ADR 030](adr/030-address-only-source.md).
- [x] **IDO profiles** `ido-5.3` and `ido-7.1` ship as image-backed toolchains (`ido/<version>-<arch>/Dockerfile` in the toolchains checkout).
- [ ] **IDO flag axes and EGCS coverage**: validate `-O0..2` × `-G 0..128` × `-non_shared`/`-call_shared` × `-mgpopt`/`-mno-gpopt` × `-xgot`/`-mips2` vs `-mips3`. Consult `decomp.me/platforms/ido` and the `decompals/ido-static-recomp` docs. Confirm any additional EGCS profile against a target.
- [ ] **Heuristics** (`toolchain_detect/__init__.py`, ADR-005): investigate
  the N64 header, `ultra64` / `libultra` strings, and ELF `e_flags` as
  evidence for `ido` or `egcs`. Format and ISA alone do not identify a compiler.
- [ ] **FLIRT** for `libultra`: generate PAT from open `libultra` source (n64decomp/libultra) and ship.
- [ ] **E2E proof target**: SM64 or a minimal IPL3+binary homebrew ROM; demonstrate `intake → skeleton → compile with ido-7.1 via Docker → test → verify` for 3 functions. Requires `docs/CODEGEN_PATTERNS_MIPS.md` stub.

Record the N64 loader and overlay-aware catalog in an ADR when they ship, including the synthetic-VA rule, per-overlay `function_structure.json` and metadata/coverage format impact.

#### 1B. PS1 (reuse the MIPS work)

- [ ] **PS-X EXE loader** (`rebrew/psexe_loader.py::_load_psexe`, ADR-001): `"PS-X EXE"` magic at `0x00`, `pc0/gp0/text_addr/stack` header → single `.text` Section at `0x80010000`, raw offset `0x800`. Handle both raw PS-EXE and ISO9660-wrapped (detect ISO magic `CD001` and extract `SYSTEM.CNF` default EXE path). ADR-003 degrade rule: unreadable ISO dir → keep container record, drop per-file VAs. Tiny PS-EXE fixture + `docs/PSEXE_NOTES.md`.
- [x] **PS1 compiler profiles**: image-backed `psyq-*` and GCC `-psx` profiles ship, including GCC variants with `maspsx`.
- [ ] **PS1 flag coverage**: validate the original GCC MIPS flag axes (`-O0..2` × `-G0..8` × `-mgpopt` × `-fno-delayed-branch`) and establish the workflow for the selected profile. The original sketch proposed a `--maspsx` flag. The registry now has versioned `maspsx` variants.
- [ ] **Heuristics**: `PS-X EXE` magic + Sony copyright string + `libgte` imports (ADR-005 DIE-class magic).
- [ ] **PSYOBJ deferment**: document as future work; SN PSYOBJ is the "fabulated imports" class (ADR-003): never reconstruct from incomplete record tables. Do not block ELF path (homebrew/modern decomp already uses GCC EL ELF + `maspsx`). Reuse OMF_NOTES.md framing when PSYOBJ is revisited.

#### 1C. PS2 (free with the above)

- [x] **EE ELF and compiler images**: EE ELF uses the generic MIPS little-endian ELF loader, and image-backed `ee-gcc-*` profiles ship.
- [ ] **PS2 validation**: establish any R5900-specific preset and validate EE and IOP samples independently. PSP Allegrex belongs to console Phase 5C.

### Phase 2: GameCube: PowerPC Gekko (3–4 weeks, overlaps Phase 1)

> The community with the most deterministic matching pipeline after N64.  Tooling already ships via Docker + Wine.

- [ ] **DOL loader** (`rebrew/dol_loader.py::_load_dol`, ADR-001): parse GC DOL header (18 offsets/sizes + BSS + entry), synthesize 18 Sections (`sec00..sec17`), `text_va` = `text0_va`, BSS as zero-filled virtual Section. Big-endian. Fixture + `docs/DOL_NOTES.md`.
- [ ] **REL loader** (`rebrew/rel_loader.py::_load_rel`, ADR-001): parse REL header + relocation section (REL's custom `R_PPC_*` relocs), produce flat Sections + relocate virtual addrs. RELs are loaded as additional `BinaryInfo` views (one per REL, keyed by module ID). `catalog` enumerates DOL + each REL. ADR-003 clamp: REL count + segment count sanity-gated.
- [ ] **GCM/FST detection**: detect GCM magic (`\xC2\x33\x9F\x3D` at `0x1C`), extract DOL path from FST offset (`0x0420`), handle `boot.bin`/`bi2.bin`/`appldr.bin` skipping. ADR-003 degrade: unreadable FST → module-level `GCM contains DOL` record.
- [x] **CodeWarrior compiler images**: image-backed `mwcc-*` profiles ship. The original `cw_*`/`cw1.0`/`cw2.5`/`cw2.6`/`cw2.7` names were proposals. Validate any additional versioned profile against its target. A GCC PPC profile using `powerpc-eabi-gcc -meabi -msdata=eabi` would be a separately selected compiler.
- [ ] **Flag axes** (`flag_data.py`): sync from `decomp.me/mwcc`; `-O0..4` (`-opt level`), `-inline off/auto`, `-schedule on/off`, `-sym on/off`, `-ipa file`. Small axes (≈200–2k combos).
- [ ] **Heuristics**: DOL magic + `Metrowerks` / `Dolphin` strings + `.init`/`.text` section naming (ADR-005 string backend; ELF header not applicable to DOL).
- [ ] **C++ dispatch**: extend `rebrew data dispatch` for PPC vtables (32-bit `lis`/`addi` hi/lo pairs already detected) + `analyze`'s vtable detection.
- [ ] **E2E target**: a DOL from the `doldecomp` corpus (Melee, SMS); DOL load → catalog → skeleton → `mwcceppc` via Wine → verify. Requires `docs/CODEGEN_PATTERNS_PPC.md` stub.

Record the DOL/REL loaders and any CodeWarrior execution decisions when they ship. Link the chosen overlay identity and synthetic-VA rules.

### Phase 3: SuperH: Saturn SH-2 → Dreamcast SH-4 (4–6 weeks)

> Shared SuperH ISA work.  Saturn is harder (dual-CPU + big-endian); Dreamcast is easier (EL ELF + modern GCC already works).  Do Saturn's loader first, Dreamcast free-rides.

- [ ] **SH ELF loader** (already half-done; LIEF; ADR-005 ELF-header backend): LIEF already parses SH ELF LE (`e_machine=0x2A`) and BE; add SH-2 vs SH-4 detection via `e_flags` + codegen probe (SH-4 `fmac`/`fipr`/`fsca` insns). Figure out whether LIEF wants a custom `_load_sh_elf` or the generic ELF path suffices (validate with real Saturn `0WLDEXE.BIN` descrambled ELFs). BE/LE fixture pair required (risk §9).
- [ ] **Saturn flat binary + ISO9660 loader** (`rebrew/saturn_loader.py::_load_saturnbin`, ADR-001/003): detect ISO9660 (`CD001`) with Saturn `SEGASATURN` security header at `0x0000`; extract first-executable from IP (`SEGA SEGASATURN` at `0x0100`, first file at `0x06004000`). Flat binary → single Section. Synthetic VA stability matters here: keep `0x06004000` base (invariant §5.5.3).
- [ ] **SH COFF parser** (Hitachi `shc` output): extend `matcher/parsers.py` with a SH COFF path (shares OMF record-framing research but simpler; Hitachi COFF is MS-like with `0x01A8` machine type). Needed only for Hitachi `shc` users; GCC SH path uses ELF and doesn't need it. Gate behind `docs/SHCOFF_NOTES.md` + fixture, like Watcom OMF.
- [ ] **Dreamcast descramble + IP.BIN loader** (`rebrew/gdrom_loader.py::_load_gdrom`, ADR-001): detect `SEGA SEGAKATANA` at `0x0000` of `IP.BIN`, handle `1ST_READ.BIN` scramble detection (descramble = de-interleave) and synthesize ELF `BinaryInfo` from the descrambled payload. Reuse SH ELF parse for the payload.
- [x] **SuperH compiler images**: versioned Hitachi `shc-*` and Saturn GCC profiles ship.
- [ ] **SuperH profile and flag coverage**: establish any missing `sh2eb`/`sh4le` GCC profiles and validate `-m2`/`-m4-single`/`-m4` × `-ml`/`-mb` × `-O0..2` × FPU flags such as `-m4-nofpu`. Use image-backed profiles under ADR-006 as amended.
- [ ] **Heuristics**: `e_machine == EM_SH` + `SEGA` IP marker + `Kamui`/`AICA` strings (DC); `libsc` / `Sega Graphics` strings (Saturn). ADR-005: ELF-header family + string backend.
- [ ] **Dual-CPU catalog (Saturn)**: mark functions with CPU affinity (`cpu: master/slave/unknown`) via section range (low work RAM vs high work RAM) or a sidecar map (`saturn_cpu_map.json` from community). `todo`/`status` filter by CPU. Store as metadata field on the function entry (same mechanism as overlay): keeps E013 clean.
- [ ] **E2E targets**: Dreamcast `1ST_READ.BIN` (homebrew ELF via `sh-elf-gcc`) first; Saturn `Jo Engine` demo second. Requires `docs/CODEGEN_PATTERNS_SH.md`.

Record the SuperH loaders and SH COFF parser with BE/LE fixtures. Record Saturn dual-CPU metadata if the `cpu` field becomes a supported contract.

### Phase 4: Shared Hardening & Cross-Cutting (2–3 weeks, interleaved)

> Work that benefits *every* target, console and PC alike. Much of this
> was implicit before: ADRs now make the contract explicit.

- [x] **MIPS and PPC typed relocations** ship through `compare/coff_reloc.py` and `matcher/parsers.py`. See [supported relocation fields](#supported-relocation-fields).
- [ ] **SuperH typed relocations**: add support for SH relocation fields verified by object fixtures. Document MIPS, PPC and SH codegen and `BLOCKER` wording in the proposed `docs/CODEGEN_PATTERNS_{MIPS,PPC,SH}.md`.
- [ ] **Endian-aware extract & LIEF fallbacks**: every `extract_bytes_at_va` should handle BE/LE correctly (it already does; bytes are bytes; only disasm cares). Add BE/LE-aware integer decodes where the loader derives VAs from BE headers (risk §9; gate with header fixtures per §5.5.2).
- [ ] **Overlay-aware intake, catalog, coverage export and status**: decide target and overlay identities for DOL+REL, N64 overlays and Saturn's dual CPUs. The original proposal considered `target.binaries[]` while retaining `binary = ` for single-binary projects. Review that schema alongside the overlay binding and portable-document changes in §5.5.2.
- [ ] **Disc-image-aware `doctor` + `intake`** (ADR-003 degrade rule): `doctor` detects disc images (`ISO9660` / `GCM` / `GD-ROM`) and names the inner binary; `intake` accepts disc image and extracts (via `7z` if present, else error with instructions). Unreadable FST/ISO dir → module-level record only.
- [ ] **FLIRT signature packs per console**: ship or document `.sig` for `libultra`, `libdolphin`, `libsgl`, `libkatana`; add `flirt --pack n64|gc|ps1|saturn|dc` to fetch. `identify-library` already aggregates FLIRT+imports+CRT.
- [ ] **SDK header packs** (`rebrew cfg detect-sdk`): like `detect_crt_sources`, detect vendored `include/` trees for `ultra64`, `dolphin`, `katana`, `sgl` (user-provided SDK dumps).
- [ ] **`round-trip` for ROM/DOL**: add `--format dol|n64rom|psexe` that rebuilds with `ld.lld` + board linker script + (de)scramble step, then verifies header + segment checksums (N64 checksum, DOL BSS, PS1 stack). Invariant §5.5.3: verify **function bytes first**, re-packaging second (round-trip contract, not disc-image equivalence).
- [ ] **Ghidra processor selection**: `ghidra/client.py` already passes VA; ensure console `arch` selects the correct Ghidra processor (MIPS:le:32, MIPS:be:32, ppc:BE:32, SuperH:*/SH2/SH4, ARM:LE:32:ARM).
- [ ] **Console-gap + idea-backlog housekeeping**: move the accepted §8 brainstorm items (overlay editing, GP-relative, vtable triage) into [`IDEAS-GUILD.md`](IDEAS-GUILD.md) as `- [ ]` entries with `needs: Phase {N}` tags (see §5.5.2).

### Phase 5: PPC / Big-Endian Convergence: Wii + Xbox 360 + PSP / Vita + Switch (2–4 weeks, committed)

> The original plan put these tracks in scope. The checklist records
> delivery. The tracks reuse console Phase 2 GameCube
> and Phase 1 MIPS work and existing `x86_64`/`arm64` presets.
> All four ship independently; no new Capstone mode beyond what Phase 0 already adds.
> Each is one native loader + one `ToolchainSpec` (ADR-001/006).

- [ ] **5A Wii** (GC's twin; ship first, ~3 days): **WBFS/RVL disc → `main.dol`** loader; detect `WBFS` magic or `WII` disc magic (`0x5D1C9EA3` at `0x18`), extract DOL path from `boot.bin`/`main.dol` offset; synthesize same 18 `SectionInfo` as DOL; reuse `n64rom`/`dol` overlay machinery. **Profile** proposed Wii-specific CodeWarrior image (versions `3.x`); flag axes identical to GC (`decomp.me/mwcc`). GCM/FST helpers already cover WBFS.
- [ ] **5B Xbox 360** (~1 week): **XEX** loader (proposed): recognize the `XEX2` container, recover its embedded PE image, and map sections and addresses for the Xenon target. PE parsing applies to the recovered image. **Compiler investigation:** use the shipped Win32 `msvc-8.0` and `msvc-9.0` profiles as references for X360 support; objects are COFF, already parsed. No new Capstone (Xenon = PPC BE, same as GC/Wii). Flag axes from `decomp.me` win32.
- [ ] **5C PSP / Vita** (~1 week, MIPS family): **PRX** loader (`~PSP` magic at `0x00`, relocatable ELF; LIEF ELF + custom `PRX` reloc fixup; like REL, synthesize `Sections` from PRX header). **Profiles**: `psp-gcc-1.3.1` ships (the original sketch used `mipsel-psp-elf-gcc -march=allegrex -G 0`). Vita compiler integration remains proposed (`arm-vita-eabi-gcc -mcpu=cortex-a9`). Flag space tiny. Completes MIPS lineage PS1→PS2→PSP (Capstone `MIPS+LE` already done in Phase 1).
- [ ] **5D Switch** (~1 week, future-proofing): **NRO/NSO** loader (`NRO0` at `0x10` / `NSO0` at `0x00` + `MOD0` magic, inside `PFS0`/`HFS0` NSP/XCI); each is ELF with `MOD0` header (`.text` at `0x00`); LIEF ELF parse + descramble for `NSO` compression (BLZ-like). **Profile** `clang-aarch64` (`aarch64-none-elf-clang`, posix flags, no runner); `arm64` Capstone preset already exists. Container fixture + `docs/NRONSO_NOTES.md`.
- [ ] **Deferrals (still ASM-only blockers):** PS2 VU0/VU1 COP2/VCmd microcode, not C; document as blocker like SEH helpers (`CODEGEN_PATTERNS_MIPS`).
- [ ] **Shared deliverable:** `rebrew doctor` names `WBFS/XEX/PRX/NRO/NSO` containers; `rebrew intake` accepts WBFS/XCI/ISO and extracts inner DOL/NRO/`~PSP` ELF (same `7z`-or-error policy as GCM/GD, §5.2).

Record the Wii WBFS/XEX and PRX/NRO/NSO loader decisions when they ship.

### Phase 6: ARM Handheld Cluster: GBA → DS → 3DS (2–3 weeks)

> One ISA dispatch, three containers. Closes the ARM family started by `arm32/64` and `sh4/arm7` (DC).
> GBA is the cheapest proof (flat ROM, single binary); DS introduces the dual-binary catalog (like Saturn §3.4); 3DS is NCCH on top.

- [ ] **6A GBA** (ship first, ~1 week; gold-standard `agbcc` decomp): **GBA flat ROM** loader (`Nintendo` logo CRC at `0xA0`, entry `0x08000000` `b` at `0x00`); single `SectionInfo` at `0x08000000`. **Profiles** `agbcc` and `agbcc-arm-gba` ship. The original GCC alternative used `arm-none-eabi-gcc -mthumb -mcpu=arm7tdmi`. Capstone `ARM + ARM/THUMB` dispatch already covers it (Phase 0). Fixture `docs/GBA_NOTES.md`.
- [ ] **6B DS** (~1 week, dual-binary like Saturn): **NDS Nitro header** → `arm9.bin` + `arm7.bin` loader (`NTR`/`NDS` magic at `0x00`, ARM9 at `0x02000000`, ARM7 at `0x03800000`, `arm9.bin` offset at `0x20`); synthesize two `BinaryInfo` views (or `overlay` = `arm9`/`arm7`). Dual-binary catalog reuse of Saturn's `cpu`/`overlay` metadata field (§5.5.2). **Profiles**: validate the existing versioned Nitro SDK `mwccarm-*` images and the proposed GCC flags (`-mcpu=arm946e-s / arm7tdmi`).
- [ ] **6C 3DS** (CXI/CIA, ~1 week): **NCCH** loader (`NCCH` magic at `0x100`, `Code` segment at `Code offset` → `.code` ELF at `0x00100000` inside `CXI`/`CIA`); parse `CXI` header → extract `.code` ELF via `BinaryInfo` (LIEF ELF). Handles CIA (`PFS0`) container. Fixture `docs/CXI_NOTES.md`.
- [ ] **Shared:** `CODEGEN_PATTERNS_ARM.md` seeded from `agbcc`/`gcc-arm` decomp.me axes (`-mthumb/-marm`, `-mcpu`, `-O1/-O2`, `-fomit-frame-pointer`); ARM delay-slot / literal-pool tracking (same GP-relative note as MIPS §8.2).

Record the GBA, NDS and 3DS loader decisions when they ship.

### Phase 7: Cell (PS3 PPU, SPU deferred); optional prestige (3–4 weeks)

> PS3 completes the PPC timeline Wii→360→PS3. Only the PPU is C/C++; SPU is vector microcode.
> High signal (MGS4, Demon's Souls) but after ARM: ship only when a project needs it.

- [ ] **PPU loader** (`ppu-elf`, ELF64-BE): `elf64-powerpc` (LIEF `elf64`); Capstone `PPC + 64` (`CS_ARCH_PPC + CS_MODE_64`). Single `SectionInfo` set. **Profile** `ppu-gcc` (`powerpc64-elf-gcc`, Wine optional). Flag space tiny.
- [ ] **SPU loader (parse-only)** (`spu-elf`): `SPU` ELF (`e_machine 0x17` / `0x07`); Capstone `SPU` mode (`CS_ARCH_SPARC?`; verify, else treat as raw SPU dump + Ghidra processor `Cell Broadband Engine` / `MIPS:SPU`). Dual catalog (like Saturn/DS) with `cpu: ppu/spu`.
- [ ] **SPU byte-matching DEFERRED:** document SPU microcode as ASM-only BLOCKER (same class as VU0/VU1, SEH helpers `CODEGEN_PATTERNS.md`). No GA/mutator for SPU in Phase 7.
- [ ] **Ghidra:** PPU = `PowerPC:BE:64:64`, SPU = `Cell:SPU:32`; ensure `ghidra/client.py` processor selection covers both.

Record the PS3 PPU/SPU catalog decision if the parse-only SPU track ships.

---

## 7. Original console workflow proposals

The snippets below sketch the console workflow this roadmap is aiming at.
They are not the shipped CLI: some flags (`rebrew data list --scan`,
`rebrew coverage report --serve`, `rebrew library identify --all`,
`rebrew build round-trip --format`, `rebrew intake --splat`) belong to phases
described earlier and do not exist yet. Where a flag does ship under a
different name, the roadmap uses the shipped name. Verify any flag against
`rebrew <command> --help`.

### 7.1 The solo reverser (one ROM, no prior RE)

```bash
# 1. Onboard: handles disc images, detects N64 ROM + overlays + toolchain
rebrew intake original/baserom.z64          # → uses splat.yaml if present
rebrew doctor                                # → "detected IDO 7.1, profile ido-7.1 fits"
rebrew cfg module set-cflags default "-O2 -G 8"    # per-overlay presets later
rebrew binary analyze --output report.md            # toolchain, strings, SDK libs, FLIRT

# 2. Triage
rebrew todo --category start-function                # eligible funcs, filtered (skip SDK)
rebrew similarity function 0x80001234 --limit 5            # find similar funcs to batch

# 3. Skeleton → edit → match
rebrew skeleton 0x80001234
$EDITOR src/Target/func_80001234.c
rebrew test src/Target/func_80001234.c       # ido-7.1 compile + compare (Docker IDO or GCC)
rebrew diff 0x80001234                        # mnemonic diff (MIPS BE, Capstone)
rebrew match run src/Target/func_80001234.c # GA + flag sweep (small console flag space)
rebrew binary asm show 0x80001234 --size --imports # original sketch; --size takes a byte count in the current CLI

# 4. Global data
rebrew data dispatch --scan --gen-header # original sketch; current commands are data dispatch and data header

# 5. Verify & rebuild
rebrew verify --jobs 8                   # incremental, cached
rebrew build round-trip --format n64rom --overlay boot --fix-headers
```

### 7.2 The platform chameleon (multi-target project)

```toml
[targets.ps1_game]
binary = "original/SLUS_001.00"   # ISO9660 auto-extracted
arch   = "mipsel"
format = "psexe"
[targets.ps1_game.compiler]
profile = "psyq"                  # mipsel-elf-gcc + maspsx

[targets.n64_game]
binary = "original/baserom.z64"
arch   = "mips"
format = "n64rom"
[targets.n64_game.compiler]
profile = "ido-7.1"                 # Docker ido-static-recomp
```

`rebrew todo --target ps1_game`, `--target n64_game`, shared `skeleton.py` + Ghidra sync per target.

### 7.3 The library cartographer

```bash
# Build FLIRT signatures from SDK .a/.lib once, then every project benefits
rebrew library signatures sdk/libultra/libultra.a --output sigs/libultra.pat
rebrew library signatures sdk/libdolphin.a --output sigs/libdolphin.pat
rebrew library scan-signatures sigs/                           # → auto-labels SDK functions as library_*.h
rebrew library identify --all --fix-source   # merges FLIRT + imports + toolchain signals
```

### 7.4 The CI/verify bot

```bash
rebrew verify --json --all-targets > verify.json
rebrew verify --compare                       # regression check
rebrew coverage export --output snapshots/                               # writes today's snapshot; overlay support is proposed
rebrew coverage report                       # static HTML for the PR artifact
```

---

## 8. Brainstorm: Extra Console-Useful Features

Ideas beyond "port the existing engine": native console strengths that would be *new* capabilities in Rebrew.
Command names below are proposals, not shipped CLI (for example `rebrew todo --c++`,
`rebrew match run --seed-project`, `rebrew binary resource --diff-iso`, and
`rebrew intake --decomp-me` / `--splat` do not exist). Verify any flag against
`rebrew <command> --help`.

### 8.1 Overlay/REL-Aware Editing
- `rebrew source split` / `merge` already exist: extend to overlay boundaries (one file per overlay, like N64's `src/boot`, `src/ovl_Boss`). `cu_map` should infer CU boundaries *per overlay* (linker script = authoritative partition).

### 8.2 Literal-Pool & GP-Relative Tracking
- N64/PS1/PS2 MIPS use `$gp` to reach small data (`.sdata`/`.sbss`); SH literal pools do similar. `rebrew data list` could track `gp`-relative globals and emit `__gp`-anchored `extern`s so C re-declarations produce `gp`-relative `lw` instead of `lui`/`addiu` pairs: a frequent mismatch source. This is console-specific codegen, and Rebrew could *generate* it rather than require hand-tuning.

### 8.3 C++ Demangle & Vtable-First Triage
- GC/DC are C++ heavy. `rebrew todo --c++` that ranks functions by `is_vtable_entry`, `is_pure_virtual`, or `has_vtable_cross_ref` would let reversers knock out class hierarchies bottom-up. Ghidra's `analyze-vtable` MCP tool already feeds this; expose it in `todo`/`depgraph`.

### 8.4 Match-Seeding Across Ports
- Many games shipped on multiple consoles with shared C sources (e.g. Tony Hawk PS1↔N64, Crazy Taxi DC↔PS2). Add `rebrew match run --seed-project ../ps1-port` that seeds cflags/mutations from the port where a function was already matched. `solutions_db` already supports cross-project seeding.

### 8.5 Asset/Filesystem diff helper
- PS1/GC/Saturn/DC assets live alongside code in the same disc image. A lightweight `rebrew binary resource --diff-iso` that `diff`s extracted filesystems (FST vs ISO9660 vs GD) after a source rebuild would close the `round-trip` loop at the disc-image level (not just the inner executable).

### 8.6 ARM7/AICA world for Dreamcast
- The original sketch proposed `arch=arm7` and `arm-eabi-gcc` for the
  separate ARM7 blob. A second target can own a separate catalog, as in
  `server.dll` and `client.exe` projects. A loader, validated CPU mode
  and matching compiler remain prerequisites.

### 8.7 `decomp.me` / `splat` import
- One-shot `rebrew intake --decomp-me <scratch_id>` or `rebrew intake --splat splat.yaml` that auto-fills `rebrew-project.toml` from existing decomp.me / splat metadata, so porting an in-progress community decomp into Rebrew is minutes not hours.

---

## 9. Risks & Open Questions

| Risk | Mitigation |
|------|------------|
| **Proprietary SDK/toolchain legality** (IDO, CodeWarrior, Psy-Q, SHC) cannot be vendored. | Check the acquisition requirements for each registered image in the toolchains checkout. Use the documented acquisition path for each packaged image. |
| **PSYOBJ parser is a project unto itself**: SN object format is undocumented and variant-heavy. | Defer PSYOBJ; PS1 users can match via `mipsel-elf-gcc` + `maspsx` (established community workaround). PSYOBJ parser, if built, reuses the OMF record-framing skill from `docs/OMF_NOTES.md`. |
| **N64 overlay linking is complex**: one ROM = many linker scripts; naïve flat rebuild produces a corrupt ROM. | Lean on `splat` as source of truth: re-import `splat.yaml` on `round-trip` and delegate link to `splat`'s generated ldscripts rather than re-inventing them. |
| **Capstone version drift for SuperH**: Capstone's SH support is younger than MIPS/PPC. | The `capstone>=5.0.9,<6` dependency supports SH; add a `tests/fixtures/sh2-encode` round-trip test early to pin correct `CS_MODE_SH2/SH4` selection. |
| **Big-endian header parsing bugs**: DOL / N64 ROM / SH BE headers are all BE; loader must not use LE unpacks. | Add per-format header fixtures and `test_binary_loader_*` tests that assert `va`/`file_offset` for each segment against a hex dump before any scoring work. |
| **Dual-CPU Saturn: which CPU owns the function?** | Treat CPU affinity as ornament (like `BLOCKER` today) and filter on it: don't impose a two-catalog requirement until a Saturn project demonstrates the need. Simplest: one catalog with `cpu` tag. |
| **Flag-space curation churn**: IDO vs CW vs sh-gcc flag semantics shift per minor version. | Sync from `decomp.me` platforms (already curated) and tag profiles with compiler version (`ido-7.1`, versioned `mwcc-*`) instead of trying to make one profile fit all. |
| **Community fragmentation** (GC uses `doldecomp`, N64 uses `splat`, PS1 uses `psxdecomp`) each has its own YAML/catalog conventions. | Rebrew as *complement*, not replacement: import their catalogs, export `rebrew_globals.h`/`types.h` they understand, and provide the missing workbench (STATUS/verify/match) on top. |

---

## 10. Appendix: Quick-Reference Tables

### A. ISA at a glance

| Console | ISA family | Arch preset (proposed) | Capstone | Endian | ptr | Notable |
|---------|-----------|------------------------|----------|--------|-----|---------|
| PS1 | MIPS-I (R3000) | `mipsel` | `MIPS + MIPS32 + LE` | LE | 4 | Delay slot |
| N64 | MIPS-III (R4300) | `mips32` (ships) | `MIPS + MIPS32 (BE)` | BE | 4 | o32 ABI, `$gp` |
| GC | PowerPC 750 | `ppc_gekko` | `PPC + MODE_32` | BE | 4 | Paired singles |
| **Wii** | PPC Broadway (750CL+, Gekko+) | `ppc32` (ships) | `PPC + MODE_32` | BE | 4 | GC→Wii, cw `3.x` |
| **Xbox 360** | PPC Xenon (PPC, 3 cores) | `ppc_xenon` | `PPC + MODE_32/64` | BE | 4 | XEX, PPU-family |
| Saturn | SuperH SH-2 | `sh2` | `SH + SH2 + BE` | BE | 4 | 16-bit enc. |
| DC | SuperH SH-4 (+ ARM7) | `sh4` / `arm7` | `SH+SH4+LE` / `ARM+ARM` | LE | 4 | FPU vec |
| **GBA** | ARM7TDMI (ARMv4T) | `arm7` (`arm_gba`) | `ARM + ARM/THUMB` | LE | 4 | `agbcc`, flat `0x08000000` |
| **DS** | ARM9 + ARM7 (dual) | `arm9` + `arm7` (two `BinaryInfo`) | `ARM + ARM/THUMB` | LE | 4 | Dual-binary like Saturn |
| **3DS** | ARM11 + ARM9 (CXI/CIA) | `arm11` (`arm_3ds`) | `ARM + ARM/THUMB` | LE | 4 | NCCH, `Code` ELF |
| **Switch** | ARM64 Cortex-A57 | `arm64` (ships) | `ARM64 + ARM` | LE | 8 | `NRO0`/`NSO0` ELF, `MOD0` |
| **PS3 PPU** | PPC64 PPU (Cell) | `ppc64` | `PPC + 64` | BE | 8 | `elf64-powerpc` |
| Embedded targets | Xtensa | `xtensa` (ships) | `CS_ARCH_XTENSA + CS_MODE_LITTLE_ENDIAN` when the installed Capstone has it; else `xt-objdump` decode | LE | 4 | Little-endian ELF |
| PS3 SPU | SPU (vector, deferred) | `spu` (parse-only) | `SPU` (verify) | LE | 4 | ASM blocker: no GA |
| PS2 | MIPS R5900 | `r5900` | `MIPS+MIPS32+LE` | LE | 4 | COP2 VIF/VU |
| Xbox | x86 PIII | `x86_32` | `X86+32` | LE | 4 | ISA preset ships. XBE loading is proposed. |
| PSP | MIPS Allegrex | `allegrex` | `MIPS+MIPS32+LE` | LE | 4 | VFPU |
| Vita | ARM Cortex-A9 | `arm32` (ships) | `ARM + ARM` | LE | 4 | Container support remains proposed |
| PS4 etc | x86_64 | `x86_64` | `X86+64` | LE | 8 | ISA preset ships. Platform matching is unvalidated. |

The listed Switch, PS3 PPU and PS4 ABIs use eight-byte pointers.

<a id="b-binary-container-at-a-glance-rev"></a>

### B. Binary-container at a glance (proposed)

The built-in formats are `pe`, `elf`, `macho`, `ne`, and `mz`
(`KNOWN_FORMATS`); `elf` already covers PS2 EE/IOP. The console
containers below are proposed loaders, not shipped detection — a
`rebrew.binary_loaders` plugin is the current extension point for a
novel container.

| Console | Container(s) | Detected by (proposed) | Loader synthesis (proposed) | Round-trip check |
|---------|--------------|-------------|------------------|------------------|
| PS1 | PS-X EXE (inside ISO9660) | `PS-X EXE` magic + `CD001` | 1 Section `@0x80010000`, off `0x800` | `SYSTEM.CNF` entry + EXE header |
| N64 | ROM (`z64` BE) | `0x80371240` / IPL3 | 1 outer + overlay Sections from `splat.yaml` | N64 checksum (`CRC1/CRC2`) |
| GC | DOL + REL (inside GCM) | DOL text/data off table + GCM magic | 18 Sections + per-REL Sections | DOL BSS + FST + `bi2.bin` |
| **Wii** | DOL `main.dol` (inside GCM/WBFS `WBFS`/`RVL`) | `WBFS`/`WII` magic + DOL table | 18 Sections (identical to GC) | DOL + `boot.bin` + FST |
| Saturn | Flat bin (inside ISO9660 `SEGASATURN`) | `SEGA SEGASATURN` IP | 1 Section `@0x06004000` | IP + first-executable CRC |
| DC | `IP.BIN` + `1ST_READ.BIN` (scrambled ELF) | `SEGA SEGAKATANA` | Descrambled ELF via existing ELF path | Scramble parity + `IP.BIN` |
| **GBA** | Flat ROM `0x08000000` | `Nintendo` logo CRC + `0x08000000` entry | 1 Section `@0x08000000` | Logo CRC |
| **DS** | `arm9.bin` + `arm7.bin` (inside NDS Nitro header) | `NTR`/`NDS` magic (`0x00`), Nitro header (`arm9 off @0x20`) | 2 `BinaryInfo` (`arm9` `@0x02000000`, `arm7` `@0x03800000`) | Nitro CRCs + `arm9`/`arm7` headers |
| **3DS** | `.code` ELF (`0x00100000`) inside CXI/CIA `NCCH` | `NCCH` header + `0x100` magic | 1 ELF Section `@0x00100000` (LIEF) | NCCH hash + `Code` offset |
| **Switch** | NRO (`NRO0`) + NSO (`NSO0`+`MOD0`) inside NSP/XCI `PFS0`/`HFS0` | `NRO0`/`NSO0` + `MOD0` | 1 ELF Section `@0x00` (`MOD0`-derived) | NRO hash / NSO BLZ descramble |
| **PS3** | PPU `SELF`/ELF64 + SPU `SPU` ELF (dual) | ELF `e_machine` (`PPC64`/`SPU 0x07/0x17`) | PPU Sections + SPU Sections (deferred) | PPU ELF entry |
| **Xbox 360** | XEX container with embedded PE | `XEX2` magic | Proposed container extraction and section mapping | Parse the recovered PE separately |
| PS1 spillover | PSEXE/ISO described in §3.1 | n/a | n/a | n/a |
| PS2 | ELF (EE) + IOP ELF | ELF `e_machine=0x08` | LIEF ELF | ELF entry |
| Xbox | XBE | `XBEH` magic | Proposed XBE section mapping | XBE entry point and section bounds |
| PSP | PRX (`~PSP`) | `~PSP` magic | PRX ELF (reloc fixup) | `~PSP` header + relocs |
| Vita | ARM SELF | `SCE` magic | LIEF ELF | ARM SELF |

### C. Original compiler profile proposals

The table records proposed names and runners. The registry ships image-backed
`ido-5.3`, `ido-7.1`, `mwcc-*`, `psyq-*`, `ee-gcc-*`, `shc-*`,
`psp-gcc-1.3.1`, `agbcc`, and `agbcc-arm-gba` profiles. Use
`rebrew toolchain list` for registered names and
`rebrew toolchain status <profile>` to inspect local availability.
`rebrew toolchain build` and `rebrew toolchain pull` prepare images where
the build inputs or published images are available.

| Compiler family | Versions seen | Rebrew profile(s) | Runner | Object | Notes |
|-----------------|---------------|-------------------|--------|--------|-------|
| Psy-Q `CCPSX` | 3.2–4.7 | `psyq-*` | Compiler image | PSYOBJ / ELF (GCC) | `maspsx` for ASM stubs |
| IDO / MIPSPro | 5.3, 7.1, 7.30 | `ido-5.3`, `ido-7.1` | Docker `ido-static-recomp` (Linux) | ELF | Flag space tiny |
| EGCS / GCC MIPS | 2.7, 2.95, 4.x | `gcc` (`-march=mips2/3`, original sketch) | Select a versioned MIPS compiler image | ELF | Rare third parties |
| CodeWarrior PPC (GC) | 1.0–2.7 | `mwcc-*` where available | Compiler image | ELF | decomp.me axes exist |
| CodeWarrior PPC (Wii) | 2.7–3.x | Wii-specific profile proposed | Compiler image | ELF | WBFS → DOL, same as GC |
| MSVC XBE (Xbox) | 6, 7 | `msvc-6.0`/`msvc-7.0` | Compiler image | COFF | Compiler profiles ship. XBE loading is proposed. |
| **MSVC X360** | 8, 9 (`CL 14/15`) | `msvc-8.0` / `msvc-9.0` are shipped Win32 profiles | X360-specific integration proposed | COFF | Proposed XEX extraction before PE parsing |
| **PPU-GCC (PS3)** | 4.x–9 | `ppu-gcc` | `powerpc64-elf-gcc` | ELF64-BE | PPU only; SPU deferred |
| **PSP-GCC** | 4.x | `psp-gcc-1.3.1` | Compiler image | PRX ELF | Allegrex `R4000` |
| **Vita GCC** | 4.x–10 | `vita-gcc` | `arm-vita-eabi-gcc` | ARM ELF | Cortex-A9 |
| **agbcc / ARM GBA** | 2.95 + agbcc | `agbcc` / `agbcc-arm-gba` | Compiler image | ELF / flat | GBA `0x08000000` |
| **ARM DS/3DS** | 4.x–10 | `arm-ds` / `arm-3ds` | `arm-none-eabi-gcc` | ELF / Nitro/NCCH | Dual-binary (DS), CIA/CXI |
| **Clang AArch64 (Switch)** | 9–17 | `clang-aarch64` | `aarch64-none-elf-clang` | ELF (NRO/NSO) | `MOD0`, NSO BLZ |
| Hitachi SHC | 5.0, 6.x, 7.x | Versioned `shc-*` | Compiler image | SH COFF | Optional after GCC |
| GCC SH | 2.95..13 | `sh-elf-gcc` (`sh2`/`sh4` subs) | native `sh-elf-gcc` | ELF | Primary for Sega |
| EE-GCC | 2.9, 3.2 | Versioned `ee-gcc-*` | Compiler image | ELF | PS2 |
| ARM GCC (DC ARM7) | 4.x..13 | `gcc` (`-march=armv4t`) | native `arm-none-eabi-gcc` | ELF | DC ARM7; template for GBA/DS |

<a id="d-effort-envelope-engineering-estimate-rev"></a>

### D. Original engineering estimates

| Phase | Scope | Est. | Dependencies | Can ship alone |
|-------|-------|------|--------------|----------------|
| **0 Foundation** | Arch registry + ISA dispatch + `format` | 1–2 w | None | **Yes** |
| **1A N64** | ROM loader + splat + IDO/GCC profiles | 2–3 w | 0 | **Yes** |
| **1B PS1** | PS-EXE loader + PsyQ/GCC profile | 1 w | 0, 1A | **Yes** |
| **1C PS2** | Presets only (ELF already works) | 2 d | 1A | **Yes** |
| **2 GC** | DOL/REL loaders + CW profile | 3–4 w | 0 | **Yes** |
| **3 Saturn/DC SH** | Saturn bin + SH COFF + DC descramble | 4–6 w | 0 (SH ISA) | **Yes** |
| **4 Hardening** | Overlays, reloc typing, disc-aware intake, FLIRT packs | 2–3 w | 1A, 2, 3 | **Yes** |
| **5 PPC convergence** | **5A Wii (~3d) + 5B 360 (~1w) + 5C PSP/Vita (~1w) + 5D Switch (~1w)** | **2–4 w** | 0, 1, 2 | **Yes: each sub-phase ships alone** |
| **6 ARM handhelds** | **6A GBA + 6B DS (dual) + 6C 3DS (NCCH)** | **2–3 w** | 0 (ARM ISA) | **Yes** |
| **7 Cell (PS3)** | PPU ELF64-BE (SPU parse-only, deferred GA) | 3–4 w | 5A (PPC) | **Yes (optional)** |

*All phases overlap; wall-clock with one engineer ≈ 4–6 months to "usable for PS1+N64+GC+Wii+Switch+GBA" (the old 3-4 mo estimate was pre-§3.7). Phases 5–7 each compound on 0's ISA dispatch so no new sequels to Phase 0.*

---

## 11. Sources & Prior Art

- **Rebrew own research**: `docs/TOOLCHAIN.md` (x86 profile caveat, NE loader pattern), `docs/OMF_NOTES.md` (binary container parser pattern to reuse for PSYOBJ/DOL/ROM), `docs/CODEGEN_PATTERNS.md` / `docs/GA_MUTATIONS.md` (what transfers), `src/rebrew/formats/binary_loader.py` / `src/rebrew/config/constants.py` (seams to extend).
- **Console tooling canon**: `splat`/`splat64` (N64 ROM → splat.yaml), `doldecomp`/`dtk` (GC DOL/REL), `ndstool`/`gdit` (disc images), `maspsx` (Psy-Q ASM proxy), `psxdecomp`, `ghidra-dreamcast-loader`, `ido-static-recomp` (Linux-native IDO), `KallistiOS` (Dreamcast GCC), `Jo Engine` (Saturn), LIEF (ELF/PE/COFF), Capstone (ISA).
- **Compiler corpora**: `decomp.me` compiler repo (`platforms/win32`, `platforms/mwcc`, `platforms/ido`, `platforms/ps1`), `archaic-msvc` (MSVC model to mirror for SDK vendors), `OmniBlade/decomp.me` releases.
- **Decomp communities**: SM64/OOT (N64), doldecomp Melee/SMS/WW (GC), PS1/PS2 matching discords, Dreamcast `dcdecomp`, Saturn `saturndecomp`; all converge on the same byte-match loop documented above.
- **IDs & standards**: Hitachi SH COFF `e_machine` values (`0x2A` sh), MIPS ELF `e_flags` ISA levels, N64 IPL3 header layout, GC DOL spec (`yagcd`), Dreamcast GD-ROM scramble (`scramble.exe` algorithm), PS-X EXE header (`EXEC`).

> Capstone and LIEF capabilities verified against their current docs; toolchain version strings (Psy-Q 3.2–4.7, IDO 5.3/7.1, CodeWarrior 1.0–2.7, SHC 5–7) are community-consensus ranges from decomp project READMEs.

---

<a id="12-decision-proposal-rev-phases-57-committed"></a>

## 12. Original decision proposal

1. Approve **Phase 0** immediately: it provides shared ISA dispatch for later console work. The fallback relocation heuristics remain open. Adds the one rule reviewers will enforce: **one tiny hex fixture + one `NOTES.md` per container** (OMF_NOTES.md pattern, §5.5.2).
2. Green-light **1A N64** as the pilot (lowest risk, largest community, most reusable for PS1/PS2) with a single E2E ROM as the exit criterion. Ship with the overlay-aware coverage document + `CODEGEN_PATTERNS_MIPS.md`.
3. Queue **2 GC** in parallel with **1B PS1**, both exercise MIPS vs PPC independently. GC ships `CODEGEN_PATTERNS_PPC.md`; PS1 defers PSYOBJ (ADR-003).
4. **Phase 5 was added to the proposal**: Wii (versioned CodeWarrior profile, ~3d), Xbox 360 (XEX and compiler investigation using `msvc-8.0`/`msvc-9.0` as references, ~1w), PSP/Vita (PRX, ~1w), and Switch (NRO/NSO with proposed `clang-aarch64`, ~1w). The [console checklist](#6-detailed-console-roadmap) describes each independently shippable track.
5. **Phase 6 ARM handheld proposal**: GBA (`agbcc`, flat `0x08000000`, ~1w) → DS (Nitro `arm9`+`arm7` dual-binary, like Saturn, ~1w) → 3DS (NCCH `Code` ELF, ~1w). Closes ARM family started by `arm32/64` + DC `arm7`. One `CODEGEN_PATTERNS_ARM.md`.
6. **Phase 7 Cell optional**: PS3 PPU `elf64-powerpc` (SPU parse-only, GA deferred) 3–4w, after 5A. Start when a project needs it. The §10 ISA table distinguishes presets from platform support.
7. Defer **PSYOBJ and SH COFF custom parsers + SPU GA + VU microcode** until a real project requires them: ELF/GCC paths give projects a way to proceed while those parsers are deferred. Every deferral is an honest `BLOCKER: ASM-only` (SEH-helper analogue, CODEGEN_PATTERNS.md invariant).
8. Record settled architectural decisions in numbered ADRs when they ship. Write a PRD for each phase as it becomes active work.

The [detailed console roadmap](#6-detailed-console-roadmap) tracks the work. The appendix retains the original effort estimates.

---

## Addendum A: Assembly Era Consoles (2nd–4th Gen); Brainstorm

> **Status:** Brainstorm / non-committed; 2026-08-12. Not an RFC: no
> decision is being requested and no option is recommended; do not treat
> this addendum as a proposal awaiting a decision.
> **Scope:** NES, Master System / Game Gear, Game Boy (/Color), PC Engine / TurboGrafx-16,
>            Mega Drive / Genesis, SNES, Neo Geo, Atari 2600/7800; i.e. the
>            hand-written assembly era *before* 5th-gen C.
> **Why an addendum:** These consoles were deliberately excluded from the main
> roadmap (§3.7). The main roadmap is a *compiler-in-the-loop* story.
> Assembly-era games have **no compiler to loop**: they are 95% hand-written ASM.
> Rebrew's matching engine does not apply verbatim, but *most of the workbench*
> does. This addendum brainstorms how Rebrew could still be useful without
> pretending the problem is C.

Some C compiler profiles now ship for this era, including `cc65-2.19-c64`,
`llvm-mos-23.3.0-nes`, and `gbdk-4.5.0-sm83`. The C64 cc65 and SM83 SDCC
profiles are compile-only. The workflows below remain proposals.
Mixed C and assembly verification would need a way to select each compiler
or assembler for its source files.

### A.1 Why the assembly era is a different problem

| Axis | 5th-gen+ (main roadmap) | 2nd–4th gen (this addendum) |
|------|--------------------------|------------------------------|
| Language | C/C++ (deterministic cross-compiler) | Hand-written ASM (ca65/wla-dx/rgbds/bass *after* the fact) |
| Matching target | `C source → compiler → obj bytes → reloc-aware compare` | `ASM source → assembler → ROM bytes → verbatim compare` |
| Flags matter? | Yes (`-O2` vs `-O1`, `-G`, `cw -inline`…) → `flag_sweep` + `BLOCKER: flag` | No: assembler is 1:1. Options are bank layout / macro style / directive choice. `flag_sweep` is irrelevant. |
| GA useful? | Yes (128 `mut_*` C rewrites nudge the compiler) | No: `mutator.py` is dead weight. ASM "matching" is formatting/structuring, not logic search. |
| `BLOCKER` taxonomy | Register allocation, `reloc`, `switch table`, `SEH helper` | Bank boundary, self-modifying code, cycle-timed raster, mapper IRQ, CHR bankswitch |
| Community output | Matching *recompilation* (`rebrew verify → EXACT`) | Full *disassembly* (`disasm + split + data = rebuildable ROM`) |

**Takeaway:** Rebrew's value for assembly era is not `match.py`; it is
`catalog + asm + data + status + todo + similar + xrefs + Ghidra sync + round-trip`,
i.e. the **disassembly workbench** around the loop.

### A.2 Dossier: assembly targets at a glance

| Console | CPU | ISA family | Capstone | Endian | Arch preset (proposed) | Assembler (modern) | Binary container | Notes |
|---------|-----|------------|----------|--------|------------------------|--------------------|------------------|-------|
| **NES** | Ricoh 2A03 (6502, no decimal) | MOS 6502 | `MOS65XX + 6502` | LE | `mos6502` | `ca65` (cc65), `asm6`, `wla-6502` | **iNES / NES 2.0** (`NES\x1A` + 16 B header + PRG + CHR) → mapper 0..~500 | PRG = `0x8000` flat; mappers = bankswitch (MMC1/3/5, VRC6). |
| **Master System / GG** | Zilog Z80 | Z80 | `Z80` | LE | `z80` | `wla-z80`, `sjasmplus` | Flat ROM (`0x0000`, `TMR SEGA` at `0x7FF0`) + `.sms` header | Page size 16K, Sega mapper. |
| **Game Boy / Color** | LR35902 (SM83; Z80-like, not Z80) | SM83 | `Z80`¹ or custom (see §A.5) | LE | `sm83` (`gbz80`) | `rgbds` (`rgbasm/rgblink`), `wla-gb` | **GB ROM** (`0x100` entry `JP`, Nintendo logo at `0x104`, header at `0x134`, MBC1/3/5) | Header checksum + global checksum; `RGBDS` is canon. |
| **PC Engine / TG-16** | HuC6280 (65C02 + PSG) | 65C02 / HuC6280 | `MOS65XX + 65C02` | LE | `huc6280` | `wla-huc6280`, `pceas` | **HuCard** flat (`0xE000` vector, `0x1FFF` bank) | 8K banks; `wla-huC6280` is de-facto. |
| **Mega Drive / Genesis** | 68000 @ 7.6 MHz + Z80 (sound) | M68K (68000) | `M68K + 68000` | BE | `m68k` | `vasm`/`asl`/`wla-68000`, `sjasm` | Flat ROM (`vector table` at `0x00`: `SP, PC`, `SEGA` at `0x100`, `0x0000`–) | 68000 BE; Z80 co-CPU is a second target (see DS analogy). |
| **SNES** | WDC 65816 (6502→16-bit) + SPC700 (audio) | 65816 + SPC700 | `MOS65XX + M65816`¹ + `SPC700`² | LE | `w65816` + `spc700` | `wla-65816` / `bass` / `asar` | **LoROM/HiROM/ExHiROM** (`SMC` 0/512 B + `0x7FC0`/`0xFFC0` header `SNES` map byte) → `SFC` | Bank `0x8000` mirrored; SPC700 is a second target. |
| **Neo Geo** | 68000 + Z80 | M68K+Z80 | `M68K+68000` / `Z80` | BE/LE | `m68k` + `z80` | `vasm`, `wla` | Flat P-ROM + S-ROM + C-ROM (multi-binary like DOL) | Multi-binary = reuse §6 dual-binary pattern. |
| **Atari 2600/7800** | 6502 / MARIA+6502 | MOS 6502 | `MOS65XX + 6502` | LE | `mos6502` | `dasm`, `ca65` | Flat 2K/4K/8K (`0xF000`/`0x1000`) | Trivial; useful as "hello world" loader test. |

¹ Capstone 5.x: `MOS65XX` covers 6502/65C02 via `CS_MODE_MOS65XX_6502`/`_65C02`; M65816 is a
`MOS65XX` sub-mode (verify against `capstone 5.0.9` constants; fall back to a tiny
custom 65816 decoder if mode flag is absent; the addendum does not block on it).
GB SM83 is Z80 with removed `IX/IY` + `LDH`; Capstone `Z80` disassembles 95% correctly;
GB-specific encodings (`LDH`, `STOP`) need a post-pass or RGBDS's own disasm.
² SPC700 is a small 6502-like ISA; add `spc700` as `mos65xx`-adjacent or vendor `spc700-dis`.

<a id="a3-what-rebrew-already-does-for-assembly-projects-no-new-engine"></a>

### A.3 Subsystems the assembly proposal would reuse

| Rebrew subsystem | Proposed use for assembly targets |
|------------------|--------------------------|
| **Catalog** (`catalog/`, `_load_*`) | iNES/SMC header → PRG/CHR `SectionInfo`; SNES Lo/Hi map → banked Sections; Genesis vector table → `0x0000` Section. Every `BinaryInfo.section` becomes a *bank*. `function_structure.json` is replaced by bank+routine boundaries (labels). Reuse the catalog pipeline. |
| **Disasm** (`binary/asm.py`, `matcher/scoring.py` mnemonic histogram) | Swap Capstone `arch/mode` (above). Use an assembly listing once the preset and bank mapping exist. No reloc masking needed: asm bytes are verbatim. |
| **Xrefs / data scan** (`analysis.py`, `data.py`, `xrefs.py`) | Identical: `scan_references` (capstone once per section) finds `JSR/JMP` targets, `LDA absolute` data refs, CHR/level pointer tables. `rebrew data dispatch` already decodes jump tables: SNES/GB pointer tables are the same. |
| **Similar** (`similar.py`) | Mnemonic-histogram clone detection is ISA-agnostic: finds copy-pasted PPU routines, sound drivers across banks. |
| **TODO / status / verify** | `STATUS` vocabulary changes (see §A.6) but the overlay (`metadata STATUS` vs `verify cache effective STATUS`) is identical. `rebrew todo --category start-function` becomes `todo --category start-routine`. |
| **Ghidra sync** | Reuse BinSync field sync and ReVa structural operations. Validate project processors and bank-aware addresses against real fixtures. See [PRD 07](prd/07-ghidra-sync.md). |
| **Report / dashboard** | The dashboard reads live coverage. Use `rebrew coverage export --output` when a portable snapshot is needed. Rendering banked sections as a grid would require bank-aware layout. |
| **Lint / annotations** | Current C sources use declaration-bound `ADDRESS` comments and store identity in `rebrew-functions.toml`. An assembly extension would need bank-aware bindings for routine labels. |
| **Round-trip** | Assembler round-trip: `ca65/rgbasm/wla → ld/link → ROM → header checksum fix → verify`. Same `matching/round_trip.py` shape as N64 checksum / DOL BSS: just a different header patch. |

### A.4 Brainstorm: 10 assembly-era workflows Rebrew could enable

> Rated ★ (nice-to-have) → ★★★ (Rebrew's killer feature for ASM). Each is a *lightweight* extension, not a new matching engine.

| # | Idea | What it builds on | Payoff | Effort |
|---|------|-------------------|--------|--------|
| **A1** | **Disassembly workbench with bank-aware `intake`** `rebrew intake mario.nes` → detects iNES header, mapper, PRG banks → `src/NES/bank_00/`… / `src/GB/bank_00/`: exactly N64 `splat.yaml` intake (§1A) but with `ines_loader` / `snes_loader` / `gb_loader`. | `intake.py` + new `*_loader.py` (ADR-001) | ★★★: one command from ROM to browsable source tree; today's toolchains require 3 tools. | S per console |
| **A2** | **Assembler verification**: extend `rebrew verify` to assemble each `*.asm` (`ca65`/`rgbasm`/`wla`), extract routine bytes and compare them verbatim to a PRG bank. `verify --watch` would rerun that comparison on edits. | `compiler/compile.py` and image-backed assembler profiles | ★★★: compare edited assembly against the original bank. | S |
| **A3** | **CHR / tile / palette data pipeline**: `rebrew data list --scan` extended for 2bpp CHR banks, OAM, nametables, palette tables; `--gen-header` emits `chr_bank_00.inc` / `tiles.h` with correct `.incbin` offsets. | `rebrew data dispatch` (pointer tables already) + new CHR heuristics | ★★★ for GB/NES/PC Engine; the bulk of a disassembly is data, not code. | M |
| **A4** | **Mapper-aware symbol relocation**: `JSR $8000` can mean different things in different banks. Give catalog and coverage rows a bank-aware identity before extending cross-references. See the overlay identity work in §5.5.2. | Catalog and coverage export | ★★: distinguish calls to the same VA in different banks. | S |
| **A5** | **Cycle-timed raster / self-modifying code (SMC) awareness**: `todo`/`near_diag` flag routines that self-modify (`STA $addr` where `$addr` is inside `.text`), use `WSYNC`/`HBLANK` (`STA WSYNC`), or depend on exact cycle counts (2600 `RESP0` kernels). Mark as `BLOCKER: cycle-timed` / `BLOCKER: SMC`, like SEH helpers (`CODEGEN_PATTERNS.md`), honest ASM blockers. | `analysis.py` scan + new `BLOCKER` taxonomy | ★★: prevents wasted effort on unmatchable-by-structure routines. | S |
| **A6** | **Record C reimplementations alongside matching assembly**: the original sketch proposed `STATUS: ASM_EXACT` and `STATUS: C_EQUIVALENT` to distinguish assembler output from semantic evidence. | `matching/prove.py` currently models x86-32. Proof on these consoles needs a validated lifter and ABI model. | ★★: track both forms of evidence. | M |
| **A7** | **Library / mapper / sound-driver FLIRT**: FLIRT for common ASM libraries (Nintendo's `apu`, `ppu` init, Konami mapper, Capcom sound drivers, GB `gbdk` stubs). Same `rebrew library scan-signatures` as §5, just different `.pat` packs: `flirt --pack nes-mappers / gbsound / snes-spc700`. | `flirt.py` + `python-flirt` (already) | ★★: filters the 20% of ROM that is stock SDK/mapper boilerplate. | S (per pack) |
| **A8** | **ToolchainSpec for assemblers**: add image-backed profiles for `ca65`, `rgbds` (`rgbasm+rgblink+rgbfix`), `wla-*`, `bass`, and `asar` where available. The original sketch considered `--cpu` and `-o`. | `compiler/toolchain_spec.py` and the image registry (ADR-006 as amended) | ★: use the same toolchain selection for assemblers. | S |
| **A9** | **Splat/bass/GB disassembly import**: `rebrew intake --splat splat.yaml` already in §1A; add `rebrew intake --rgbds symfile.sym` / `--ca65 labels.txt` / `--bass bankmap.asm` to import an *in-progress* community disassembly. Reuse decomp.me import idea (§8.7) for ASM. | `intake.py` importers | ★★: porting `pret/pokeemerald` or `smbdisasm` into Rebrew in minutes. | M |
| **A10** | **Asset diff + graphics preview**: extend `rebrew binary resource --diff-iso` (§8.5) to CHR diff: extract nametables/sprites after rebuild and `diff` as images (via a proposed `matplotlib` dependency). `rebrew coverage report` embeds CHR preview. | `resource.py` + `report.py` | ★: visible payoff; a byte diff on CHR is unreadable, an image diff is instant. | M |

### A.5 Assembly-specific arch details (what Phase 0 misses)

| Item | MOS6502 / 65816 / HuC6280 | Z80 | SM83 (GB) | M68K 68000 | SPC700 |
|------|--------------------------|-----|-----------|------------|--------|
| Capstone arch | `CS_ARCH_MOS65XX` + `CS_MODE_MOS65XX_6502/65C02/M65816` | `CS_ARCH_Z80` | `CS_ARCH_Z80` (+ SM83 post-pass) | `CS_ARCH_M68K` + `CS_MODE_M68K_68000` | `CS_ARCH_MOS65XX`¹ or vendored |
| Pointer size | 2 (16-bit addr) | 2 | 2 | 4 (32-bit, flat `0x0000`) | 2 |
| Padding byte | `0xEA` (`NOP`), `0xFF` (`RST`) on HuC6280 | `0x00` (`NOP`) | `0x00` | `0x4E71` (`NOP`) as 2-byte | `0x00` |
| Function boundary | No `push bp`: `JSR` targets + `RTS/RTI` + fall-through. Use call-graph (`JSR`/`JMP` trace) + `RTS` sweep (same as NE `ret` sweep, ADR-002). | `CALL` + `RET` (like 16-bit): existing sweep transfers with `CS_MODE_16`→`CS_MODE_Z80`. | `CALL`/`RST` + `RET/RETI`: same as Z80. | `JSR/BSR` + `RTS/RTE`: 32-bit sweep, like x86. | `CALL` + `RET` (6502-like). |
| Bank/mirror trap | Zero-page + stack page `0x0100` are reloc-like (`LDA $00,X`), not zeroed. | I/O ports `IN`/`OUT` not relocs. | `LDH [rX], A` / `LDH A, [rX]` is reg-like (`HRAM` `0xFF00`). | `LEA`/`MOVEA` abs32 are reloc-like. | n/a |
| Toolchain detect | Logo CRC + `NES`/`SEGA`/`Nintendo` strings + master header `SNES` map byte `0x7FC0–0xFFC0` | same | `RGBDS` linker version string in GB header at `0x134` | `SEGA` at `0x100` (Genesis) | n/a |

¹ Verify SPC700 capstone availability at implementation; SPC700 disasm is <500 lines to vendor if absent.

**NE analogy (ADR-001/002):** Every assembly loader is a *native loader* (like `formats/ne_loader.py`): it parses the console header (iNES/SMC/GB/MD), derives PRG bank layout, and synthesizes `BinaryInfo` with stable synthetic VAs (`bank<<16|off` reuse of `segment<<16|off`; same invariant §5.5.3). Enumeration is a *conditional probe* (ADR-002): PRG bank vs CHR bank vs RAM mirror are the two conventions; `probe_is_code(info, bank)` gates the sweep.

### A.6 Assembly-adapted `STATUS` + `BLOCKER` vocabulary

Keep the *mechanism* (`rebrew-functions.toml` + `update_source_status`, `AGENTS.md` invariant): only the *words* change so `STATUS` remains honest:

| STATUS (proposed new) | Meaning | Analogue in `main` |
|-----------------------|---------|---------------------|
| `ASM_EXACT` | Assembled bytes verbatim match PRG bank (assembler loop). Authoritative. | `EXACT` |
| `ASM_RELOC` | Matches after mapper/bank base fixup (bank number in `LDA #bank` differs). Rare. | `RELOC` |
| `C_EQUIVALENT` | C reimplementation proven equivalent via `rebrew prove` (symbolic). | `PROVEN` |
| `STUB` | Unfinished routine: `RTS` stub / TODO. | `STUB` |
| `BLOCKER: cycle-timed` | Raster kernel (Atari 2600 `RESP0`, NES `PPU` nametable mid-scan). | `BLOCKER: SEH helper` |
| `BLOCKER: SMC` | Self-modifying code (`STA $code+1`). | `BLOCKER: non-matchable` |
| `BLOCKER: mapper IRQ` | Mapper interrupt (`MMC3 IRQ`, `VRC6`): bankswitch timing. | same |
| `BLOCKER: audio` | APU/SPC700 driver: cycle-timed audio. | same |

These are additive: C-era `EXACT`/`RELOC`/`PROVEN`/`STUB`/`BLOCKER` stay. `verify --compare` and lint would treat `ASM_EXACT` as `matched` (like `EXACT`). No format break until someone needs it; then the stored function row gains a source-language field (`c` vs `asm`; `kind` already holds FUNCTION/LIBRARY/STUB) rather than a second section.

### A.7 Risks specific to ASM era

| Risk | Mitigation |
|------|------------|
| **Capstone not a full 6502/SM83 canon**: GB `LDH`/`STOP`, 65816 `MVN`, HuC6280 `TAM` may decode as `UNDEF`. | Gate each arch preset with a hex-fixture round-trip (`tests/fixtures/{mos6502,z80,m68k,sm83}`) before any sweep: same rule as §9. Vendor a 200-line 65816/SPC700 table if a mode flag is missing. |
| **Bank aliasing**: PRG VA `0x8000` can occur in 16 banks. | Adapt the proposed overlay identity for banks. The draft `--bank` filter depends on that schema. |
| **No FLIRT packs for mappers**: mappers *are* the SDK but no `.pat` packs ship. | Start from `rebrew library signatures` on vendored `mapper/*.asm` → `.pat` (same as `libultra`). One pack per mapper family (MMC3 etc.): S per pack. |
| **Assembler loop latency**: a per-run container could dominate a small assembly. | Measure the proposed `rebrew verify --watch` path (A2) before setting a latency target. |
| **Prove/angr for 6502/65816 is immature**: VEX lifts 6502 partially. | Mark `C_EQUIVALENT` as opt-in (`--prove`) and keep `ASM_EXACT` authoritative. Do not block ASM decomps on symbolic proof. |

### A.8 Minimal Phase Sketch (not committed: sketch only)

> These are additive to `§6 Phase 0–7` and intentionally lighter. Each is one
> loader + one assembler spec + one header fixup. Serve as `IDEAS-GUILD.md` candidates
> when an ASM project wants Rebrew.

| Phase | Scope | Est. | Depends |
|-------|-------|------|---------|
| **A0 Foundation (8-bit ISA)** | Add `mos6502`/`w65816`/`huc6280`/`z80`/`sm83`/`m68k`/`spc700` to `ARCH_PRESETS` + `KNOWN_FORMATS` `ines`/`sfc`/`smc`/`gb`/`gbc`/`pce`/`md` + native loaders (`ines_loader`/`snes_loader`/`gb_loader`/`md_loader`) as one hex fixture + one `docs/*_NOTES.md` each (OMF_NOTES.md template). | 1–2 w | Phase 0 |
| **A1 NES + GB** | `ca65`/`rgbds` as image-backed `ToolchainSpec` profiles, `ASM_EXACT` status, `rebrew verify` assembler path, CHR/tile `--gen-header`. Two E2E fixtures: a 32K NROM (`mario` stub) and a tiny GB ROM (`rgbds` `hello`). | 1–2 w | A0, 4 |
| **A2 Genesis + SNES** | `vasm`/`wla-65816` loaders (LoROM/HiROM detect at `0x7FC0`/`0xFFC0`, Genesis vector table at `0x00`), 68000/65816 Capstone modes, `m68k` FLIRT pack. | 2 w | A0 |
| **A3 Polish** | Mapper FLIRT packs, SPC700/Z80 co-CPU dual-binary (like DS/Saturn), `rebrew binary resource --chr-diff` image preview, `import --rgbds`/`--ca65`. | 1–2 w | A1/A2 |

### A.9 How to read this addendum with the main roadmap

- **Main (§1–6):** `compiler-in-the-loop matching`; the engine (`match.py`, `mutator.py`, `flag_sweep`, `CODEGEN_PATTERNS`) is the star. Consoles are WLA-like to PC: same loop, new arch/format.
- **Addendum (§A):** disassembly and assembler-driven verification reuse catalog, `asm`, data, xrefs, `todo`, status, `verify --watch`, round-trip and reports. The proposal skips the C mutation search.
- **Shared contract (§5.5.3 invariants):** config-driven, idempotent, `STATUS` via metadata only, synthetic VA stability, disc→inner-binary honesty; all hold for ASM era with `bank` as the synthetic axis.

<a id="a10-known-assembly-era-games-that-already-used-c-the-reassemblable-exceptions"></a>

### A.10 Original leads for mixed C and assembly targets

> These leads came from the original brainstorm. The commercial-game compiler
> and language claims below need primary-source or build-artifact evidence.
> Verify each claim before choosing a profile or treating a title as a test fixture.

| Console | Candidate | Evidence to check | Proposed validation |
| --- | --- | --- | --- |
| SNES | Doom (1995, Sculptured / id) | Check the claim that the build used a 65C816 C cross-compiler and a Super FX assembler. Leads in the original notes include WDC `w65c816-cc`, early GCC 65816, and purported `MAKEFILE` references to `cc65816` and `snes_c_runtime`. | Verify the toolchain and establish which code runs on the 65C816 and on the [Super FX](https://en.wikipedia.org/wiki/Super_FX) before selecting a comparison path. |
| SNES | Star Fox / Starwing (1993, Argonaut and Nintendo) | Look for project or toolchain records supporting the original `argonaut-cc` lead. | Establish whether the GSU and 65C816 sources used distinct build pipelines. |
| SNES | Stunt Race FX / Wild Trax and Vortex (1994) | Check each title independently for the proposed Super FX and 65C816 C components. | Confirm the compiler history before assuming a shared pipeline with Star Fox. |
| Genesis / MD | Virtua Racing (1994, SVP) | The original notes cite `SVP_DEVKIT`, `ccsvp`, `svpasm`, and a GCC `m68k` build. Confirm which tools and object formats were actually used. | Establish the 68K and SVP inputs as distinct targets before comparing them. |
| Genesis / MD | Out of This World / Another World, Flashback, Pitfall: The Mayan Adventure, Madden and NHL | Check the claimed Borland C/Watcom origins, any `c68k` build records, and whether the Genesis ports used those sources. `switch`-like structure alone is weak compiler evidence. | Look for a buildable sample with known C and assembly boundaries. The original notes suggest `wla-68000` or `vasm` for assembly. |
| NES / Famicom | Late retail titles and documented homebrew | `cc65` with the `nes` target, `ca65` and `ld65` is a homebrew lead. The original notes cite the [cc65 history](https://en.wikipedia.org/wiki/Cc65) for compiler lineage. | Start from a known homebrew build with controlled PRG bank layout and track retail compiler history separately. |
| Game Boy / Color | Pokémon Red/Blue/Yellow, licensed Ocean/Acclaim titles and homebrew | The original GBDK/SDCC lead mentions `sdcc -mz80 --codeseg`, the `gbdk-libc` runtime and bank switching. Check the compiler and options for each build. | Establish a known SM83 homebrew fixture. The shipped SM83 compiler image covers compilation only. |
| PC Engine / TG-16 | HuC toolchains and late commercial titles | Check the original claim that contemporary [HuC6280](https://en.wikipedia.org/wiki/Hudson_Soft_HuC6280) titles used HuC. `TAM #bank / JSR` alone cannot establish compiler provenance. | Use a source-backed HuC or cc65 `pce`/`ca65` sample for bank-aware validation. |
| Neo Geo | 68K and Z80 community builds | The original notes propose `vasm`/`gcc-m68k` and a separate SDCC audio build. | Exercise P/C/S-ROM mapping and distinct CPU identities with a documented test build. |

**What to do with this list in Rebrew**

1. Select a compiler with a documented build: the original candidates included `cc65` (`ca65`/`ld65`), `GBDK`/`SDCC`, HuC and WDC `w65c816-cc`. Check the current registry before proposing another image.
2. Confirm the compiler and code provenance before labeling any candidate. Use a documented homebrew build for the first assembler verification fixture.

The proposed CHR preview names `matplotlib` as a possible dependency. The assembler and signature-pack paths need validation during implementation.
