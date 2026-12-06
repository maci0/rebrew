# Xtensa ELF targets

Use `format = "elf"` and `arch = "xtensa"` for little-endian ELF32 Xtensa
firmware. Header detection recognizes `EM_XTENSA`. Pointers are four bytes. Rebrew rejects big-endian objects.

Register the compiler with a TOML file in `REBREW_TOOLCHAIN_OVERLAY_DIR`:

```toml
["xtensa-xcc-14.04-aw_axi_cfg0"]
image = "reforge/xtensa-xcc:14.04-ri2020.4-aw_axi_cfg0"
binary = "xt-xcc"
image_entrypoint = "xt-xcc"
runtime = "native"
flags_style = "posix"
obj_ext = ".o"
bits = 32
```

This is an operator-supplied image, not a distributed Rebrew compiler image.
Set `[compiler].profile` to the profile name. Compilation uses the existing
Docker runner, immutable image admission, and compile cache.

## Relocations and verdicts

LIEF parses the ELF layout and symbols but does not currently preserve Xtensa
relocation types. Rebrew decodes standard ELF32 RELA entries from the section
contents LIEF exposes, retaining explicit addends and section-local references.

The built-in resolver writes a four-byte little-endian address for
`R_XTENSA_32`. It also applies `R_XTENSA_SLOT0_OP` to standard 24-bit
`CALL0/4/8/12`, `L32R`, and `J` instructions. It checks bounds, alignment,
and address range, and preserves the opcode and register bits.
External symbols need catalog bindings; section-local references use the
function's native VA. None of these operands receives a four-byte mask.
A successful comparison returns the resolved bytes and earns `EXACT` only
when every function byte agrees, including bytes next to the operands.
Literal-pool contents are separate data and must also be reconstructed and
compared for whole-image equality.

## Core-aware XCC backend

With an image-backed `xt-xcc` profile and typed Xtensa relocations,
compile/compare invokes the image's `xt-ld` at the requested function VA. The
admitted compiler image ID is also the linker image ID. The core linker
resolves bundled/TIE operands and performs its normal relaxation. Input
literals and code retain their reference output-section affinity. Expanded calls use typed address
anchors for external functions; these carry no recovered callee implementation
and their bytes are never returned as reconstructed code. Every linked external
symbol is checked against its supplied binding after relaxation. Rebrew returns and compares the
linked bytes, including any changed function length; it never copies target
bytes into the object or masks instruction operands.

The function's input section is anchored automatically. Every other referenced
allocated section (including literal pools) needs its native section-base VA in
the symbol-binding map. Undefined symbols need their native symbol VAs. Missing,
contradictory, overflowing or overlapping placements fail rather than inventing
layout. Whole-image reconstruction still owns data contents and section order.

`rebrew binary asm show` and the shared decoder require an image-backed
`xt-xcc` profile and use its `xt-objdump` for core-specific bundled/TIE
instructions.
The image view preserves the original ELF instruction/property metadata. Raw
byte views cannot infer literal pools or padding boundaries. Decoder output is
checked for complete coverage and exact agreement with the supplied bytes.

The pure relocation API continues to handle standard 24-bit operands without a
compiler image. Unknown forms fail explicitly there. The legacy offset-only
parser refuses relocated Xtensa functions: clients that cannot supply native
placement/bindings must use the typed compile/compare path, not four-byte masks.

`rebrew binary asm show <va> --format hex` prints decoded instructions. NASM,
inline-C, and CFG export reject Xtensa. XCC 14.04 ignores the naked-function
attribute, so an inline-C stub would add a prologue and epilogue. Recover
plain C instead.

## Validation

`tests/test_xtensa.py` covers ELF/config detection, real stock CALL8/L32R
encodings, exact resolved output, wrong-callee and adjacent-byte controls,
zero-address bindings, explicit addends, jump-range endpoints, malformed RELA
entries, and unsupported forms. Manual runs (not reproduced by the test suite, which mocks the native tools):
a real XCC 14.04 assembly/link probe reproduced CALL8 and L32R bytes through Rebrew's compile-and-compare API. The
recovered stock `fls` source matches all 95 bytes through the native linker,
including its bundled conditional branches; native disassembly covers every
byte of that same stock window. A recovered startup `main` also matches all 28
stock bytes after the core linker relaxes four expanded calls.

Relocation numbering and hint semantics follow the
[Xtensa ELF relocation documentation](https://github.com/espressif/xtensa-isa-doc/blob/main/ELFRelocations.tex).
