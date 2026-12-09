# Post-Link Layout Normalization (`rebrew build postlink`)

MSVC6 can place identical imports and data at addresses other than the reference's.
Postlink normalizes selected PE regions from reference bytes. Verify source
recovery against the raw linker output.

```sh
rebrew build postlink build/raw.dll reference.dll --output build/normalized.dll
rebrew build postlink build/raw.dll --layout layout/server --output build/normalized.dll
```

Postlink writes in place unless given `--output`, and refuses to change a
configured `raw_link`. `--fix` selects fixers, `--json` gives per-fixer reports,
`--dry-run` previews even a protected destination. Fixers are idempotent and run
in the order below.

Before writing, postlink checks section extents, import addresses, reference
header size, and reference relocation bytes; a failed check leaves the output
untouched. With a layout package, the `.reloc` raw offset plus padded size must
fit the 512 MiB binary size limit (`MAX_BINARY_SIZE`).

## Reference layout package

Generate and commit `layout/<target>/` with `rebrew build layout --target <target>`.
Passing the reference DLL instead derives the same metadata in memory.

| File | Contents |
| --- | --- |
| `rebrew-layout.toml` | Image base, sections and raw offsets, exports, imports and IAT slot VAs, export directory stamp |
| `header.hex`, `iat.hex`, `bookkeeping.hex`, `data.hex`, `reloc.hex` | Reference bytes used by the fixers |
| `prefix.hex` | Expected import prefix, checked for drift |
| `operands.txt` | Sparse `.text` offsets and reference operand values |
| `calls.txt` | Five hex fields per site: `offset rel32 prefix2 suffix2 opcode`. The offset locates the rel32 operand. The two-byte contexts flank the instruction. The opcode must match: `e8` for call, `e9` for jump. |

Regenerate the package when the reference changes. The loader checks field
types, offsets, dword-sized geometry, addresses and operand values, and
word-sized call contexts and import ordinals. The full PE32 header in
`header.hex` must declare the section count in `rebrew-layout.toml`.

Regenerate older four-column `calls.txt` files: rows without opcodes cannot
validate alignment or authorize rewrites, and the package writer rejects them.
When the alignment gate passes, `call_targets_skipped` counts skipped rewrites.

## The three fixers

### 1. `imports`: import-layer placement

MSVC6 orders import records by hash; reordering objects cannot force IAT
order. The fixer checks both images import the same DLLs and entries, rewrites
operands pointing to moved IAT slots, checks the `.rdata` prefix, then copies the
reference IAT and import bookkeeping. `/OPT:REF` can discard imports kept only
by `/include`.

### 2. `data`: data operands, `.data`, `.reloc`

MSVC6 can order data COMDATs differently from the reference. The fixer:

1. Rewrites eligible absolute `.text` operands from `operands.txt`. The layout
   generator scans every byte offset for unaligned operands; addresses can fall
   anywhere in the virtual `.data` extent, BSS included.
   `data_operands_past_image` counts operand dwords beyond the image.
2. Rewrites relative calls and jumps whose opcode and surrounding bytes match.
   Check callee identity independently before relying on the rewritten target.
3. Trims excess `.text` (trailing import thunks, link stubs) and adjusts its
   virtual size.
4. Sets built `.data` raw and virtual sizes to the reference's, copies the
   reference `.data` bytes, and replaces `.reloc`, normally at the built `.reloc`
   offset; when the layout allows, it can move `.reloc` back to the reference
   offset. Output can extend past the reference's last section.

### 3. `pe-metadata`: toolchain-stamped headers

When section names, RVAs, and raw offsets agree, the fixer copies the reference
header block, optional header and section table included. Otherwise it keeps the
built section pointers and copies timestamp and checksum. Either way it
normalizes the DOS stub and copies the export stamp when all eight bytes fit;
the report flags a skipped stamp.

A checksum copied from the reference can match even when code differs; compare
complete files to check identity. If a debug build shifts `.rdata`, look for the
extra 0x1c-byte debug directory MSVC6 emits with `/debug`.

## Integration

Use the committed layout package in a CMake post-build step.

```cmake
add_custom_command(TARGET server_dll POST_BUILD
  COMMAND rebrew build postlink "$<TARGET_FILE:server_dll>"
          --layout "${PROJECT_SOURCE_DIR}/layout/server"
          --output "$<TARGET_FILE_DIR:server_dll>/server-normalized.dll"
  VERBATIM)
```

Set `raw_link` to the linker output. [`rebrew build residue`](CLI.md#rebrew-build-residue)
on that file measures both stages without writing a copy.

## Check the raw layout

1. `rebrew build layout-map` reports reference section geometry, alignment,
   relocations, IAT order, exports, and toolchain evidence.
2. `rebrew build link-order --check` checks CMake source order against function
   VAs; `--apply` reorders. MSVC6 links non-`/Gy` functions in object order.
3. `rebrew build check-text-placement` compares linked function VAs with
   metadata. `rebrew verify --text` exits 1 for missing or misplaced functions.
4. If per-file flags cannot explain the code, `rebrew match partitions` tests
   translation-unit boundaries from call and string evidence, gaps, and matched
   bytes. MSVC6 lacks `/GL`, so apparent cross-file inlining can mean a shared
   translation unit.

## See also

- `rebrew build postlink --help`: CLI reference
- [TOOLCHAIN.md](TOOLCHAIN.md): the MSVC6 compile/link backend
