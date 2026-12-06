# Post-Link Layout Normalization (`rebrew build postlink`)

MSVC6 can place identical imports and data at different addresses from the reference.
Postlink normalizes selected PE regions using reference bytes. Verify source
recovery against the raw linker output.

```sh
rebrew build postlink build/raw.dll reference.dll --output build/normalized.dll
rebrew build postlink build/raw.dll --layout layout/server --output build/normalized.dll
```

Postlink writes in place unless given `--output`. It refuses changed writes
to a configured `raw_link`. Use `--fix` to select fixers and `--json` for
per-fixer reports. `--dry-run` previews even when the destination is protected.
Fixers are idempotent and run in the order below.

Postlink checks section extents, import addresses, reference header size, and
reference relocation bytes before writing. A failed check leaves the output
untouched. With a layout package, the `.reloc` raw offset plus its padded
size must fit within the 512 MiB binary size limit (`MAX_BINARY_SIZE`).

## Reference layout package

Generate and commit `layout/<target>/` with `rebrew build layout --target <target>`.
Passing the reference DLL directly derives the same metadata in memory.

| File | Contents |
| --- | --- |
| `rebrew-layout.toml` | Image base, sections and raw offsets, exports, imports and IAT slot VAs, export directory stamp |
| `header.hex`, `iat.hex`, `bookkeeping.hex`, `data.hex`, `reloc.hex` | Reference bytes used by the fixers |
| `prefix.hex` | Expected import prefix, checked for drift |
| `operands.txt` | Sparse `.text` offsets and reference operand values |
| `calls.txt` | Five hex fields per site: `offset rel32 prefix2 suffix2 opcode`. The offset locates the rel32 operand. The two-byte contexts flank the instruction. The opcode must match: `e8` for call, `e9` for jump. |

Regenerate the package when the reference changes. The loader checks field
types, offsets, dword-sized geometry, addresses and operand values, and
word-sized call contexts and import ordinals. The complete PE32 header in
`header.hex` must declare the section count in `rebrew-layout.toml`.

Regenerate older four-column `calls.txt` files. Rows without opcodes cannot
validate alignment or authorize rewrites, and the package writer rejects them.
If the alignment gate passes, `call_targets_skipped` counts skipped rewrites.

## The three fixers

### 1. `imports`: import-layer placement

MSVC6 orders import records by hash. The fixer checks that both images
import the same DLLs and entries, rewrites operands pointing to moved IAT
slots, checks the `.rdata` prefix, then copies the reference IAT and import
bookkeeping. Reordering objects cannot force IAT order. `/OPT:REF` can
discard imports retained only by `/include`.

### 2. `data`: data operands, `.data`, `.reloc`

MSVC6 can place data COMDATs in a different order from the reference. The fixer:

1. Rewrites eligible absolute `.text` operands using `operands.txt`. The layout
   generator scans every byte offset for unaligned operands. Addresses can
   fall anywhere in the virtual `.data` extent, including BSS.
   `data_operands_past_image` counts operand dwords beyond the image.
2. Rewrites relative calls and jumps whose opcode and surrounding bytes match.
   Check callee identity independently before relying on the rewritten target.
3. Trims excess `.text`, including trailing import thunks and link stubs,
   and adjusts its virtual size.
4. Sets the built `.data` raw and virtual sizes to the reference sizes, copies
   the reference `.data` bytes, and replaces `.reloc`. It normally uses the
   built `.reloc` offset. When the layout allows, it can move `.reloc` back
   to the reference offset. The output can extend beyond the reference's
   last section.

### 3. `pe-metadata`: toolchain-stamped headers

When section names, RVAs, and raw offsets agree, the fixer copies the
reference header block, including the optional header and section table.
Otherwise it preserves the built section pointers and copies the timestamp
and checksum. In both cases it normalizes the DOS stub and copies the export
stamp when all eight bytes fit. The report flags a skipped stamp.

A checksum copied from the reference can match even when code differs.
Compare the complete files to check identity. If a debug build shifts
`.rdata`, check for the extra 0x1c-byte debug directory MSVC6 emits with
`/debug`.

## Integration

Use the committed layout package in a CMake post-build step.

```cmake
add_custom_command(TARGET server_dll POST_BUILD
  COMMAND rebrew build postlink "$<TARGET_FILE:server_dll>"
          --layout "${PROJECT_SOURCE_DIR}/layout/server"
          --output "$<TARGET_FILE_DIR:server_dll>/server-normalized.dll"
  VERBATIM)
```

Set `raw_link` to the linker output. To measure both stages without writing
a copy, run [`rebrew build residue`](CLI.md#rebrew-build-residue) on that file.

## Check the raw layout

1. `rebrew build layout-map` reports reference section geometry, alignment,
   relocations, IAT order, exports, and toolchain evidence.
2. `rebrew build link-order --check` checks CMake source order against function
   VAs. Use `--apply` to reorder. MSVC6 links non-`/Gy` functions in object order.
3. `rebrew build check-text-placement` compares linked function VAs with
   metadata. `rebrew verify --text` exits 1 for missing or misplaced functions.
4. If per-file flags cannot explain the code, `rebrew match partitions` tests
   translation-unit boundaries using call and string evidence, gaps, and
   matched bytes. MSVC6 lacks `/GL`; apparent cross-file inlining can indicate
   a shared translation unit.

## See also

- `rebrew build postlink --help`: CLI reference
- [TOOLCHAIN.md](TOOLCHAIN.md): the MSVC6 compile/link backend
