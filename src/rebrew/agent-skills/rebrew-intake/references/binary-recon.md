# Optional binary recon

Use the dossier, fingerprints, PE metadata, strings, crypto scan, or source
security scan before FLIRT and catalog triage.

## Binary dossier

```bash
rebrew binary analyze --json                      # one-shot intelligence dossier for the target binary
rebrew binary analyze original/<filename>         # analyze a specific binary
```

Combines binary layout (format/sections), toolchain detection, strings,
imports/IAT stubs, reference profile, reversed-function coverage, dispatch
tables, and FLIRT into one report.

## Fingerprints

```bash
rebrew binary fingerprints --json                 # fingerprint the target binary
rebrew binary fingerprints original/<filename>    # fingerprint a specific binary
```

Returns streamed digests (md5/sha1/sha256/sha512, SHA-3 family, crc32), imphash,
export hash, Rich-header hash, and per-section entropy. `imphash`,
`export_hash`, and `rich_header_hash` are cheap build-identity checks; `format`
and `arch` give executable format and instruction set. For the compiler
family, use `rebrew toolchain detect`.

## PE metadata

```bash
rebrew binary pe --json                      # metadata for the target binary
rebrew binary pe original/<filename>         # metadata for a specific binary
```

Dumps headers/sections (entropy + `IMAGE_SCN_*`), exports, resources,
DllCharacteristics mitigations, Authenticode summary, debug directory
(CodeView PDB path/GUID/age), and Rich header. ELF/Mach-O get shared identity
fields and a note that PE-only metadata is unavailable.

## ELF C++ / Qt 4 / DWARF metadata

```bash
rebrew binary elf-cpp summary --json                 # TUs, C++ classes, Qt4 QMetaObjects, DWARF counts
rebrew binary elf-cpp tus --top 20                   # unmatched bytes by STT_FILE translation unit
rebrew binary elf-cpp classes --class '^MainWindow$' # RTTI base classes, vtable slots, .symtab methods
rebrew binary elf-cpp qt-meta --class '^MainWindow$' # Qt 4 signals, slots, properties, enums
rebrew binary elf-cpp dwarf --json                   # DWARF CUs, struct byte offsets, subprograms
```

For unstripped (or partially DWARF-annotated) ELF targets, `elf-cpp` extracts
`STT_FILE` TU ownership (including ARM/AArch64 `$t`/`$a`/`$x` mapping-symbol
anchors for global/weak functions), Itanium ABI RTTI/vtables, Qt 4
`staticMetaObject` tables, and DWARF struct layouts, and can scaffold format-3
TU stubs (`--emit-skeletons`), C++ class headers (`--emit-headers`), and DWARF
struct headers (`--emit-header`).

## Strings

```bash
rebrew binary strings --json                      # extract strings with sections and references
rebrew binary strings --xref                      # show referencing code addresses
rebrew binary strings --filter <regex>            # filter by string content
```

## Crypto constants / imports

```bash
rebrew binary crypto --json                  # scan the target binary for crypto
rebrew binary crypto original/<filename>     # scan a specific binary
```

AES/SHA/MD5 constant tables and crypto imports are `high` confidence;
crypto-named project functions are `medium`. Empty findings are valid.

## Source security scan

```bash
rebrew source security --json                       # project's reversed sources
rebrew source security src/<target>/                # explicit C tree
rebrew source security --min-severity high          # high only
```

Tree-sitter AST match for unbounded copies (CWE-120), non-literal format strings
(CWE-134), command execution (CWE-78), unchecked `memcpy` (CWE-787), weak
randomness (CWE-338), non-literal `alloca` (CWE-770). Findings are review
indicators, not exploit proof.
