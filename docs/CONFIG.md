# Configuration Reference

Project commands read target and toolchain settings from `rebrew-project.toml`.

Copy the commented [`rebrew-project.toml.example`](examples/rebrew-project.toml.example)
to `rebrew-project.toml`. Unknown top-level, project, target, compiler, and
linker keys warn. The retired `marker` key and unknown keys in strict sections
such as `[metadata]` and `address_comments` fail.

- [Target settings and defaults](#what-the-config-loader-provides)
- [Compiler](#compiler-configuration), [linker](#linker-settings-link), and [cache](#compile-cache-backend)
- [Metadata storage](#metadata-storage) and [lint style](#lint-style-projectlint)
- [Environment variables](#environment-variables) and [configuration editor](#config-editor-rebrew-cfg)

## `rebrew-project.toml` (Project Root)

`rebrew-project.toml` supports multiple targets. `--target <name>` overrides
`[project].default_target`.

```toml
[project]
default_target = "target_name"           # Default target when --target is not passed

[targets.target_name]
binary = "original/target.dll"          # Target binary (relative to project root)
format = "pe"                            # Binary format: pe, elf, macho, ne, mz
arch = "x86_32"                          # Architecture: xtensa, x86_16, x86_32, x86_64, arm32, arm32-thumb, thumb, arm64, mips32, mips64, ppc32, ppc64, sh2, alpha, alpha64, ia64 (any ARCH_PRESETS key; alpha/alpha64/ia64 are PE-only layout presets)
# module = "TARGET_NAME"                 # Defaults to target key uppercased, non-[A-Za-z0-9_] stripped
reversed_dir = "src/target_name"         # Where reversed .c files live
# inventory_file = "db/inventory-target.json"  # Function-inventory override
# (default: reversed_dir/function_structure.json). Set it when several
# targets share one source tree so each keeps its own VA/size inventory.
bin_dir = "bin/target_name"
# source_ext = ".c"                      # Source file extension (default: ".c")
# ghidra_program_path = ""               # Ghidra program path for ReVa MCP sync
# origins = ["GAME", "ZLIB"]             # Informational module list (see origins below).
# `rebrew cfg target add` records it. `rebrew cfg module add` and
# `rebrew cfg module remove` edit it. Filters use stored binding modules.
# library_modules = ["MSVCRT", "ZLIB"]   # Modules recorded as LIBRARY
# raw_link = "bin/target_name/target_name_pre.dll"  # Image as the linker emitted
# it, before any `rebrew build postlink` fixer rewrote it. Optional; when it is set,
# `rebrew status` compares against this file instead of `build/<target>`, so a
# fixer-supplied byte is not reported as a regression. If the configured path
# is missing, status warns and omits the whole-file score.

# Add more targets as needed:
# [targets.client_exe]
# binary = "original/Client/client.exe"
# ...

[compiler]
profile = "msvc-6.0"                        # Compiler profile (see `rebrew toolchain list`)
command = ""                             # Empty for docker-backed profiles: the image IS the
                                         # compiler; only native profiles set a real command
includes = "toolchain/msvc/6.0-win32/source/VC98/Include"
libs = "toolchain/msvc/6.0-win32/source/VC98/Lib"
```

## Metadata storage

`[metadata].backend` selects TOML (default), SQLite, or PostgreSQL for managed
documents without moving existing metadata. For replication, order
`read_backends` and `write_backends`. See [backend selection](METADATA.md#storage-api-and-backend-selection)
for supported combinations, migrations, and backups.

## What the Config Loader Provides

| Attribute | Source | Description |
|-----------|--------|-------------|
| `target_name` | Key under `[targets]` | Active target name (for example `"game_dll"`) |
| `all_targets` | All keys under `[targets]` | List of all available target names |
| `project_name` | `[project].name` | Project name (informational; defaults to `""`) |
| `module` | `[targets.<name>].module` | Target namespace. See [module defaults and validation](#target-module-module). |
| `target_binary` | `[targets.<name>].binary` | Resolved path to the target executable/DLL |
| `default_jobs` | `[project].jobs` | Default parallelism for batch commands (default `4`, clamped at load to CPUs available to this process unless a recompile URL is set; an explicit `--jobs` is not clamped) |
| `output_dir` | `[project].output_dir` | Default output directory for generated artifacts (`output`) |
| `image_base` | Auto-detected from PE header (0 when undetected) | — |
| `text_va` | Auto-detected from PE | `.text` section virtual address |
| `reversed_dir` | `[targets.<name>].reversed_dir` | Source directory (default: `src/<target>`) |
| `bin_dir` | `[targets.<name>].bin_dir` | Build artifact directory (default: `bin/<target>`) |
| `binary_format` | `[targets.<name>].format` | Target format (default: `pe`) |
| `arch` | `[targets.<name>].arch` | Target architecture (default: `x86_32`) |
| `inventory_file` | `[targets.<name>].inventory_file` | Function-inventory path override, relative to project root (default: `reversed_dir/function_structure.json`, or an existing `bin_dir/function_structure.json`. New targets sharing `reversed_dir` use their own `bin_dir` when neither an explicit override nor a legacy inventory applies) |
| `shared_dir` | `[project].shared_dir` | Project-level shared-sources root (`src/shared` by default); sources here are scanned for every target. Each target's identity is a `MODULE.0xVA` row naming that file. Optional ADDRESS anchors may be stacked one per target; state is metadata-only. Empty value disables shared sources. When the whole tree is the source root (`reversed_dir` is `src` itself), the TOMLs may live inside it |
| `metadata_dir` | Derived: the outermost existing function store from `reversed_dir` through the project root. With no store, defaults to the project root for an in-project source tree; otherwise its parent (grandparent when that parent is named `src`) | Canonical home of `rebrew-functions.toml` / `rebrew-data.toml`; the loaders do no walk-up, so callers must pass it explicitly |
| `capstone_arch` / `capstone_mode` | Derived from `arch` and the target image header | Capstone disassembly constants. MIPS, PPC, and SH2 set `CS_MODE_BIG_ENDIAN` unless the image header is little-endian; ARM sets it only when the image is big-endian |
| `padding_bytes` | Derived from `arch` | List of padding bytes, for example `[0xCC, 0x90]` for x86_32/x86_64. See [Architecture Presets](#architecture-presets). |
| `external_libs` | `[targets.<name>].external_libs` | External `.lib` code: `module = "link-spec"` table (for example `LIBCMT = "LIBCMT.lib"`, `D3DX8 = "references/dxsdk8/lib/d3dx8.lib"`, `MSVCRT = ""` for identified-only). The one flag for "not our work": rows attributed to these modules leave the progress accounting, `rebrew library match` ingests the archives by default, and `rebrew build cmake-sources` emits the non-empty specs as `REBREW_EXTERNAL_LIBS` for `target_link_libraries`; config order is link order (static archives last) |
| `accepted_operands` | `[[targets.<name>.accepted_operands]]` | Reviewed findings of `rebrew build check-data-placement --operands`. See [Accepted operands](#accepted-operands). |
| `crt_sources` | `[targets.<name>].crt_sources` | Maps module names to reference source directories for CRT cross-matching |
| `external_ranges` | `[targets.<name>].external_ranges` | Inclusive address bands (`["0x5e0000-0x64ffff"]`) the binary fills from a statically linked library rather than project sources; tools that enumerate work left skip them |
| `defines` | `[targets.<name>].defines` | Per-target compile-time defines (`["CLIENT"]`, `["CLIENT=1"]`) for shared multi-version sources (ADR-010). Each entry is `NAME` or `NAME=value` with no whitespace; anything else fails at load instead of compiling the wrong `#ifdef` side. `NAME=value` is emitted as `/DNAME=value` (or `-DNAME=value`) |
| `library_modules` | `[targets.<name>].library_modules` | Module names recorded as `LIBRARY`; an ELF library by its file name (`libc.so.6`) |
| `raw_link` | `[targets.<name>].raw_link` | Optional linker output used by `status` and `todo --category postlink-mangled`. Selecting this path acknowledges raw-link evidence for `verify --text` and `verify --data`. Postlink protects it from changed writes. |
| `content_window` | `[targets.<name>].content_window` | NE content overlap window: the shortest run of reference bytes counted when found at any offset in the built image, by `rebrew status` and by `rebrew binary ne-compare` without `--original` or `--window`. A non-integer, a value below 1, or a value above 65536, the largest NE segment, refuses the project (no silent fallback). Default `32` |
| `source_ext` | `[targets.<name>].source_ext` | Source extension used when discovering and creating files; one extension (`".c"`, the default) or a comma-separated list (`".c,.cpp"`) for a mixed tree. A missing leading dot is added, and a value carrying a path separator is refused |
| `check_known_bindings` | `[targets.<name>].check_known_bindings` | Reject contradictory resolved DIR32 operands. See [Known operand bindings](#known-operand-bindings). |
| `address_comments` | `[project.address_comments]` and `[targets.<name>.address_comments]` | Address anchor parser and generator settings. See [Address comment syntax](#address-comment-syntax). |
| `ghidra_program_path` | `[targets.<name>].ghidra_program_path` | ReVa MCP program path override |
| `origins` | `[targets.<name>].origins` | Informational module list for the editor and UI. `rebrew cfg target add` records it. `rebrew cfg module add` and `rebrew cfg module remove` edit it. Source filters use stored binding modules. `ProjectConfig` does not expose this list. |
| `layout` | `[targets.<name>].layout` | Raw editor metadata, not read by this loader or exposed on `ProjectConfig`; recognised so config editors preserve it. Current position-alignment packages live in `layout/<target>/rebrew-layout.toml`. `rebrew build layout --layout-config` prints that standalone document with a root `layout` table, not a block for this project config key |
| `ghidra_backend` | `[targets.<name>].ghidra_backend` | Ghidra transport: `reva` (MCP, default) or `cli`; an unknown value is a config error |
| `binsync_state_dir` | `[targets.<name>].binsync_state_dir` | BinSync state directory (default for `--state-dir`); a relative path is under the project root |
| `binsync_user` | `[targets.<name>].binsync_user` | BinSync user rebrew writes as: `metadata.toml` `user` and branch `binsync/<user>` (default: `--user`, else the user `rebrew binsync init` recorded in the state repo, else `rebrew`). Must be a valid git branch component without `/` |
| `iat_thunks` / `dll_exports` / `ignored_symbols` / `r2_bogus_vas` | `[targets.<name>]` | Project-specific VA lists (`iat_thunks`, `r2_bogus_vas`: VAs with known-bad r2 size data), VA → name export map, and symbol names to ignore |
| `compiler_profile` | `[compiler].profile` | Selects the toolchain's docker image and flag-sweep axes |
| `compiler_includes` | `[compiler].includes` | Resolved path to include dir |

A malformed entry fails the config load with `ConfigError` (exit 2 for every
command), where 6.116.0 warned and dropped the entry: an `external_ranges`
band that is not `"0xLO-0xHI"` or ends before it starts, an `iat_thunks` or
`r2_bogus_vas` entry that is not an integer (a boolean, a float, unparseable
text), an `accepted_operands` table without a non-empty `symbol`, `variable` and
`reason`, with another key, or naming a finding twice, a `dll_exports` key that is not hex or a value that is not a string,
a `size_limit_mib` under `[cache]` that is not an integer (see
[Compile Cache Backend](#compile-cache-backend)), a non-string entry in
`ignored_symbols` / `library_modules` / `defines`, a non-string entry in
`external_libs` / `crt_sources`, a non-integer `jobs` / `timeout` /
`recompile_*` / `max_line_length` (a value over its ceiling still clamps with
a warning), a non-string scalar such as `cflags`, a malformed `source_ext`,
and a non-integer `link` PE field. Correct or remove the entry.

Every target's `reversed_dir` and the enabled `[project].shared_dir` must
resolve inside the selected `metadata_dir`. This includes inactive targets and
symlink destinations. A retained store under `src/` cannot serve a shared source
directory elsewhere in the project. Keep the source directories under their
metadata root or use a common store at the project root.

File-backed metadata checks this containment when loading configuration.
`rebrew cfg set` also checks the proposed document before writing or previewing
changes to `project.shared_dir` or a target's `reversed_dir`. Projects with a
PostgreSQL metadata read route defer containment validation until
`cfg.metadata_dir` resolves the actual store root, keeping configuration loads
and these source-path edits offline. Other edits remain available to repair
broken profiles or partial configurations.

## Architecture Presets

| Arch | Capstone | Pointer Size | Padding |
|------|----------|-------------|---------|
| `xtensa` | `CS_ARCH_XTENSA, CS_MODE_LITTLE_ENDIAN` (preset only; decode uses `xt-objdump`) | 4 | `0x00` |
| `x86_16` | `CS_ARCH_X86, CS_MODE_16` | 2 | `0x90, 0x00` |
| `x86_32` | `CS_ARCH_X86, CS_MODE_32` | 4 | `0xCC, 0x90` |
| `x86_64` | `CS_ARCH_X86, CS_MODE_64` | 8 | `0xCC, 0x90` |
| `arm32` | `CS_ARCH_ARM, CS_MODE_ARM` | 4 | `0x00` |
| `arm32-thumb`, `thumb` | `CS_ARCH_ARM, CS_MODE_THUMB` | 4 | `0x00` |
| `arm64` | `CS_ARCH_ARM64, CS_MODE_ARM` | 8 | `0x00` |
| `mips32` | `CS_ARCH_MIPS, CS_MODE_MIPS32` (+ `CS_MODE_BIG_ENDIAN` by default; see below) | 4 | `0x00` |
| `mips64` | `CS_ARCH_MIPS, CS_MODE_MIPS64` (+ `CS_MODE_BIG_ENDIAN` by default; see below) | 8 | `0x00` |
| `ppc32` | `CS_ARCH_PPC, CS_MODE_32` (+ `CS_MODE_BIG_ENDIAN` by default; see below) | 4 | `0x60, 0x00, 0x00, 0x00` (`nop`) |
| `ppc64` | `CS_ARCH_PPC, CS_MODE_64` (+ `CS_MODE_BIG_ENDIAN` by default; see below) | 8 | `0x60, 0x00, 0x00, 0x00` (`nop`) |
| `sh2` | `CS_ARCH_SH, CS_MODE_SH2` (+ `CS_MODE_BIG_ENDIAN` by default; see below) | 4 | `0x00` |
| `alpha` | `CS_ARCH_ALPHA, CS_MODE_LITTLE_ENDIAN` (layout only)* | 4 | `0x00` |
| `alpha64` | `CS_ARCH_ALPHA64, CS_MODE_LITTLE_ENDIAN` (layout only)* | 8 | `0x00` |
| `ia64` | `CS_ARCH_IA64, CS_MODE_LITTLE_ENDIAN` (layout only)* | 8 | `0x00` |

\* PE-only arches the installed Capstone cannot disassemble: the preset
carries pointer size and padding only, so a detected Alpha/IA64 image is
sized like its siblings instead of falling back to x86 defaults.
Disassembly raises `NotImplementedError` for them
(`ProjectConfig.capstone_arch` and `capstone_config_for`); it needs another
backend. The same applies to `xtensa` when the installed Capstone lacks
`CS_ARCH_XTENSA`; its decoder uses the profile image's `xt-objdump` instead
(see [Xtensa](XTENSA.md)).

`x86_16` targets are 16-bit binaries: Windows 3.x NE executables (Borland Delphi 1.0 /
MSVC 16-bit) or plain DOS MZ; `rebrew intake` sets `format = "ne"` (or `"mz"`) +
`arch = "x86_16"` automatically.  See `docs/TOOLCHAIN.md` for the NE support matrix.

The presets above store only the base mode. `ProjectConfig.capstone_mode` and
`capstone_config_for` OR in `CS_MODE_BIG_ENDIAN` for MIPS, PPC, and SH2
unless the target image header says little-endian (a little-endian ELF
identity byte, for PlayStation MIPS).
ARM stays little-endian unless that header is big-endian. Xtensa stays
little-endian and rejects big-endian objects. x86 never sets
`CS_MODE_BIG_ENDIAN`: capstone rejects it.

## Known operand bindings

Set `check_known_bindings = true` in `[targets.<name>]` to reject contradictory
resolved DIR32 symbol/addend bindings during test, verify and related import.
The default remains false for tolerant source agreement. JSON results include
`relocation_bindings` with offset, symbol, kind, bound VA, expected/native operand
and status. Unresolved operands and explicit IAT policy remain separate; this
is not complete strict operand proof or raw-link provider evidence. A compiler
label (`$L123`) in the function's own COFF section resolves to its offset, so a
switch table whose entries name other cases is a conflict. Compiler literals
stay unresolved: compare them with
[`rebrew data audit-literals`](CLI.md#rebrew-data-audit-literals). Checked
verification reuses compiled objects but rechecks current bindings instead of
trusting a stored comparison. The policy is part of the compiler-config digest.

## Accepted operands

`rebrew build check-data-placement --operands` exits 1 for every finding that no
entry names. Record a reviewed one per target, with the `symbol` and `variable`
of the finding and the reason why it stays:

```toml
[[targets."game.exe".accepted_operands]]
symbol = "_kind_names"
variable = "str_status_format"
reason = "The original reads one entry past its table."
```

An entry covers all operands of that symbol and variable. The command lists
entries that match no finding and still exits 0 for them.

## Target Module (`module`)

The former `marker` key is removed and rejected. Rename it to `module`, retaining
its exact value so existing metadata keys and address anchors keep their identity.
Use `rebrew cfg set module NAME` for the default target or
`rebrew cfg set targets.<name>.module NAME` for a named target. In Python use
`rebrew.config.target_module(cfg)`; `cfg.target_modules` lists every target module.


`module` names the target namespace in `MODULE.0xVA` keys and
`ADDRESS: MODULE 0xVA` comments. The default uppercases the target key
and strips characters outside `[A-Za-z0-9_]` (for example, `server.dll`
becomes `SERVERDLL`). A blank value uses the default. The loader rejects values
containing whitespace or `.0x`, and target keys that yield an empty default
unless you set a valid module explicitly.

### Address comment syntax

`[project.address_comments]` sets source-address comment defaults;
`[targets.<name>.address_comments]` overrides individual fields for a target.
Omitting both tables retains C89 output and existing C comment parsing.

```toml
[project.address_comments]
style = "delphi"
```

| Style | Generated comment | Binding syntax |
|---|---|---|
| `c89` (default) | `/* ADDRESS: MAIN 0x00001000 */` | C declarations through tree-sitter |
| `cpp` | `// ADDRESS: MAIN 0x00001000` | C declarations through tree-sitter |
| `delphi` | `{ ADDRESS: MAIN 0x00001000 }` | Delphi implementation routine headings |

C styles read both block and line comments. Delphi reads `{ ... }`,
`(* ... *)`, and line comments; its default output uses braces for Delphi 1
compatibility. Delphi interface prototypes, forward/external declarations and
strings do not establish bindings. Delphi data declarations and type/ABI
inference are outside this routine-anchor parser. Selecting a comment style
does not turn C-only generation or mutation commands into Pascal tools.

For a different address marker, configure the body regex and writer together:

```toml
[project.address_comments]
style = "c89"
regex = 'NATIVE (?P<module>\S+)@(?P<va>0x[0-9a-fA-F]+)'
template = "/* NATIVE $module@$va */"
```

The regex is full-matched against the stripped body of an actual lexical
comment, excluding delimiters. It must provide named `module` and `va` groups;
`va` captures a `0x` hexadecimal address. The template is a Python
`string.Template` with only `$module` and `$va` placeholders, including the
comment delimiters. Invalid patterns, unknown fields, incompatible delimiters
and templates that cannot round-trip are configuration errors. Nonmatching
ordinary comments are ignored; malformed `ADDRESS:` comments remain errors.
Comments must occupy one complete line and immediately precede exactly one
declaration, allowing intervening blank lines and ordinary comments but no
code or compiler directives. Shared files require compatible target settings.

The shared worker accepts the built-in address pattern for all three styles.
Custom patterns are available in local projects. Address comment bodies are
limited to 4,096 characters.

Python callers pass `syntax=cfg.address_comments` to `address_comment`,
`add_address_anchor`, `parse_address_anchors` and `metadata_comments` in
`rebrew.metadata.anchors`. Source registration uses the selected target's
settings; path-based metadata readers resolve the owning source configuration.

### Shared source across targets

A shared C definition can bind to one address per target. Each target uses
its own namespace, compiler settings, and optional preprocessor defines.

Set `module` explicitly to use an existing namespace:

```toml
[targets.server_dll]
binary = "original/Server/server.dll"
module = "SERVER"                        # override: "SERVER" instead of default "SERVER_DLL"

[targets.client_exe]
binary = "original/Client/client.exe"
module = "CLIENT"                        # override: "CLIENT" instead of default "CLIENT_EXE"
```

A source definition can carry one optional address anchor per target:

```c
/* ADDRESS: SERVER 0x10008880 */

/* ADDRESS: CLIENT 0x00401000 */

void __cdecl MyFunc(void) { ... }
```

The shared `rebrew-functions.toml` holds identity and metadata (file, kind, STATUS, SIZE, CFLAGS, …)
under module-prefixed keys (`SERVER.0x…`, `CLIENT.0x…`) for the corresponding VA:
one TOML per metadata root, not one per target.

For a project with metadata at its root, a managed row for the server
definition would look like this:

```toml
["SERVER.0x10008880"]
file = "src/shared/MyFunc.c"
kind = "FUNCTION"
```

The client row uses the same path and the client address. To test an edit
across the targets bound to the file:

```bash
rebrew test src/shared/MyFunc.c --source-targets
```

Rebrew scans the shared directory for each target. Use
`rebrew source import-related --shared` to bind a related target to an existing
source after verification. Status and todo use the selected target's rows
and its library attribution. See [metadata precedence](METADATA.md#precedence-rules-who-wins-on-conflict).

## Compiler Profiles

| Profile | Flag Source | Obj Format | Symbol Naming |
|---------|-------------|------------|---------------|
| `msvc-6.0` | 13 axes from decomp.me (excludes 7.x-only `/fp:*`, `/GS-`) | COFF | `_func` |
| `msvc-7.0` | 15 axes from decomp.me (full set, incl. `/fp:*`, `/GS-`) | COFF | `_func` |
| `gcc-14.2.0` | posix axes (`GCC_FLAGS` + `GCC_SWEEP_TIERS`) | ELF | `func` |
| `clang-18.1.8` | posix axes (same GCC set) | ELF | `func` |

Other profiles carry their own axis sets (`msvc-1.52` 16-bit, `watcom-2.0-win32`/`watcom-2.0-win16`,
`borland-3.1`/`borland-2.0`/`borland-5.5`). `msvc-7.0-rtm`, `msvc-7.1` and `msvc-8.0` share the
15-axis `msvc-7.0` set. Any other profile takes the default set of its spec's `flags_style`:
the `msvc-6.0` axes for MSVC style, the GCC axes for posix style (but `rebrew match flags`
refuses a posix profile with no registered flag set; see
[`rebrew.flag_sets`](TOOLCHAIN.md#extending-the-registry-third-party--project-local-toolchains)).

Flag axes are synced from [decomp.me](https://github.com/decompme/decomp.me) via `tools/sync_decomp_flags.py`.
See [flag sweep tiers](FLAG_SWEEP_TIERS.md) for search sizes and defaults.

## Compiler Configuration

### Merge Hierarchy

Compiler settings are resolved in layers. Each layer overrides the previous:

1. **Built-in defaults**: `command = "wine CL.EXE"` when the key is absent (inert for docker-backed profiles; see [`command`](#compiler-keys)), `/nologo /c /MT` base flags, 60s timeout
2. **`[compiler]`**: Global settings shared across all targets
3. **`[targets.<name>.compiler]`**: Per-target overrides (partial; only keys present override)
4. **Per-module CFLAGS preset**: The matching `cflags_presets` entry from the merged project/target tables overrides project CFLAGS, but not library or function CFLAGS.
5. **Nearest `rebrew-libraries.toml`**: Per-library toolchain/flags overrides (walk-up from the source dir; presets fill missing fields)
6. **`rebrew-functions.toml` metadata**: Per-function TOOLCHAIN/CFLAGS override in the function's entry (highest priority)

```toml
# Global defaults: all targets inherit these
[compiler]
profile = "msvc-6.0"                 # selects the docker image (rebrew/msvc:6.0-win32)
command = ""                      # empty for docker-backed profiles; the image IS the compiler
includes = "toolchain/msvc/6.0-win32/source/VC98/Include"
libs = "toolchain/msvc/6.0-win32/source/VC98/Lib"
cflags = "/O2 /Gd"
base_cflags = "/nologo /c /MT"
timeout = 60

# Per-target override: only the profile differs, everything else inherited
[targets."client.exe".compiler]
profile = "msvc-7.0"
```

### Compiler Keys

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `profile` | `string` | `"msvc-6.0"` | Selects the toolchain's docker image and the flag-sweep axes for `rebrew match run`. Must name a registered toolchain (`rebrew toolchain list`); an unknown or retired name raises a `ConfigError` (repair with `rebrew cfg target set-compiler`) |
| `command` | `string` | `"wine CL.EXE"` | Host compiler invocation (resolved relative to project root). **Empty for image-backed profiles**: the image IS the compiler (that is what `rebrew init` writes for every shipped profile); only a plugin toolchain registered without an image sets a real command. The `wine CL.EXE` fallback default applies to MSVC and unregistered profiles only, and is inert for image-backed local backends (Docker, Podman, or experimental unshare/`edera`/`sbx`); another registered family defaults to empty |
| `includes` | `string` | `"toolchain/msvc/6.0-win32/source/VC98/Include"` | Path to compiler include directory. For `msvc-6.0` the default resolves the best layout actually present (full master `toolchain/msvc/6.0-win32`, then the compile-only mirrors `toolchain/msvc/6.0-sp6-win32`/`toolchain/msvc/6.0-sp3-win32`); for `msvc-7.0` it resolves `toolchain/msvc/7.0-win32`: see `rebrew init` output and docs/TOOLCHAIN.md. Empty is valid ("no extra dir"; for example `mingw-16.2.0` ships its own headers). A registered non-MSVC profile (`borland-5.0`, `gcc-14.2.0`, ...) defaults to empty |
| `libs` | `string` | `"toolchain/msvc/6.0-win32/source/VC98/Lib"` | Path to compiler lib directory (empty is valid; the compile-only mirrors ship no `Lib/`). A registered non-MSVC profile defaults to empty |
| `cflags` | `string` | `""` | Default compiler flags. When the key is absent, resolution falls back to `/O2 /Gd` for MSVC-style profiles and no flags for POSIX-style profiles; an explicit `cflags = ""` disables that fallback |
| `base_cflags` | `string` | `"/nologo /c /MT"` | Always-on flags prepended to every compile. Every profile whose spec has `flags_style = "posix"` (gcc, clang, mingw, ido, watcom, borland and more; `rebrew toolchain list --json` shows each profile's style) omits the MSVC glue, and the loader default is `""` for them. `rebrew init` writes `base_cflags = "-c"` for `borland-2.0`, `borland-3.1`, `borland-5.5`, and `watcom-2.0-win16`; other Borland and Watcom profiles get `""` from `init`. That spelling is the project file's own value, not the loader's |
| `execution_backend` | `string` | `""` | Local compiler execution with `docker`, `podman`, container-less `host`, or experimental `unshare`, `edera`, or `sbx`. Unset inherits `REBREW_CONTAINER_RUNTIME`, which defaults to Docker, so the effective backend is Docker; explicit project and target values override that variable. `REBREW_EXECUTION_BACKEND` overrides them all. See [compile backends](TOOLCHAIN.md#compile-backends) for runtime prerequisites. |
| `runner` | `string` | `""` | Win32 PE runner (`wine`, `wibo`, `zine`, or empty; `REBREW_RUNNER` accepts the same three names). Auto-detected from `command` if not set explicitly. For image-backed profiles the runner is empty; `rebrew init --install-wibo` writes `tools/wibo` only for native (non-image) profiles, where a host PE runner is needed. A relative runner path resolves against the project root and needs a `command` without the runner prefix |
| `recompile_url` | `string` | `""` | Base URL of the recompile compile service (for example `http://localhost:8000`). When set (or `REBREW_RECOMPILE_URL`), every compile routes through `POST /api/v1/compile` instead of the local backend (docker by default): the same pinned images, with optional assembly output |
| `recompile_emit_assembly` | `bool` | `false` | Request assembly output on remote compiles. Off by default; when on, every remote compile sends it (`rebrew match run --collect-pairs` is unrelated). Current Recompile treats training consent separately. A non-boolean value is refused by `rebrew cfg set` and raises `ConfigError` at load |
| `recompile_retries` | `integer` | `2` | Number of ordinary retry attempts, clamped to 20. Capacity waits have a separate deadline. |
| `recompile_concurrency` | `integer` | `2` | Maximum remote compiles in flight per process (minimum 1; not clamped to local CPUs). |
| `timeout` | `integer` | `60` | Compile subprocess timeout in seconds |

`command`, `cflags` and `base_cflags` split into arguments with shell
quoting. A string holding a Windows-style path (a drive letter, a UNC prefix,
a `.\` or `..\` segment) splits by MSVC rules instead: the MS C runtime rule
cl.exe parses its own arguments with, where 2n backslashes before `"` give n
backslashes and the quote groups, 2n+1 give n and a literal `"`
(`/I..\inc -DSTR=\"hello\"` passes `-DSTR="hello"`), and any other backslash is
kept, with one departure from that rule: inside double quotes, `\\` not before
`"` becomes one `\` (the C runtime keeps both; Windows reads a doubled path
separator as one). Otherwise a backslash
before a quote, `$`, a backtick, `\`, space or tab is an escape, as in a POSIX
shell (`-DSTR=\"hello\"` passes `-DSTR="hello"`), and any other backslash is
kept as a path separator (`/I inc\sub`).

A nonempty effective `recompile_url` conflicts with `unshare`, `edera`, and
`sbx`, including a shim selected by `REBREW_CONTAINER_RUNTIME`. Set
`REBREW_RECOMPILE_URL=""` to select local execution explicitly. See
[compile backends](TOOLCHAIN.md#compile-backends) for retry, pacing, and
artifact behavior, including assembly-output requests.

Per-target compiler settings (`rebrew cfg target set-compiler <target> <profile>`) are
the supported way to vary the toolchain; `[compiler.profiles.*]` is not
recognized (the loader warns about it as an unrecognized key).

### Module Flag Presets (`cflags_presets`)

Define compiler flag presets by metadata module.
`rebrew cfg module set-cflags` edits these tables. Compile and test operations use
the matching preset when neither function metadata nor a library override
supplies CFLAGS.

```toml
[compiler.cflags_presets]
GAME = "/O2 /Gd"
MSVCRT = "/O1"
ZLIB = "/O2"

[targets."server.dll".compiler.cflags_presets]
ZLIB = "/O3"
```

Per-target presets (`rebrew cfg module set-cflags MODULE FLAGS --target <name>`, stored
under the target's `[compiler]` sub-table) override global presets for the same
module key. Rebrew warns about and ignores a legacy
`[targets.<name>.cflags_presets]` table. Move it to
`[targets.<name>.compiler.cflags_presets]`.
Every preset collection must be a TOML table with string values; malformed tables
or entries fail at load with the offending field path. An empty table adds no
overrides, and an empty string remains a valid preset value.

### Per-Target Compiler Overrides

When different targets need different compilers (for example one DLL was built with `msvc-6.0` and another with `msvc-7.0`):

```toml
[targets."server.dll"]
binary = "original/Server/server.dll"

[targets."server.dll".compiler]
profile = "msvc-6.0"

[targets."client.exe"]
binary = "original/Client/client.exe"

[targets."client.exe".compiler]
profile = "msvc-7.0"
```

Only the keys you specify in the per-target `[compiler]` section override the global `[compiler]`. Unspecified keys fall back to the global defaults.

## Linker Settings (`[link]`)

Optional declarative PE header values for byte-identical reconstruction
(`LinkConfig`). `rebrew build round-trip --fix-headers` patches them into the
reassembled copy, and the round-trip `header_parity` report compares them
against the original binary. Unknown keys warn.

```toml
[link]
stack_reserve = 0x100000
stack_commit = 0x1000
tsaware = false              # sets or clears 0x8000 in DllCharacteristics
linker_version = "6.0"
os_version = "4.0"
subsystem_version = "4.0"
timestamp = 0x3a1b2c3d       # seconds since epoch
# file_align = 0x1000        # informational only: warns, never patched (needs a relink)
```

`stack_reserve`, `stack_commit`, `timestamp`, and `file_align` are unsigned
32-bit PE fields (`0` through `0xFFFFFFFF`, decimal or `0x` strings). A bool
is ignored (TOML `true` must not become `1`). A value outside that range
fails at load: the header patch would otherwise keep only the low 32 bits.
When both stack sizes are set, `stack_commit` must not exceed `stack_reserve`
(the Windows loader rejects that image).

## Compile Cache Backend

The compile-cache **store** is a pluggable component: `[cache] backend` in
`rebrew-project.toml` selects which registered backend `get_compile_cache()`
opens.  The default is the packaged `diskcache` backend (SQLite +
filesystem at `{project_root}/.rebrew/compile_cache/`); a plugin registers a
new backend through the `rebrew.cache_backends` entry-point group (a factory
`(cache_dir: Path, size_limit: int) -> CacheBackend`; the directory doubles
as the per-project namespace even for remote/shared stores).  `stats()` is the
only reporting surface `rebrew cache stats` reads: `entries`, `volume_mib` and
`size_limit_mib` are required, and the per-process `session_hits` /
`session_misses` / `session_hit_rate_pct` are optional, since a shared store
cannot attribute one process's lookups.

```toml
[cache]
backend = "diskcache"   # or any registered rebrew.cache_backends member
size_limit_mib = 500    # on-disk cap; entries are LRU-evicted past it (0 = 500 MiB)
```

`size_limit_mib` applies to the project and is part of the cache instance
identity. Different limits in one process use separate handles. A value that
is not an integer, or is negative, fails the config load.

The **keying** is deliberately NOT pluggable: what makes a cache hit valid
(source/flags/toolchain/include digests) is shared semantics every backend
must respect; a backend stores and retrieves bytes; it never reinterprets
the keys.  `rebrew cache stats` / `clear` operate on the configured backend.
An unknown `backend` name is a `ConfigError` at config load, and a `ValueError`
from `get_compile_cache` for programmatic callers that skip the loader.

## LLM Seeding (`[llm]`)

`rebrew match run --seed-llm` can call a chat-completions endpoint to propose
function seeds. Everything is optional: with no endpoint configured the flag
reports that LLM seeding is unavailable and the match runs unchanged. Unknown
keys warn.

```toml
[llm]
endpoint = ""                             # for example "http://localhost:11434/v1"; "" disables seeding
api_key = ""                              # bearer key; prefer REBREW_LLM_API_KEY, do not commit
model = "gpt-4o-mini-2024-07-18"          # dated id; exact latest/auto/default aliases raise
max_requests = 32                         # process-wide call ceiling (0 disables LLM calls)
max_tokens = 500000                       # process-wide token accounting limit (0 lifts it)
timeout = 90                              # per-request HTTP budget, seconds (5..1800)
```

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `endpoint` | `string` | `""` | Base URL of the chat-completions endpoint. See [URL validation](#validation). With an API key, plain HTTP requires a loopback host, including when the project endpoint is opted in. |
| `api_key` | `string` | `""` | Optional bearer token. Prefer the process environment. `rebrew cfg set` refuses a nonempty token because it would appear in argv and shell history. |
| `model` | `string` | `""` | Model identifier; unset (`""` in `rebrew cfg effective`) seeds with `gpt-4o-mini-2024-07-18`. Invalid spellings and the exact aliases `latest`, `auto`, and `default` (any case) raise `ConfigError`. Other identifiers need no date. |
| `max_requests` | `integer` | `32` | Process-wide request ceiling, including calls from watch mode. `0` disables calls. Values above 10000 clamp with a warning. |
| `max_tokens` | `integer` | `500000` | Process-wide token budget. `0` lifts the limit. Values above 100000000 clamp with a warning. |
| `timeout` | `integer` | `90` | Whole-request HTTP budget in seconds, including reading the response body. Values below 5 raise `ConfigError`. Values above 1800 clamp with a warning. A timeout yields no seeds. |

Each request reserves the prompt's character count divided by four plus the
completion cap. If that estimate exceeds the remaining budget, Rebrew warns
and continues without seeds. Reported `total_tokens` replaces the reservation
and can exceed the limit. Rebrew charges the estimate when usage is missing or
an attempt fails without reporting it.

`load_config` validates the effective endpoint, model, key and budgets.
Request and token limits must be nonnegative integers. A key without an
endpoint produces a warning and disables seeding. See
[environment precedence](#environment-variables) for overrides and
[the config editor](#config-editor-rebrew-cfg) for the resolved values.

## Lint style (`[project.lint]`)

Optional style rules consumed by `rebrew lint` (W024–W027).  The three style enums
default to `none`. `max_line_length` defaults to 200 and `0` disables W027.
The loader warns about unknown keys. An unknown enum value raises
`ConfigError` at load.

```toml
[project.lint]
naming_convention = "snake_case"   # snake_case | camelCase | none
brace_style = "same_line"          # same_line | new_line | none
indent_style = "spaces"            # spaces | tabs | none
max_line_length = 200
```

## Environment Variables

Project settings live in `rebrew-project.toml`. Environment variables are
namespaced `REBREW_*` and act as per-run overrides or secret carriers:
they do **not** all share one global precedence over the TOML.

Only the process environment is read: rebrew never loads a `.env` file.
`.env.example` lists every user-set variable rebrew itself reads, with its
valid values (generated CMake toolchains also read `REBREW_EXECUTABLE`; see
[TOOLCHAIN.md](TOOLCHAIN.md#rebrew-executable-selection-in-generated-cmake-toolchains));
export them from the shell (or let direnv load a private, gitignored
`.env`). Variables rebrew sets itself for its own children (internal
deadline, progress and worker hand-off knobs) are not listed there; they
are documented where they apply below and must not be set by hand.

For repository tests, `REBREW_BINSYNC_PYTHON` points to the Python interpreter
with BinSync installed. See the [BinSync integration guide](BINSYNC_INTEGRATION.md).

**Per-setting precedence (when both TOML and env apply):**

| Setting | Winner |
|---------|--------|
| `[compiler] recompile_url` / `REBREW_RECOMPILE_URL` | Environment when present. An empty value selects the configured local execution backend. Otherwise use TOML. |
| `[llm] endpoint` / `REBREW_LLM_ENDPOINT` | Environment when present (empty disables seeding for this run). Otherwise TOML, then `""`. |
| `[llm] api_key` / `REBREW_LLM_API_KEY` | Environment when present, including an empty value to clear the key. Otherwise use TOML. |
| `[llm] model` / `REBREW_LLM_MODEL` | Environment when present (empty clears the TOML pin; the built-in default applies). Otherwise TOML, then the built-in default. |
| `[llm] max_requests` / `REBREW_LLM_MAX_REQUESTS` | Environment when present. Empty selects the built-in default. Otherwise use TOML, then the default. |
| `[llm] max_tokens` / `REBREW_LLM_MAX_TOKENS` | Environment when present. Empty selects the built-in default. Otherwise use TOML, then the default. |
| `[llm] timeout` / `REBREW_LLM_TIMEOUT` | Environment when present. Empty selects the built-in default. Otherwise use TOML, then the default. |

Clear a stored LLM key with `rebrew cfg set llm.api_key ''`.

Within a project file, compiler settings still merge as: built-in defaults →
`[compiler]` → `[targets.<name>.compiler]` → library/metadata overrides
(see Compiler Configuration above). CLI flags that mirror a setting are owned
by the CLI layer and win for that invocation.

### Runtime / secrets

- `REBREW_LLM_ENDPOINT`, `REBREW_LLM_API_KEY`, and `REBREW_LLM_MODEL` supply
  [LLM seeding settings](#llm-seeding-llm). Rebrew sends the key in a bearer
  header and redacts it from logged errors.
- `REBREW_LLM_ALLOW_PROJECT_ENDPOINT`: set to `1` to let an endpoint from the
  project TOML receive `REBREW_LLM_API_KEY`. This opt-in protects the environment
  key when a checkout supplies its own host. Loopback endpoints and keys from
  TOML need no opt-in. Unset or `0` keeps the refusal. Accepted booleans are
  `1`/`true`/`yes`/`on` and `0`/`false`/`no`/`off`. Other values raise
  `ConfigError`. The [LLM URL rules](#llm-seeding-llm) still apply.
- `REBREW_LLM_MAX_REQUESTS`, `REBREW_LLM_MAX_TOKENS`, and `REBREW_LLM_TIMEOUT`
  override the [LLM budgets](#llm-seeding-llm).
- `REBREW_RECOMPILE_URL`: base URL of the remote compile service
  (for example `http://localhost:8000`). See [compiler settings](#compiler-keys)
  and the precedence table above.
- `REBREW_RECOMPILE_API_KEY`: bearer key for an authenticated recompile
  service; optional, HTTPS-only, set it in the environment and never commit it.
- `REBREW_RECOMPILE_ALLOW_PROJECT_ENDPOINT`: set to `1` to let
  `REBREW_RECOMPILE_API_KEY` be sent to a non-loopback `[compiler]
  recompile_url` that came from the project TOML. Unset or `0` keeps the
  refusal (a checked-out tree naming a host must not harvest the operator
  key). Loopback and the `REBREW_RECOMPILE_INSECURE_CLUSTER_HOST` host need
  no opt-in, and job-socket compiles never forward the key. Accepted
  booleans are `1`/`true`/`yes`/`on` and `0`/`false`/`no`/`off`; other
  values raise `ConfigError`.
- `REBREW_RECOMPILE_INSECURE_CLUSTER_HOST`: the one in-cluster service host (ending in `.svc` or
  `.svc.cluster.local`) that may receive `REBREW_RECOMPILE_API_KEY` over plain HTTP; empty or unset
  keeps the key HTTPS-only. `rebrew ops serve` hands it, with the key, to a compiling op's
  supervised child (`supervise.COMPILE_ENVIRONMENT`). See [TOOLCHAIN.md](TOOLCHAIN.md) for the
  NetworkPolicy it relies on.
- `REBREW_CALL_DEADLINE`: internal, set by `rebrew ops` on each child command it runs: the
  Unix time by which the child must have printed its answer. Remote compiles start no attempt
  or retry wait past it, less one request's timeout. A value that is not a finite number fails
  the compile. `REBREW_CALL_REMAINING` carries the same deadline as seconds remaining when
  ops sent it; the child anchors that to its monotonic clock, so a wall-clock step between
  ops computing the deadline and the child reading it cannot shift the child's budget.
- `REBREW_WORKER_ADDRESS_COMMENTS`: internal, set by `rebrew ops` on its child commands.
  A nonempty value restricts address-comment matching to the built-in pattern.
- `REBREW_REMOTE_COMPILES`: internal, set by `rebrew ops` on each child command of an op that
  compiles: the file the child appends to when it sends a recompile call (`+ <call>`) and
  when the call ends (`1` billed with a verdict stored, `b` billed without one, `?`
  unsettled, `0` free, then the milliseconds it waited and the call), which the op sums
  into its `remote_compile`; a call sent and never ended (the child killed) is unsettled, and a
  ledger the op cannot read answers one unsettled call with the other totals zero.
- `REBREW_RECOMPILE_ATTRIBUTION`: internal, set beside it when the op's request named an
  `attribution`: the JSON object every recompile call of the child sends in
  `X-Relumea-Attribution`. A value that is not exactly `org`/`project`/`user`/`job`
  (each 1 to 128 printable ASCII characters) fails the compile and is reported by
  `rebrew cfg effective`.
- `REBREW_REMOTE_COMPILES` must name an absolute ledger path; `rebrew cfg effective`
  reports a relative one.
- `REBREW_SKIPPED_RECORDS_FILE`: internal, set by `rebrew ops` on each child command it runs:
  the file the command writes, at exit, the `[module, va]` keys of the function records its
  reads skipped (their source's anchor names another function), which the op's reply then
  names in `skipped_records`. Unset, nothing is written.
- `REBREW_PROGRESS_FD`: internal, set by `rebrew ops` on each child command it runs for a
  caller that takes progress: the file descriptor `rebrew verify` and `rebrew build round-trip`
  write their counts to, one `{"done": N, "total": M}` line per count, the total before the first
  compile and at most one line every half second besides the last. A value that names no open
  descriptor fails the command.
- `GH_TOKEN` / `GITHUB_TOKEN`: optional GitHub API token, `GH_TOKEN` first.
  Surrounding whitespace is stripped (a token read from a file keeps no
  trailing newline); a value still holding a control or space character is
  refused by the pin-check path and reported by `rebrew cfg effective`.
  Sent as `Authorization: Bearer` on the toolchain pin-check and update
  requests only (`rebrew toolchain check-updates` / `update`); unset, those
  requests are anonymous and the API's unauthenticated rate limit applies.
  The wibo download and every compile path never see it. Prefer a
  fine-grained token scoped to read on the toolchain repos: the variable
  reaches the process environment of an image-less (native) toolchain,
  which runs on the host.

- `REBREW_OPS_STRICT_REPLIES`: set to a true value by rebrew's test suite: an op whose
  reply holds a member `rebrew.ops.replies` does not declare fails (500 `engine-error`)
  instead of dropping it and logging a warning. Unset in a deployment.
- `REBREW_OPS_TOKEN`: bearer token `rebrew ops serve` requires on every
  request. Provide at least 32 UTF-8 bytes and at least eight distinct
  characters after trimming whitespace, with no control or bidi-format
  characters. Configure clients with the same value.
- `REBREW_SELFCHECK`: set to `1` during development to run import-time
  self-checks: the x86-32 fast instruction normalizer against Capstone
  (`rebrew.compare.instruction_clones`) and the lint W031 helper-thread
  fold-back (`rebrew.lint`). Both are skipped under `python -O`. Unset in
  normal use: the checks add Capstone and temporary-directory work to imports.
### Paths / overlays

Every path knob below expands a leading `~` before it is checked and before
it is used. A shell does not expand the tilde inside a quoted assignment
(`REBREW_SKILLS_DIR='~/skills'`) or inside the `.env` a direnv points at,
which is where these are usually written, so the literal string is what
rebrew receives.

- `REBREW_TOOLCHAINS_DIR`: path to the sibling `recompile-toolchains` checkout
  (Dockerfiles / wrappers). Default: sibling of this install. A value that
  is not an existing directory is reported by `rebrew cfg effective` instead
  of resolving Dockerfiles against the cwd.
- `XDG_CACHE_HOME` / `LOCALAPPDATA`: user cache directory (then `~/.cache`).
  A relative value is ignored by the runtime resolver and reported by
  `rebrew cfg effective`.
- `REBREW_TOOLCHAIN_OVERLAY_DIR`: directory of extra toolchain TOML overlays
  (plugin-style profiles without editing host source).
- `REBREW_GHIDRA_MCP_ENDPOINT`: the ReVa MCP endpoint of a Ghidra the `ghidra`
  decompiler uses (an `http(s)` URL with a host and without credentials; anything
  else fails the call that reads it). Unset, `rebrew ops` offers no `ghidra`
  decompiler (`rebrew.vocabulary` lists it `not-installed`, `no-endpoint`), and
  `rebrew decompile` and `rebrew doctor` use `http://localhost:8080/mcp/message`.
- `REBREW_FLIRT_SIGS_DIR`: path to a directory of shared FLIRT signatures.
  Indexed collections can use schema 3 or 4. An invalid directory fails the scan.
- `REBREW_SKILLS_DIR`: user/community Agent Skills directory (overrides
  packaged skills of the same name).
- `REBREW_OPS_FILESTORE` / `REBREW_OPS_WORKSPACE`: defaults for `rebrew ops`
  `--filestore` (the backend's local filestore directory) and `--workspace`
  (where [scoped analysis projects](CLI.md#rebrew-ops), `report` output and `url`
  downloads land, and project paths must lie). Each must be an absolute path
  to an existing directory.
- `REBREW_OPS_MAX_DOWNLOAD` / `REBREW_OPS_CONCURRENCY`: defaults for
  `rebrew ops` `--max-download` (largest binary a request `url` may
  name, default 268435456, at most 17179869184) and `serve --concurrency`
  (calls answered at once, default 4, at most 1024). Each must be at least 1.
- `REBREW_OPS_MAX_JOBS`: default for `rebrew ops` `--max-jobs`, the most
  parallel jobs and concurrent remote compiles one call may use (default 4,
  at least 1, at most 1024). A project's `[project] jobs` and `[compiler]
  recompile_concurrency` above it are clamped to it in the worker and in the
  commands it runs (`REBREW_WORKER_MAX_JOBS`); `rebrew` run by hand keeps the
  project's values. A worker sends at most `--concurrency` × `--max-jobs`
  compiles to one recompile service at once (16 with the defaults); size the
  service's concurrency for that, since each call holds its own gate.
- `REBREW_OPS_ALLOWED_HOSTS`: comma-separated exact additional HTTP Host
  authorities (including optional ports) `rebrew ops serve` accepts beyond
  loopback binds.
- `REBREW_OPS_ALLOW_PRIVATE_DOWNLOAD`: set to `1` to let `rebrew ops serve`
  download a presigned `url` binary from a private/loopback host.  Unset or
  `0`/`false`/`no`/`off` keeps the SSRF refusal; any other value is a
  `ConfigError` reported by `rebrew cfg effective` before a request runs.
- `REBREW_OTLP_ENDPOINT`: OTLP/HTTP collector base URL (`https://host:4318`, or
  `http://` to `localhost`, `127.0.0.1` or `::1`; no credentials). `rebrew ops
  serve` exports one server span per POST, named `POST /<op>`, continuing the
  caller's `traceparent`, plus a client span `recompile.compile` whose
  `traceparent` the recompile request carries. Unset exports nothing; an invalid
  value, or plain `http://` to any other host without
  `REBREW_OTLP_ALLOW_HTTP`, stops `serve` at start (exit 2).
- `REBREW_OTLP_ALLOW_HTTP`: set to `1` to accept `REBREW_OTLP_ENDPOINT` as plain
  `http://` to a non-loopback host, for an in-cluster collector behind a network
  policy (`http://otelcol:4318`). Spans then travel unencrypted; `serve` logs one
  warning naming the endpoint at start. Unset or `0`/`false`/`no`/`off` keeps
  the refusal; any other value is a `ConfigError`.
- `TRACEPARENT`: W3C trace-context header (`00-<32 hex>-<16 hex>-<2 hex>`,
  non-zero ids) a caller sets so `rebrew ops serve` continues its trace.
  `rebrew cfg effective` reports a malformed value the runtime would
  otherwise silently discard and replace with a fresh trace. Blank is
  valid (no parent).
- `SSL_CERT_FILE` / `SSL_CERT_DIR`: operator-pinned CA bundle file / hashed
  directory the ops worker's presigned-`url` download passes to
  `ssl.create_default_context` (the `trust_env=False` HTTP client would
  otherwise ignore them and fall back to certifi). Each must be an absolute
  path to an existing file / directory; `rebrew cfg effective` reports a
  mistyped one before the first download fails inside `ssl`.
- `REBREW_CONTAINER_RUNTIME` selects the container CLI (`docker` by default,
  `podman`, or `nerdctl`). Set it to `edera` or `sbx` to use the
  corresponding containerd shim through nerdctl. An absolute executable path
  selects a custom frontend; a relative path is refused.
- `REBREW_EXECUTION_BACKEND` overrides `[compiler] execution_backend` for every target, so one checkout can use `unshare` on Linux and `podman` on macOS without editing `rebrew-project.toml`. Blank is unset; an unknown backend fails at load.
- `REBREW_HOST_WINE`: absolute path of the Wine executable for `execution_backend = "host"`; unset uses `wine` on PATH. A relative or non-executable value is refused.
- `REBREW_HOST_UNPINNED_CLOCK=1`: lets the `host` backend run with `SOURCE_DATE_EPOCH` set, accepting real-time PE timestamps; otherwise it refuses.
- `REBREW_PE_RUNNER`: executable inside the toolchain image for the fast
  `unshare` build driver on non-Wine MSVC profiles. Defaults to `wibo`.
- `REBREW_OCI_RUNTIME`: optional runtime name registered with that frontend,
  such as `runc`, `crun`, or `youki`. Rebrew passes it as `--runtime=NAME`
  for local container runs. Unset uses the frontend's default.

### Host-wine / cmake (host-only plugin toolchains and the cmake bridge)

- `REBREW_WINE_HEADLESS`: set to `0` (or `false`/`no`/`off`) to disable
  headless wine (run bare wine, for example if you genuinely want the window).
  Any other non-empty value except `1`/`true`/`yes`/`on` is a
  `ConfigError`. By default, Wine compiles
  against a persistent `Xvfb` virtual display whenever the `Xvfb` binary
  is on PATH. Shipped image-backed profiles never reach this path; only a
  plugin toolchain registered without an `image` whose command is `wine`
  does (`rebrew/compiler/headless.py` stays live for that case).
- `REBREW_XVFB_DISPLAY`: display (for example `:99`) of the virtual X server
  headless wine uses.  Set by rebrew itself on first use; override to pin
  a specific display, which must be a local `:N` (or `:N.S`) one that hosts
  a live Xvfb with a readable `-auth` file or a readable `XAUTHORITY`.
  A server with neither is never reused, and a value the resolver cannot
  match is reported by `rebrew cfg effective`.
  The Xvfb rebrew starts is handed an `-auth` file exported as
  `XAUTHORITY`, which travels to the wine children with the display.  That
  file holds a real MIT-MAGIC-COOKIE-1 xauth record, so the started
  display refuses clients without the cookie; see `docs/THREAT_MODEL.md`.
- `DISPLAY`: ambient X display the headless resolver ignores unless it is
  a local `:N`; `rebrew cfg effective` reports a remote spelling (`host:0`).
- `REBREW_XVFB_AUTH`: path of the `-auth` file the Xvfb started by rebrew
  was launched with.  rebrew writes it into the spawned server's own
  environment, not its own; a later process reads it from the server's
  `/proc/<pid>/environ` to find the same file for an orphaned server instead
  of trusting any Xvfb it finds on that display.  An unreadable or missing
  value is ignored (the server is not reused); do not set it yourself.
  `rebrew cfg effective` reports a relative value as an error: it can never
  name that file.
- `XAUTHORITY`: operator X cookie file the headless resolver may reuse
  (absolute path, `~` expanded). `rebrew cfg effective` reports a relative
  value as an error: it resolves against the process cwd and silently
  fails the readable-cookie probe, so rebrew starts a second Xvfb instead
  of adopting the operator's server. Blank is valid (no local cookie).
- `REBREW_WINEPREFIX`: Wine prefix for cmake toolchain bridge scripts.
  Must be an absolute path (`~` expands); a relative value is an error.
  Default: `rebrew-<toolchain>-wineprefix` under the user cache directory
  (`XDG_CACHE_HOME`, then `LOCALAPPDATA`, then `~/.cache`). Tools run on
  private copies in its `.jobs` directory, one per concurrent run
  ([details](TOOLCHAIN.md#cmake-wine-prefixes)). With no build running,
  delete the prefix to reset it and its copies.
- `REBREW_TOOLCHAIN`: cmake bridge pin for the active profile name.  A value
  no toolchain registers is an error, reported by `rebrew cfg effective`
  before the bridge runs.  Unset or blank keeps `[compiler] profile`.
- `REBREW_UNSHARE_SESSIONS`: control socket of a running
  `rebrew build warm-sessions`, set for the command it runs. Unshare CMake
  bridge runs send their tool runs there; when nothing listens they warn and
  use a fresh sandbox. Do not set it yourself.
- `REBREW_ACTION_SOCKET`: private socket of a build launcher that runs compiles
  for Rebrew's unshare backend ([compile actions](COMPILE_ACTIONS.md)). The
  launcher sets it for the command it wraps. Must be an absolute path.
- `REBREW_COMPILER_RUNNER`: host PE runner path/name `msvc_env` writes into
  the compile subprocess env from `[compiler] runner`. The matcher ignores
  this env copy entirely. The runner in the compile argv comes from
  `[compiler] runner` via the compiler command, so an ambient value has no
  effect. Pin the runner in `rebrew-project.toml`
  (`[compiler] runner = "wibo"`), not in the environment.
- `REBREW_RUNNER`: choose `wine`, `wibo`, or `zine` inside PE toolchain
  images on any backend. It also switches a configured host PE loader.
  Unset keeps the profile default. See [PE loaders](TOOLCHAIN.md#pe-loaders).

### Other

- `REBREW_DECOMPME_API`: base URL of the decomp.me instance `rebrew export decompme`
  uploads to (default: `https://decomp.me`, the `--api` flag's own default).
  The server issues a scratch claim token, which is printed and kept in the
  upload ledger, so the host that receives it belongs in the environment
  rather than in a retyped flag. A set-but-empty value reads as unset; a
  non-empty one must be an http(s) URL with a host, and
  `rebrew cfg effective` reports a malformed value. An ops worker passes its
  value to each supervised op child, so the ops decompme upload goes there too.
- `REBREW_PROJECTS_ROOT`: root directory scanned by `tools/audit_projects.py` (default: parent of this install).
- `REBREW_BIOME_DIR` / `REBREW_BUN_DIR`: install destination for
  `tools/ci_install_biome.sh` / `tools/ci_install_bun.sh` (explicit
  positional argument wins). Defaults: `~/.cache/rebrew/biome` and
  `~/.cache/rebrew/bun` respectively. The value must end in `/biome` or
  `/bun` and must not be `/` or `$HOME`; anything else is refused before the
  script's `rm -rf` replacement. Only the CI/`make biome` installers
  read these (bun is CI-only; there is no `make bun` target); the `rebrew`
  package binary never does.
- `REBREW_LOG_LEVEL`: base log level for a run that passes no `-v` / `-q`:
  `debug`, `info`, `warning`, `error`, or `critical` (default: `warning`).  An
  explicit `-v` / `-q` outranks it.  An unknown name warns and keeps the
  default, so a typo is reported by `cfg effective` rather than aborting the
  run that would have named it.
- `_REBREW_COMPLETE`: click's shell-completion mode marker, set by the completion scripts `rebrew init --write-completions` writes. When set, the CLI registers Typer's shell-completion classes so the completion entry point resolves; there is no `completion` subcommand.
- `KUNA_SPECS`: a SLEIGH specs root the host `kuna` binary reads in place of
  the specs it carries (the directory holding `Ghidra/Processors`; kuna
  v1.993+ rejects anything else, such as its `x86/data/languages`
  subdirectory).  Unset, kuna finds its own specs (v1.820+ carries them, per
  its release notes) and rebrew passes none; an older kuna needs the variable.
  A value that is blank or not a directory warns and is kept from kuna, so an
  export left behind by a moved checkout does not fail every decompile.  A
  set-but-unusable value is also reported by `cfg effective` under
  `env_errors`, like every other path knob.
- `COLUMNS`: terminal width in characters (1 to 10000). `rebrew cfg effective`
  reports a value Rich cannot render. Blank is valid; Rich auto-detects.
- `FORCE_COLOR`: force color output. Accepted spellings are `0`, `1`, `2`,
  `3`, `true`, `false`, `yes`, `no`, `on`, and `off` (any case).
  `rebrew cfg effective` reports any other non-empty spelling, which Rich
  and Typer would read as force-on. Blank is valid.
- `NO_COLOR`: presence disables color, whatever the value. `rebrew cfg
  effective` reports an explicit off spelling (`0`, `false`, `no`, `off`)
  so a value meant to keep color does not silently disable it. Blank is
  valid and still counts as present.
- `SOURCE_DATE_EPOCH`: reproducible-build clock in decimal UTC seconds
  (0 to 253402300799). `rebrew cfg effective` reports a value outside that
  range or not in decimal.
- `RELUMEA_DISPATCH_PROGRESS_FD`: open file descriptor for `rebrew ops call` progress replies. `rebrew cfg effective` reports a value
  that does not name an open descriptor.

## Validation

The config loader fail-fasts on missing/invalid structure:
- The file itself: a `rebrew-project.toml` that is present but is not readable
  UTF-8 TOML is an error from every reader of it (`load_config` and the
  workspace resolvers alike), not a run with default settings. `load_config`
  also rejects a missing file with `ConfigNotFoundError`; the optional workspace
  `read_config` reader returns `{}` for that case.
- No `[targets]`, an unknown selected target name, or missing/empty `binary`.
- A `[targets]` key that is not a plain file name: empty, `.`, `..`, carrying
  `/`, `\`, a control character, or padded with whitespace. The key becomes
  `src/<target>/`, `bin/<target>/`, `coverage-<target>.toml`, and
  `layout/<target>/`, so a separator in it would place files outside the
  project.
- Missing, non-string, or empty `[project].default_target` when no explicit
  target is selected (`--target <name>` bypasses the default).
- Explicitly empty required path fields (`reversed_dir`, `bin_dir`,
  `output_dir`) or an empty `compiler.command` on a native (non-image)
  profile (these otherwise resolve to the project root or fail only when a compiler
  subprocess is launched). `includes`/`libs` may be empty: that means "no extra
  dir" (for example `mingw-16.2.0` ships its own headers).
- Empty or unregistered `[cache].backend` (must name a `rebrew.cache_backends` member), or a
  negative `[cache].size_limit_mib`.
- `format` not one of `pe`, `elf`, `macho`, `ne`, `mz`, or `arch` not a known
  preset (a silent `pe` / `x86_32` substitute would disassemble the binary wrongly).
- `[compiler] profile` not a registered toolchain (a silent `msvc-6.0` substitute
  would compile with the wrong toolchain; repair with `rebrew cfg target set-compiler`),
  `[compiler] runner` a bare name other than `wine`/`wibo`/`zine` (a path such as
  `tools/wibo` is allowed), or `ghidra_backend` not `reva` / `cli`.
- An invalid [target module](#target-module-module).
- A `defines` entry that is not `NAME` or `NAME=value` (no whitespace).
- A `[link]` integer outside `0..0xFFFFFFFF`, or `stack_commit` greater than
  `stack_reserve` when both are set.
- A non-boolean value for a boolean key (`recompile_emit_assembly`,
  `check_known_bindings`, `link.tsaware`), a non-string `[link]` version
  (`linker_version = 6.0` unquoted), or a `[project.lint]` enum value outside
  its known set.

It emits warnings (and applies safe defaults) if:
- Unrecognized keys are found in top-level, project, global compiler, target,
  per-target compiler, `[llm]`, `[cache]`, `[link]`, or `[project.lint]` tables (likely typos).
- `[llm].api_key` is set in the TOML (prefer `REBREW_LLM_API_KEY`) or is set
  without an endpoint.
- String fields have non-string types. A bool in a `[link]`
  integer field (`stack_reserve = true`) is ignored the same way: `True` is
  an `int` in Python and would otherwise become `1`.
- The target binary is missing: `image_base`/`text_va` auto-detection is skipped
  (warning emitted at load time).

`[compiler] recompile_url`, `[llm] endpoint`, and the matching
`REBREW_RECOMPILE_URL` / `REBREW_LLM_ENDPOINT` env values share URL validation:
non-empty values must use `http(s)`, have a hostname, carry no credentials in
the authority (`http://user:pass@host/` is refused; credentials belong in
`REBREW_LLM_API_KEY` / `REBREW_RECOMPILE_API_KEY`, not in a committed URL),
and use a numeric port in
1–65535 if specified. Malformed IPv6 addresses, embedded whitespace, and control
characters are rejected. Surrounding whitespace is trimmed; empty values remain
unset. TOML values are validated at load; environment values are validated when
resolved, before any HTTP request. See [LLM seeding](#llm-seeding-llm) for
model, key, and budget validation.

`cflags` are user-facing defaults (for example `/O2 /Gd`). `base_cflags` are always-on
flags prepended by the compile helpers (default `/nologo /c /MT`) and must not be
passed as `--cflags` overrides.

For a full toolchain health check, run `rebrew doctor`.

## Config Editor (`rebrew cfg`)

Programmatically read and write `rebrew-project.toml` using `tomlkit` for format-preserving
edits (comments and ordering are retained). All mutating commands are idempotent:
running the same command twice produces the same result with no errors.

Dotted key paths use greedy longest-match resolution so TOML keys that contain dots
(like target names `server.dll`) are handled correctly: for example `targets.server.dll.arch`
resolves through the `server.dll` key.

See the [CLI reference](CLI.md#rebrew-cfg) for all config operations.

```bash
# Example workflow: add a second binary and configure it
rebrew cfg target add client.exe --binary original/Client/client.exe --arch x86_32
rebrew cfg module set-cflags GAME "/O2 /Gd" --target client.exe
rebrew cfg show targets.client.exe

# Read/write through dotted target names
rebrew cfg show targets.server.dll.arch # read value through dotted key
rebrew cfg set targets.server.dll.arch x86_64 # set value through dotted key

# Auto-detect CRT source directories from MSVC tools
rebrew cfg detect-crt show # preview detected paths
rebrew cfg detect-crt apply # write into rebrew-project.toml

# Dump config for scripting
rebrew cfg raw # JSON output
rebrew cfg raw --format toml # TOML output
rebrew cfg path # print path to config file

# See which value actually won, not what the file says
rebrew cfg effective # resolved values, api_key redacted
rebrew cfg effective --json # + env var names, and any rejected value
```

`cfg show` and `cfg raw` echo `rebrew-project.toml`. `cfg effective` shows
resolved values, including the clamped `llm_max_requests`, `llm_max_tokens`,
and `llm_timeout`, and redacts `llm_api_key` as `***`. `env_overrides`
lists variable names only. See [environment precedence](#environment-variables)
to determine which values win.

`env_errors` covers variables checked by `env_knob_errors`
(`env_knob_parsers` in `src/rebrew/config/env.py`), including settings a command
would only read when it needs them. For example, an unregistered
`REBREW_TOOLCHAIN` appears here before it can fail the CMake bridge.
An absent directory variable does not produce an error.

Other knobs (`REBREW_LLM_MAX_REQUESTS`, `REBREW_LLM_MAX_TOKENS`,
`REBREW_LLM_TIMEOUT`,
`REBREW_LLM_ENDPOINT`, `REBREW_RECOMPILE_URL`) are validated while the config
loads, so a bad value there fails before the report is printed. `cfg effective`
still prints it: `config` comes back `null`, the `env_errors` and
`env_overrides` it gathered are returned alongside the `error`, and the exit
code is still 2.

## Compiler profiles from `rebrew init`

`rebrew init --toolchain <profile>` accepts every registered, non-withdrawn profile;
`rebrew toolchain list` prints the exact names.  Every image-backed profile gets an empty `command`/`runner` in the
generated config ([why](#compiler-keys)); a plugin toolchain registered
without an image keeps its host command.  The target
`arch` follows the profile (`msvc-1.52` → `x86_16`); if a binary is already in
`original/`, `format`/`arch` are auto-detected from it instead.
