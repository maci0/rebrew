# Project setup and troubleshooting

Setup paths and setup-error diagnosis. [Getting started](GETTING_STARTED.md)
covers onboarding and a first match.

## Choose a setup command

| Use | When |
| --- | --- |
| `rebrew intake /path/to/game.exe` | Create a project from an existing binary, detect the compiler, discover functions, and scaffold unmatched functions. |
| `rebrew init` | Configure a new project interactively. |
| `rebrew init --no-wizard --target game --binary game.exe --toolchain msvc-6.0` | Scaffold a project with a known target and compiler. Place the binary at `original/game.exe`. |
| `rebrew cfg target add <name> --binary <path>` | Add a target to an existing project. See the [CLI reference](CLI.md#rebrew-cfg-target-add). |

`intake` names the target after the binary's filename stem; `--target` overrides
(`rebrew intake game.exe --target demo` copies it to `original/demo.exe`).
In existing projects the target must already be configured.

### Repeat discovery

**Back up reviewed inventory first.** From the project root, rerun intake on
the copied binary, for example `rebrew intake original/demo.exe`.

- With the same target name and filename suffix, intake copies a different
  binary over the reference before discovery; the copy stays if discovery fails.
- Successful discovery replaces `reversed_dir/function_structure.json`.
  For a custom `inventory_file` or shared source root, use
  [manual discovery](#manual-discovery).
- Intake preserves edited sources. After saving inventory it may prune
  untouched stubs and rows of vanished functions, unless the prior inventory
  was unreadable or the new one is shorter.

### Interactive wizard

With terminal input, `rebrew init` prompts for any unspecified binary, compiler
profile, target name, and shell completions, searching `original/` and the
current directory for binaries and suggesting a detected profile. Review the
confirmation prompt; after scaffolding it may offer to build a missing image.

`--no-wizard`, `--json`, or non-interactive input skip the prompts. See
[init options](CLI.md#rebrew-init).

## Check the project

Run `rebrew doctor` after setup (`--json` for scripts). Once the relevant checks
pass, continue to the [first match walkthrough](GETTING_STARTED.md#4-review-project-status).

| Symptom | What to check |
| --- | --- |
| `binary not found` from `intake` | Pass the path to a binary you have. |
| `no functions discovered` | For PE, ELF, or Mach-O, check `rizin`. For NE and DOS MZ, confirm the binary format. These use built-in discovery. A compatible `rebrew.discoverers` plugin can supply discovery. The scaffold remains available for retry. |
| Missing compiler image | Pull the profile image or build it from the toolchain source checkout. See [compile backends](TOOLCHAIN.md#compile-backends). |
| `Toolchain alignment` fails | Check which compiler built the binary. Preview a target preset with `rebrew cfg target set-compiler <target> <profile> --dry-run`. To change the project default, set `compiler.profile` and review existing flags, include paths, and library paths. See [compiler overrides](CONFIG.md#per-target-compiler-overrides). |
| Host include or library path is absent | For an image-backed profile, check paths inside the image. A host compiler plugin uses host paths. |
| Binary fails to load | Check the binary path, file integrity, and configured [target format](CONFIG.md#rebrew-projecttoml-project-root). |
| `Cannot extract DLL bytes` during verification | Check the reported address or range against the current binary and its inventory. Repeat discovery or repair the source binding if the binary changed. |
| Project already exists | Use `intake` for discovery on a configured target, or `cfg target add` to add one. |

### 16-bit targets

`intake` sets `arch = "x86_16"` for DOS MZ and Windows NE binaries; select a
16-bit profile. For Delphi 1.0, `verify` builds the whole program locally and
compares each function's span of the NE. With a recompile service configured it
answers NOT_RUN: the recompile client returns an object, not a linked program.
`rebrew build delphi` and `rebrew binary ne-compare` cover whole-file builds. See [Delphi whole-program builds](TOOLCHAIN.md#delphi-10-16-bit-ne-whole-program-builds).

## Manual discovery

After a manual `init`, generate the function inventory with Rebrew's discovery
backends:

```bash
rebrew binary functions --target game --output src/game/function_structure.json
rebrew doctor --target game
```

To rediscover, write to a new path (`discovery-review.json`), compare with the
reviewed inventory, and keep `extent_history` on retained rows while reconciling.
Verified extent corrections go through
[`binary preview-extents`](CLI.md#rebrew-binary-preview-extents) and
[`binary repair-extents`](CLI.md#rebrew-binary-repair-extents), which preserve
history and record the new evidence.

Third-party discovery writes a JSON array of objects with integer `va` and
`size` and string `name`, to `function_structure.json` in the target's
`reversed_dir`, or to the configured `inventory_file`. See [binary functions](CLI.md#rebrew-binary-functions).

## Project instructions and skills

`rebrew init` generates project rules and skills; `rebrew init --check`
reports drift and `rebrew init --refresh-agents` refreshes the scaffold. Keep
project-specific rules below the marker in the generated AGENTS.md.
See [init options](CLI.md#rebrew-init).
