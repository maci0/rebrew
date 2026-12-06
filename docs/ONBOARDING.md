# Project setup and troubleshooting

Choose a setup path or diagnose common errors here. For onboarding and a first
match, see [Getting started](GETTING_STARTED.md).

## Choose a setup command

| Use | When |
| --- | --- |
| `rebrew intake /path/to/game.exe` | Create a project from an existing binary, detect the compiler, discover functions, and scaffold unmatched functions. |
| `rebrew init` | Configure a new project interactively. |
| `rebrew init --no-wizard --target game --binary game.exe --toolchain msvc-6.0` | Scaffold a project with a known target and compiler. Place the binary at `original/game.exe`. |
| `rebrew cfg target add <name> --binary <path>` | Add a target to an existing project. See the [CLI reference](CLI.md#rebrew-cfg-target-add). |

`intake` uses the binary's filename without its extension as the target name.
Pass `--target` to choose another name. For example,
`rebrew intake game.exe --target demo` copies the binary to `original/demo.exe`.
In an existing project, the target must already be configured.

### Repeat discovery

**Back up reviewed inventory first.** From the project root, rerun intake
with the copied binary, for example `rebrew intake original/demo.exe`.

- With the same target name and filename suffix, intake copies a different
  binary over the reference before discovery. The copy remains if discovery fails.
- Successful discovery replaces `reversed_dir/function_structure.json`.
  For a custom `inventory_file` or shared source root, use
  [manual discovery](#manual-discovery).
- Intake preserves edited sources. After saving inventory, it may prune
  untouched stubs and rows for vanished functions, unless the prior inventory
  was unreadable or the new one is shorter.

### Interactive wizard

With terminal input, `rebrew init` prompts for unspecified binary, compiler
profile, target name and shell completions. It searches `original/` and the
current directory for binaries and suggests a detected profile. Review the
confirmation prompt. After scaffolding, it can offer to build a missing image.

Use `--no-wizard` or `--json` to skip prompts. Non-interactive input also skips
the wizard. See [init options](CLI.md#rebrew-init).

## Check the project

Run `rebrew doctor` after setup. Use `--json` to collect the report in scripts.
Continue to the [first match walkthrough](GETTING_STARTED.md#4-review-project-status)
when the relevant checks pass.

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

`intake` sets `arch = "x86_16"` for DOS MZ and Windows NE binaries. Select a
16-bit profile. `verify` compares per-function objects, so Delphi 1.0's
whole-program NE output uses `rebrew build delphi` and
`rebrew binary ne-compare`. See [Delphi whole-program builds](TOOLCHAIN.md#delphi-10-16-bit-ne-whole-program-builds).

## Manual discovery

After a manual `init`, you can generate the function inventory with Rebrew's
discovery backends:

```bash
rebrew binary functions --target game --output src/game/function_structure.json
rebrew doctor --target game
```

For rediscovery, write to a new path such as `discovery-review.json`. Compare
it with the reviewed inventory. Keep the existing `extent_history` on retained
rows when reconciling new entries. For verified extent corrections, use
[`binary preview-extents`](CLI.md#rebrew-binary-preview-extents) and
[`binary repair-extents`](CLI.md#rebrew-binary-repair-extents) to preserve
existing history and record the new evidence.

For third-party discovery, write a JSON array of objects with integer `va`
and `size` fields and a string `name`. The default inventory is
`function_structure.json` in the target's `reversed_dir`. For a configured
`inventory_file`, write to that path. See [binary functions](CLI.md#rebrew-binary-functions).

## Project instructions and skills

`rebrew init` generates project rules and skills. Use `rebrew init --check`
to report drift and `rebrew init --refresh-agents` to refresh the scaffold.
Keep project-specific rules below the marker in the generated AGENTS.md.
See [init options](CLI.md#rebrew-init).
