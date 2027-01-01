# Contributing to Rebrew

Start with [bootstrap](#bootstrap-clean-clone). See [AGENTS.md](AGENTS.md) for
repo rules, [Development](docs/contributing/DEVELOPMENT.md) for code and test conventions,
and [Architecture](docs/ARCHITECTURE.md) for modules and data flow.

## Bootstrap (clean clone)

`make doctor` labels failed checks and warnings `CHECK`, details below. It
exits nonzero only on missing required host tools (uv missing entirely,
bash, git, and Rust
where the python-flirt sdist builds); suite-only and CI-gate gaps, a missing
sibling checkout, missing venv extras, and a present-but-drifted uv exit
zero so bootstrap can
continue, and suggest `make clone-resembl` and `make setup`. Rerun after
setup. Make targets check their own prerequisites. uv selects Python from
`.python-version`. The bootstrap assumes a Linux x86_64 host (or WSL2 on
Windows), as do the Makefile, bash helpers, and apt/pacman/dnf hints. Native
Windows/macOS contributors run only the CI `platforms` probe: the
`make platforms` invocation without make (`SOURCE_DATE_EPOCH=$(git log -1
--pretty=%ct 2>/dev/null || echo 0)` on POSIX, `$env:SOURCE_DATE_EPOCH =
git log -1 --pretty=%ct` in PowerShell, then `TZ=UTC LC_ALL=C
PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
BUILD_PATH_PREFIX_MAP=<checkout>=. NO_COLOR=1 TERM=dumb
_TYPER_FORCE_DISABLE_TERMINAL=1
uv run --frozen --managed-python --python 3.15.3 --no-default-groups --group dev python -m pytest tests/test_platforms.py -v -rP -rs
--tb=short --durations=20
--junitxml=build/coverage/junit-platforms.xml -p no:xdist`, after
`mkdir -p build/coverage` / `New-Item -ItemType Directory -Force
build/coverage`); the full gates run in CI.

| Prerequisite | Pin | Needed by | Without it |
|--------------|-----|-----------|------------|
| **uv** | `UV_VERSION` (`0.14.0`, CI's `uv-version` in `.github/actions/uv-env/action.yml`) | every target that runs `uv run` | fails with `ERROR: uv not on PATH`; `make setup`/`build`/`sbom`/`add-dep` fail when the uv version differs from the pin (older or newer); pass `UV_VERSION=<installed>` to use another uv explicitly |
| **Python 3.15+** | `.python-version` | Python commands | uv can install the pinned interpreter online. Offline tool targets require it locally. |
| sibling [`resembl`](https://github.com/maci0/resembl) at `../resembl` (override: `RESEMBL_DIR=<path>` links it to `../resembl`, since `pyproject.toml` pins that path) | `RESEMBL_REF` (tag `v9.0.0`, CI's `resembl-ref`) and `RESEMBL_SHA` | `make setup` (full sync `--all-extras --group similarity --group m2c`), `make types`, `make test`, `make coverage`, `make audit`, `make release-check` | `make setup` rejects a package version different from `RESEMBL_REF` without its leading `v`, or Git HEAD different from `RESEMBL_SHA` even if the version matches. A non-Git checkout warns. In a linked git worktree whose default `../resembl` is empty, `make doctor` / `ensure-resembl` / `warn-resembl` name an existing primary-checkout sibling that already matches `RESEMBL_SHA` and print `make setup RESEMBL_DIR=<that-path>` so you reuse it instead of cloning a second copy. Day-to-day targets (`test-one`, `lint`, `format`, `gen-*`, `*-check`, `cli-contract`, `platforms`) run `--no-default-groups` and warn `SKIPPED-resembl` instead of failing; bare `uv run --frozen` and bare `uv sync --frozen` also work without the sibling (`[tool.uv] default-groups = []` in `pyproject.toml`, so no path-dep resolution); bare `uv run` without `--frozen`/`--no-sync` re-resolves the lock and fails on the missing sibling with `Distribution not found at: ../resembl`. Run `make doctor` first, or add `--frozen`. Use `make setup` for the full gate (extras + similarity + m2c), which does need the sibling. |
| **bash** | | `make clone-resembl`, `make setup`, `make smoke-wheel`, and `make biome` | fails, naming bash |
| **git** | | `make clone-resembl`, `make build`, `make pr-check` (HEAD/`git archive`) | fails, naming git |
| **curl** | | `make biome` (pinned binary download) | warns in `make doctor`/`make setup`; the installer fails naming curl |
| **nasm** | | asm round-trip tests | fails `make test` / `make coverage`; `make test-one` and `make setup` warn |
| **bun** | `BUN_VERSION` (`1.5.0`, `.bun-version` and CI's pin in `tools/ci_install_bun.sh`) | `tests/dashboard_*.mjs` interaction tests | fails `make test` / `make coverage`; `make test-one` and `make setup` warn; a different version warns |
| **cc**, **pkg-config**, **json-c** development files | | native runner tests, `make c-unoptimized-check` / `make c-optimized-check` / `make c-sanitizer-check` (`build-essential pkg-config libjson-c-dev` on Debian/Ubuntu) | fails `make test` / `make coverage`; `make test-one` and `make setup` warn; `make all`/`pr-check` fail naming it via `ensure-local-gates`; the standalone shipped-C checks warn-skip locally (exit 0) |
| **Rust** (cargo + rustc) | `RUST_VERSION` (`1.100.1`, `rust-toolchain.toml`, `tools/ci_install_rust.sh`), maturin `1.15.0` | `python-flirt` sdist build in `make setup` when no prebuilt wheel matches (qualified CPython 3.15 + glibc 2.28+ hosts use a wheel and skip Rust) | `make setup` fails naming it where the sdist is selected; another rustc or maturin version warns; `make rust` installs the pin. The sync runs with `RUSTUP_HOME` and `CARGO_HOME` unset, so a rustup toolchain must sit under `~/.rustup` |
| **GNU patch** | | vendor tests, `rebrew library vendor` | fails `make test` / `make coverage`; `make test-one` and `make setup` warn |
| **shellcheck**, **yamllint** | | pre-commit shell and YAML hooks | warns: the hooks exit 0 locally, so `make check` can pass where CI's pre-commit job fails; `make all`/`pr-check` fail naming them via `ensure-local-gates` |
| **biome** | `tools/ci_install_biome.sh` | pre-commit dashboard-JS hook; `tests/html_validate.py` lints the dashboard shell and report pages (`tests/biome-html.jsonc`) | warns, same shape; the HTML tests skip locally without it and run in CI; `make biome` installs the pin; `make all` fails naming it via `ensure-local-gates` |
| **clang-format** | | `make clang-format-check` on every shipped C source under `src/` (CI lint job); `make check` also warns | warns: the standalone check skips itself locally; `make all`/`pr-check` fail naming it via `ensure-local-gates`, `make check` warns (exit 0) |
| **clang-tidy** | | `make clang-tidy-check` on every shipped C source under `src/` (CI lint job); `make check` also warns | warns: the standalone check skips itself locally; `make all`/`pr-check` fail naming it via `ensure-local-gates`, `make check` warns (exit 0) |
| **gcc** | | `make c-sanitizer-check` on the shipped C source (CI lint job); `make check` also warns | warns: the standalone check skips itself locally; `make all`/`pr-check` fail naming it via `ensure-local-gates`, `make check` warns (exit 0) |
| **clang** | | multi-arch fixture assembly (`tests/test_multi_arch_p0.py`, `clang --target=<triple>`) | `make test`/`make coverage` skip those assemblies; `make doctor`/`make test-one` warn |
| **cmake**, **ninja**, **binutils** (`objdump`) | | generated-toolchain tests (`tests/test_cmake_tc.py`, `tests/test_cmake_sources.py`), objdump COFF-parse test (`tests/test_objdiff_project.py`) | `make test`/`make coverage`/`make doctor` warn `SKIPPED-cmake`/`SKIPPED-ninja`/`SKIPPED-objdump` and those tests skip; CI installs and probes all three |
| **objconv** (vendored `tools/objconv/objconv`, or `objconv` on PATH) | | OMF-to-COFF conversion tests (`tests/test_parsers_relocs_full.py`) | those tests skip on a fresh clone: `tools/objconv/` is gitignored, so clone [github.com/gitGNU/objconv](https://github.com/gitGNU/objconv) into `../objconv` (or an existing checkout via `OBJCONV_DIR=`), check out the pin in the Makefile (`OBJCONV_SHA`), then run `make build-objconv`, which verifies HEAD and compiles with the hardened, path-free flags mirroring the shipped `unshare_runner` helper in `src/rebrew/compiler/unshare.py`; or install `objconv` on PATH. CI skips without it too |
| venv `prove` extra and `similarity` group | | `make types`, `make test`, `make coverage` | Bare `uv sync` omits them. Those targets fail and give the fix. `make test-one` warns. |

`ensure-unshare-build` also probes `unshare --user --map-root-user true` (as CI
does after relaxing AppArmor's `kernel.apparmor_restrict_unprivileged_userns`).
A missing `unshare` or a denied namespace fails `make test` / `make coverage`
(and `make all` through `coverage`) instead of letting native tests skip silently.
`make doctor` reports that gap as a suite `CHECK` and still exits zero so
bootstrap can continue; `make test-one` / `warn-unshare-build` soft-warn on a
denied namespace (exit 0) and those tests skip there.

```bash
# from the directory that will hold both checkouts:
git clone https://github.com/maci0/rebrew.git
cd rebrew
make doctor                   # report every missing prerequisite, with the fix for each
make clone-resembl            # clones sibling resembl pin (tag v9.0.0) into ../resembl; linked worktrees link a matching primary-checkout sibling instead of a second clone
make setup                    # uv sync --locked --group dev --all-extras --group similarity --group m2c + pre-commit/pre-push hooks
make biome                    # optional: the dashboard-JS hook and HTML lint tests skip without it, CI runs them
make biome-check              # optional local mirror of that gate; make biome-format writes fixes
make test-one T=tests/test_annotation_roundtrip.py   # smoke the edit-test loop
```

`make biome` prints an `export PATH=` line to eval.

## Adding a dependency

Add dependencies with `make add-dep ADD_DEP_SPEC='<spec>'`: it runs
`uv add --bounds major`, updating `pyproject.toml` and `uv.lock` together and
keeping the floor inside the ceiling the metadata gate requires. Every
dependency carries a floor and a ceiling: the next major for 1.x+ (`ty<2`)
and the next minor for 0.x (`msgspec<0.24`, `skills-ref<0.10`), since a 0.x
minor may break as a major would. Do not hand-write the ceiling; let
`--bounds major` write it. `make setup` and lockfile gates reject drift with `--locked`. Use
`make add-dep ADD_DEP_SPEC='--dev pytest-timeout'` for the contributor group,
or `ADD_DEP_SPEC='--group similarity <pkg>'` for the similarity group.

For each `name==version`, record the pinned artifact's license verbatim in
`tools/licenses.py` from its METADATA `License-Expression`, one-line `License`,
or first `Classifier: License ::`, in that order; `NOASSERTION` when none
supplies a recordable grant. Preserve classifier text such as
`OSI Approved :: BSD License` without guessing an SPDX identifier.
Copyleft, attribution-bearing, and restrictive grants also need a `NOTICE`
section. `TestCycloneDxSbom::test_license_table_covers_the_lock_exactly`
in `tests/test_packaging.py` fails the suite listing every distribution left
`unrecorded`, and `make sbom` refuses to emit a component without one.

## Quick commands

`make help` owns the contributor target list, one-line descriptions, and
bootstrap steps. Day-to-day Make targets scrub ambient `UV_CACHE_DIR` and set
`UV_NO_CACHE=1` so they do not need a writable `~/.cache/uv`. But
`--managed-python` still resolves (and on a fresh host downloads) the pinned
interpreter under `$XDG_DATA_HOME/uv/python` (default
`$HOME/.local/share/uv/python`); `XDG_CACHE_HOME` does not move it, and the
scrubbed Make recipes drop `UV_PYTHON_INSTALL_DIR`, so that knob alone does
not relocate it for `make` targets. On a host with an unwritable or absent
`$HOME` (root-owned home, container, CI sandbox), point `XDG_DATA_HOME` at a
writable directory first (sync the pinned interpreter there once with
`make setup` under the same `XDG_DATA_HOME`), for example
`XDG_DATA_HOME=$PWD/.uv-data make test-one T=tests/test_annotation_roundtrip.py`.
Otherwise every `uv` target dies with
`failed to create directory $HOME/.local/share/uv/python: Permission denied`
after any `make doctor` soft-warnings. `make setup` and `make build` still
use uv's default cache; set `XDG_CACHE_HOME` to a writable directory when
that cache is not writable. The edit-test loop:

```bash
make test-one T=tests/test_annotation_roundtrip.py   # smoke the edit-test loop (bare `make test-one` refuses; empty T never runs the suite)
make test-one T=tests/test_annotation_roundtrip.py FLAGS="-k single_value"  # narrow with any pytest flag (quotes required: bare FLAGS=-k steals the next word as Make's goal)
make test-one T=tests/test_annotation_roundtrip.py FLAGS='-k "single_value or multi_target"'  # -k with spaces: nest quotes so Make keeps one argv
make test-one T=tests/test_dashboard.py::TestSummaryRequests              # one class
make test-one T='tests/test_annotation_roundtrip.py::test_roundtrip_single_value[STATUS-EXACT]'  # one parametrized case (quote the brackets)
make test-failed              # rerun only the failures from the last make test/test-one run
make c-fast C_SRC=src/rebrew/compiler/unshare_runner.c   # shipped-C edit loop (-O0 compile + one focused test); see make help
make lint                     # ruff check . + ruff format --check (CI lint job); make fix applies auto-fixable findings and formatting
make test                     # everyday suite: all but the costly tests in tests/costly_tests.txt
make test-all                 # full suite, a few minutes (the pre-push hook and CI run every test)
make all                      # local contributor gates; make pr-check adds hook and package checks
```

The suite runs git with no global or system config (`tests/conftest.py` sets
`GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1`), so your commit signing,
hooks or identity never change a test's result.

## Documentation, templates, and skills

Follow [documentation style](docs/contributing/STYLE.md): current guides own runtime facts;
ADRs, released notes, and scoped PRDs preserve historical decisions/evidence.
The [documentation index](docs/README.md) links each subject's home.
Edit packaged skills and templates, then regenerate the copies. The style
guide lists rendering, link, CLI help, environment, and template checks.
Python SDK examples belong in [PYTHON_API.md](docs/PYTHON_API.md), not the README.

## What to work on

- Rebrew codebase work: open repository issues and the [roadmap](docs/research/ROADMAP.md).
- Reversing work: run `rebrew todo` in a downstream project with `rebrew-project.toml`.

## Versioning and releases

Rebrew is 6.x. Minimum release bumps follow.

| Change | Minimum version bump |
| --- | --- |
| Remove or rename a CLI command or flag, or change a config key's meaning | Major |
| Break a public Python import or change its signature, or break the dashboard HTTP API | Minor |
| Bump the coverage document or compile-cache format, or raise the Python minimum | Minor |

Prefix breaking entries with `**Breaking:**` in the changelog. Name the
affected command, symbol, route, or format and describe the migration. Use
`tools/public_surface.py --diff <tag>` to inspect changes to the Python API.
Library consumers can pin a minor version to avoid breaking updates:
`~=6.168.0` admits patches only (`6.161.x`), while `~=6.161` admits every
6.x minor. Pin the three-segment form to stay off a breaking minor.

`src/rebrew/__init__.py` owns `__version__`. Keep it at the last release
between releases. For a format change, also bump the relevant format version
(`_TOML_VERSION` in `coverage/toml.py` or `CACHE_SCHEMA_VERSION` in
`compiler/cache.py`) and document the migration.

### Cut a release

1. Bump `__version__`, move the release entries from `[Unreleased]` to a
   single dated version section in `CHANGELOG.md`, and commit. Leave
   `[Unreleased]` empty and keep published sections frozen.
2. Run `make release-check` from the clean checkout. It checks the version,
   changelog, and published Resembl pin. Tag that commit and push the tag.
3. Download the green `package` job's `rebrew-dist-<sha>` artifact. Unpack it
   into an empty `dist/` in a checkout of the release commit. Run
   `make verify-dist` and `make smoke-wheel`, then verify each artifact's
   provenance against that commit.

   ```bash
   sha=$(git rev-parse HEAD)
   for file in dist/rebrew-*.whl dist/rebrew-*.tar.gz dist/rebrew.buildinfo dist/rebrew.cdx.json; do
     gh attestation verify "$file" --repo maci0/rebrew \
       --signer-workflow maci0/rebrew/.github/workflows/ci.yml --source-digest "$sha" || exit 1
   done
   ```

   Publish only verified artifacts.
4. GitHub Releases is the distribution channel. Copy the dated changelog
   section into `release-notes.md` and attach the verified artifacts. Replace
   `X.Y.Z` with the release version:

   ```bash
   version=X.Y.Z
   gh release create "v${version}" dist/rebrew-*.tar.gz dist/rebrew-*.whl \
     dist/rebrew.buildinfo dist/rebrew.cdx.json --verify-tag \
     --title "Rebrew ${version}" --notes-file release-notes.md
   ```

Published releases are immutable: GitHub rejects later uploads, so pass every
file to `gh release create`. If the `package` artifact is unavailable, run
`gh workflow run ci.yml --ref vX.Y.Z` and verify its output as above before
publishing. A release published without its files needs a new patch release.

Correct published mistakes in a new patch release. Keep the original tag and assets available. See [package CI](docs/contributing/CI.md#package-ci-this-repo)
for artifact and reproducibility checks.

## Before submitting

1. Branch off `main` and open the pull request against it. Use a prefix
   such as `fix/`, `feat/`, or `docs/`.
2. Run the relevant tests during development. Commit before `make pr-check`
   because its reproducible-build gate compares against `HEAD` (`make pr-check`
   fails immediately on a dirty tree naming this). On the uncommitted tree use
   `make all` instead: every non-package gate, no reproducible-build compare.
   See [required checks](docs/contributing/CI.md#required-status-checks).
3. Add tests for changed behavior and keep the `COV_FLOOR` line-coverage
   gate in the Makefile. Record user-visible changes to installs, CLI,
   config, or on-disk formats under `[Unreleased]` in `CHANGELOG.md`.
4. Run `make gen-fixtures` after changing the fixture generator,
   `make gen-dispatch-schema` after changing an ops closed set or reply
   declaration, and `make gen-skills` after changing packaged skills.
   Include the regenerated files with the change. Verify without writing
   with `make gen-fixtures-check`, `make gen-dispatch-schema-check`, and
   `make gen-skills-check`.
