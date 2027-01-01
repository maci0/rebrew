# CI integration

Package gates check Rebrew contributions; workspace gates verify downstream projects.

## Package CI (this repo)

[CI](../../.github/workflows/ci.yml) runs lint, tests, platform checks, hook
parity, package checks, and CLI contract checks on Ubuntu 24.04; platform
checks also run on macOS and Windows. Python jobs use the `.python-version`
patch. Release-contract tests need the test job's full Git history and tags.

### Dependencies and host tools

The [uv setup action](../../.github/actions/uv-env/action.yml) pins uv, Python,
and the sibling Resembl checkout (`v9.0.0` at a checked commit); advance the
pin in the action, Makefile, and lock together. The sibling clone checks the
commit before replacing an existing checkout and retries transient failures.
Both workflows can be dispatched manually after an outage.

| Job | Dependency install |
| --- | --- |
| Lint and test | `uv sync --locked --group dev --all-extras --group similarity` (test job also `--group m2c`, for `test_m2c_end_to_end`), each with its own dedicated uv cache suffix (`all-extras`, `all-extras-m2c`) |
| Platforms, pre-commit and CLI contract | `uv sync --locked`, with the sibling checkout present for resolution |
| Package | `make smoke-wheel` uses `uv sync --frozen --no-dev --no-default-groups --no-install-project` in `.venv-pkg`, then installs the wheel with `--no-deps`. This job skips the sibling clone. |

Workflow `uv sync` and `make setup` run through
[`tools/ci_uv_sync.sh`](../../tools/ci_uv_sync.sh), which retries a failed sync
twice (after 5 s, then 10 s): uv occasionally reads a release-URL wheel as the
storage's XHTML error page and fails without retrying. Lock hashes reject wrong
bytes on every attempt.

[`tools/ci_apt_install.sh`](../../tools/ci_apt_install.sh) skips present tools and
retries apt failures. Lint and test install `build-essential` for the
python-flirt sdist build; lint's single C-gate install adds `clang-format`,
`clang-tidy`, `pkg-config`, and `libjson-c-dev`. The test job adds
`nasm`, `patch`, `pkg-config`, `libjson-c-dev`,
`clang`, `cmake`, `ninja-build`, `binutils`, and `openssl` (assembly, vendor, native runner,
generated-toolchain, and objdump tests), plus `jq` and `gh` for the
previous-run lookup that restores per-test timings. Its disposable runner
enables and probes unprivileged user namespaces before testing; on local
machines, host policy changes are left to the operator.

The test job installs Bun (dashboard interactions) and Biome (HTML lint).
`make test` requires Bun; bare pytest skips dashboard scripts without Bun
and the HTML lint without Biome. CI sets `REBREW_REQUIRE_BIOME=1` so a missing
binary fails the coverage job. The tests also catch selected browser repairs
such as implicitly closed paragraphs. Biome does not check full HTML
conformance or every CSS property value. See the
[contributor bootstrap](../../CONTRIBUTING.md#bootstrap-clean-clone).
The pre-commit job installs `shellcheck`, `yamllint`, and Biome, and skips
the Ruff, ty, and clang-config hooks (and the shipped-C compile modes), which
the lint job runs directly. It does not install `clang-format` or
`clang-tidy`: those binaries are only needed by the lint job's C gates.

### Test and package gates

- `make coverage` runs the full suite against `COV_FLOOR`; the test job then
  runs `make gen-fixtures-check`, `make gen-dispatch-schema-check`, and
  `make idempotency-check`. The
  idempotency sweep compares two runs, ignoring timestamps and derived read
  caches; mutating cases must change their scratch project on the first run.
  The sweep rebuilds directories it owns; pass a fresh `--fixture-dir` when
  the existing one lacks its ownership marker.
- Lint runs `make audit` against the lock (dependency-check scope:
  [security policy](../../SECURITY.md)).
- Lint also runs `make clang-format-check`, `make clang-tidy-check`,
  `make c-unoptimized-check` (-O0 compile of every shipped C source to a temp object),
  `make c-optimized-check` (shipped `-O2` compile of every shipped C source,
  link+usage run of the unshare helper), `make c-sanitizer-check`
  (ASan/UBSan compile of every shipped C source, usage run of the helper),
  and `make c-compile-cost` (blocks >25% CPU growth of each shipped C source
  over its same-run baseline copy when the shift also clears both sample
  spreads and the A/A floor, and a second run shows it too; shifts inside
  either read inconclusive on stderr and exit 0; refuses unpaired sources and a short source×mode row set). `make all` owns the three compile modes
  and the cost gate; `make check` runs format/tidy and (through the
  clang-config hook) the three compile modes on a shipped C/tool/baseline
  edit, so a local break fails before push; CI's lint job compiles each
  mode once and the pre-commit job skips the hook, so a push still pays
  one compile per mode, not two.
- Help and shell-output assertions use fixed terminal settings:
  `make test`, `make check`, and `make cli-contract` disable forced ANSI
  output, and the pytest plugin does the same for `uv run --frozen pytest`.
  The CLI contract job checks help without a project binary or MSVC image.
- The package job runs `make build` and `make verify-dist` to produce and
  check the wheel, sdist, and `dist/rebrew.buildinfo`. `make build-repro` rebuilds
  from a Git archive under a different path, umask, locale, and timezone,
  excluding the source-commit and source-dirty entries (the archive lacks Git
  metadata).
- `make smoke-wheel` checks the installed version, packaged skills and
  templates, type markers, and console scripts. `make sdist-check` rebuilds a
  wheel from the sdist with the same pinned build constraints and compares
  archive member names and payload hashes, skipping directory entries.
- `make sbom` runs after the last build, since `make build` clears stale
  SBOMs. The generator validates the CycloneDX 1.5 inventory, component
  licenses, and dependency scope ([dependency records](../../CONTRIBUTING.md#adding-a-dependency)).
  CI checks the SBOM is nonempty and uploads it with the wheel, sdist, and
  buildinfo as `rebrew-dist-<sha>` for 14 days. Wheel, sdist, and SBOM get
  provenance attestations ([release steps](../../CONTRIBUTING.md#cut-a-release)).

### Nightly toolchain drift

[Toolchain sync](../../.github/workflows/toolchain-sync.yml) uses the same
locked install and Resembl pin. It prints a JSON report and fails on drift,
failed checks, unpinned sources, or an empty inventory; drift goes to manual
review. It installs `jq` through the apt helper and scopes the GitHub token to
the sibling clone and drift check.

## Required status checks

Branch protection on `main` must require every job in `ci.yml`; unlisted jobs
are advisory. GitHub names checks by job ID, one per matrix entry. Required
contexts: `lint`, `test (3.15.3)`, `platforms (ubuntu-24.04)`, `platforms (macos-15)`,
`platforms (windows-2025)`, `pre-commit`, `package`, and `cli-contract`.

| Job | Gate |
|-----|------|
| `lint` | ruff, ruff format, C format/tidy, unoptimized/optimized/sanitizer C checks, C compile-cost, ty, `uv audit` |
| `test` | the full suite on Python 3.15.3 with the coverage floor, fixture freshness, dispatch schema freshness, idempotency sweep, and Biome HTML lint |
| `platforms` | On Linux, macOS, and Windows, every Rebrew module imports and `rebrew ops serve` answers its release op. The test prints the startup probe report and checks successful supervision or a 501 `supervision-unavailable` refusal with the probe's detail (`tests/test_platforms.py`). |
| `pre-commit` | hook parity, including shellcheck, yamllint and biome |
| `package` | reproducible build, wheel smoke test, sdist member and payload comparison, SBOM, and provenance attestations |
| `cli-contract` | public help, schema and CLI output contracts, skills sync check |

`make all` is the local mirror of the lint, test, and cli-contract gates
above (plus the pre-commit job's cycle/layering hooks); `make pr-check`
adds `make check`, `platforms`, and the package gates. Neither is a CI
command: CI runs each gate in its own job, so a failure after push that
`make all` did not reproduce is a parity bug, not a missing local step.

`tests/test_ci_pins.py` checks the table's job IDs against `ci.yml`. When
matrix entries change, update the expanded context names above and in branch
protection; update branch protection when a job is added, renamed, or removed.
A new `ci.yml` job is required only once the rule names it; a required check
the workflow no longer reports blocks pull requests.

The nightly toolchain drift check runs outside branch protection.

## Project / workspace CI

Wire these into the **game/workspace** repo (with `rebrew-project.toml` and
binaries), not necessarily this package:

```bash
# Check bytes and compare against the saved baseline.
rebrew verify --compare --json

# End-to-end splice check. Default: fail only on hard mismatches.
# --strict-catalog also fails when any splice-set entry lands in
# skipped_catalog (for example unresolved_symbol). Size mismatches already fail.
# No separate minimum splice count.
rebrew build round-trip --strict-catalog --json
```

For a regression-only gate, restore a `.rebrew/` baseline for the same target,
compiler configuration, and binary before `verify --compare`. With a missing
or incompatible baseline, any failed function fails the run.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Mismatch, regression, or strict catalog failure. A function-level `NOT_RUN` can fail the verify gate. |
| 2 | Config / infrastructure error |

### When to use `--strict-catalog`

| Stage | Recommendation |
|-------|----------------|
| Early reverse (many missing data labels) | omit flag; inspect `skipped_catalog` in JSON |
| Mature target / CI on main | always pass `--strict-catalog` |

### JSON contracts

Reports carry a `schema_version`:

- `rebrew verify --json` → `2`, plus a `provenance` field
- `rebrew build round-trip --json` → `2`
- `rebrew prove --json` / `rebrew prove --all --json` → `1`
