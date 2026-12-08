# CI integration

Package gates check Rebrew contributions. Workspace gates verify downstream projects.

## Package CI (this repo)

[CI](../.github/workflows/ci.yml) runs lint, tests, platform checks, hook
parity, package checks, and CLI contract checks on Ubuntu 24.04. Platform
checks also run on macOS and Windows. Python jobs use the `.python-version`
patch. Release-contract tests require the test job's full Git history and tags.

### Dependencies and host tools

The [uv setup action](../.github/actions/uv-env/action.yml) pins uv, Python,
and the sibling Resembl checkout (`v6.0.0` at a checked commit). Update the
action, Makefile, and lock together when advancing that pin. The sibling
clone checks the commit before replacing an existing checkout and retries
transient failures. Both workflows can be dispatched manually after an
outage.

| Job | Dependency install |
| --- | --- |
| Lint and test | `uv sync --locked --all-extras --group similarity` (test job also `--group m2c`, for `test_m2c_end_to_end`), with a dedicated uv cache for the all-extras build |
| Platforms, pre-commit and CLI contract | `uv sync --locked`, with the sibling checkout present for resolution |
| Package | `make smoke-wheel` uses `uv sync --frozen --no-dev --no-default-groups --no-install-project` in `.venv-pkg`, then installs the wheel with `--no-deps`. This job skips the sibling clone. |

Workflow `uv sync` and `make setup` run through
[`tools/ci_uv_sync.sh`](../tools/ci_uv_sync.sh), which retries a failed sync
twice, after 5 s and 10 s: now and then uv reads a release-URL wheel as the
storage's XHTML error page and fails without retrying. The lock's
hashes reject wrong bytes on every attempt.

[`tools/ci_apt_install.sh`](../tools/ci_apt_install.sh) checks for existing
tools and retries apt failures. Lint and test install `build-essential`
for the python-flirt sdist build; lint's one consolidated C-gate install adds `clang-format`, `clang-tidy`, `pkg-config`, and `libjson-c-dev`. The test job adds `default-jdk` for vnu and
`nasm`, `patch`, `pkg-config`, `libjson-c-dev`, `clang`, `cmake`, `binutils`, and `openssl` for assembly, vendor,
native runner, generated-toolchain, and objdump tests. Its disposable runner enables unprivileged user
namespaces and probes them before testing. It also installs `jq` and `gh` for the
previous-run lookup that restores per-test timings. Rebrew leaves host policy
changes to the operator on local machines.

The test job installs Bun for dashboard interactions and W3C Nu for HTML
validation. `make test` requires Bun. Bare pytest skips dashboard scripts
without Bun and skips HTML validation without Nu. See the
[contributor bootstrap](../CONTRIBUTING.md#bootstrap-clean-clone).
The pre-commit job installs `shellcheck`, `yamllint`, `clang-format`,
`clang-tidy`, and Biome. It skips the Ruff and mypy hooks because lint runs those checks
directly.

### Test and package gates

- `make coverage` runs the full suite with the `COV_FLOOR` threshold. The
  test job then runs `make gen-fixtures-check` and `make idempotency-check`.
  The idempotency sweep compares two runs, ignoring timestamps and derived
  read caches. Mutating cases must change their scratch project on the
  first run. The sweep rebuilds directories it owns. Choose a fresh
  `--fixture-dir` when the existing directory lacks its ownership marker.
- The lint job runs `make audit` against the lock. See the
  [security policy](../SECURITY.md) for the scope of dependency checks.
- The lint job also runs `make clang-format-check`, `make clang-tidy-check`,
  `make c-unoptimized-check` (-O0 compile of every shipped C source to a temp object),
  `make c-optimized-check` (shipped `-O2` compile of every shipped C source,
  link+usage run of the unshare helper), and `make c-sanitizer-check`
  (ASan/UBSan compile of every shipped C source, usage run of the helper).
  `make all` owns the three compile modes; `make check`
  runs only the format/tidy pair, so a push compiles the shipped C once
  per mode (lint job) instead of again in the pre-commit job.
- Help and shell-output assertions use consistent terminal settings.
  `make test`, `make check`, and `make cli-contract` disable forced ANSI
  output, and the pytest plugin applies the same settings to
  `uv run --frozen pytest`. The CLI contract job checks help without a
  project binary or an MSVC image.
- The package job runs `make build` and `make verify-dist` to produce and
  check the wheel, sdist, and `rebrew.buildinfo`. `make build-repro` rebuilds
  from a Git archive under a different path, umask, locale, and timezone.
  The comparison excludes the source-commit and source-dirty entries
  because the archive lacks Git metadata.
- `make smoke-wheel` checks the installed version, packaged skills and
  templates, type markers, and console scripts. `make sdist-check`
  rebuilds a wheel from the sdist using the same pinned build constraints
  and compares archive member names and payload hashes. It skips directory
  entries.
- `make sbom` runs after the last build because `make build` clears stale
  SBOMs. The generator validates the CycloneDX 1.5 inventory, component
  licenses, and dependency scope. See [dependency records](../CONTRIBUTING.md#adding-a-dependency).
  CI checks the SBOM is nonempty and uploads it with the wheel, sdist, and
  buildinfo as `rebrew-dist-<sha>` for 14 days. The wheel, sdist, and SBOM
  receive provenance attestations. See [release steps](../CONTRIBUTING.md#cut-a-release).

### Nightly toolchain drift

[Toolchain sync](../.github/workflows/toolchain-sync.yml) uses the same
locked install and Resembl pin. The check prints a JSON report and fails on
drift, failed checks, unpinned sources, or an empty inventory. The workflow
installs `jq` through the apt helper and scopes the GitHub token to the
sibling clone and drift check. It reports drift for manual review.

## Required status checks

Branch protection on `main` must require every job in `ci.yml`; a rule that
lists a subset leaves the rest advisory. GitHub names the checks after the job
ID, expanding each matrix entry into its own check. The required contexts are
`lint`, `test (3.15.2)`, `platforms (ubuntu-24.04)`, `platforms (macos-15)`,
`platforms (windows-2025)`, `pre-commit`, `package`, and `cli-contract`.

| Job | Gate |
|-----|------|
| `lint` | ruff, ruff format, C format check, mypy, `uv audit` |
| `test` | the full suite on Python 3.15.2 with the coverage floor, fixture freshness, idempotency sweep, and W3C validation |
| `platforms` | On Linux, macOS, and Windows, every Rebrew module imports and `rebrew ops serve` answers its release op. The test prints the startup probe report and checks successful supervision or a 501 `supervision-unavailable` refusal with the probe's detail (`tests/test_platforms.py`). |
| `pre-commit` | hook parity, including shellcheck, yamllint and biome |
| `package` | reproducible build, wheel smoke test, sdist member and payload comparison, SBOM, and provenance attestations |
| `cli-contract` | public help, schema and CLI output contracts |

`tests/test_ci_pins.py` checks the table's job IDs against `ci.yml`. Update
the expanded context names above and in branch protection when matrix entries
change. Update branch protection when a job is added, renamed, or removed.
A job added to `ci.yml` becomes required only when named by the rule. An
old required check that the workflow no longer reports blocks pull requests.

The nightly toolchain drift check runs outside branch protection.

## Project / workspace CI

Wire these into the **game/workspace** repo (the one with `rebrew-project.toml`
and binaries), not necessarily this package:

```bash
# Check bytes and compare against the saved baseline.
rebrew verify --compare --json

# End-to-end splice check. Default: fail only on hard mismatches.
# --strict-catalog also fails when any splice-set entry lands in
# skipped_catalog (e.g. unresolved_symbol). Size mismatches already fail.
# No separate minimum splice count.
rebrew build round-trip --strict-catalog --json
```

For a regression-only gate, restore a baseline under `.rebrew/` for the same
target, compiler configuration, and binary before running `verify --compare`.
With a missing or incompatible baseline, any failed function fails the run.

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

Reports carry a `schema_version` for:

- `rebrew verify --json` → `2`, plus a `provenance` field
- `rebrew build round-trip --json` → `2`
- `rebrew prove --json` / `rebrew prove --all --json` → `1`
