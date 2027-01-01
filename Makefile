.PHONY: help doctor setup clean test test-all test-one test-failed platforms lint fix format format-check biome-check biome-format check build sbom all pr-check ensure-local-gates ensure-clean-tree \
	gen-fixtures gen-fixtures-check gen-dispatch-schema gen-dispatch-schema-check gen-skills gen-skills-check gen-flags gen-flags-check \
	cycles-check idempotency-check types audit \
	cli-contract release-check coverage ensure-uv ensure-resembl warn-resembl ensure-nasm warn-nasm ensure-bun warn-bun warn-shellcheck \
	ensure-test-one-t ensure-flags-value \
	warn-yamllint warn-biome biome-format-check warn-clang warn-cmake warn-ninja warn-objdump warn-clang-format warn-clang-tidy warn-gcc clang-format-check clang-tidy-check c-unoptimized-check c-optimized-check c-sanitizer-check c-fast c-compile-cost \
	warn-curl warn-objconv ensure-git warn-git warn-jq warn-pdbutil warn-kuna warn-mingw warn-openssl warn-diec warn-toolchains warn-test-projects warn-ffmpeg build-objconv \
	biome rust \
	ensure-bash ensure-unshare-build ensure-patch ensure-rust warn-patch warn-unshare-build \
	smoke-wheel \
	require-dist \
	ensure-extras \
	ensure-test-extras warn-test-extras \
	sdist-check \
	build-repro \
	verify-dist \
	clone-resembl warn-uv-version \
	add-dep layering-check build-objconv

# Force POSIX sh for recipes (ignore a caller-exported SHELL=bash).  Recipes
# below use only POSIX constructs so Alpine/busybox ash and Debian dash work.
# Version compares use ``sort -t. -k…n`` (POSIX), not GNU ``sort -V``.
SHELL := /bin/sh

.DEFAULT_GOAL := help

# Serialize only pr-check's direct prerequisites under `make -j`. build removes
# dist/ artifacts that sbom writes and that sdist-check / smoke-wheel /
# verify-dist / build-repro read; prerequisite order on the pr-check line is not
# a dependency edge, so without this those goals overlapped and deleted each
# other's outputs. Listing pr-check (not a blank .NOTPARALLEL) keeps that chain
# serial while letting `make -j all` fan out independent verify gates. Test and
# coverage runners manage their own workers.
.NOTPARALLEL: pr-check

# Delete a file target a failed recipe leaves behind (dist/rebrew.buildinfo),
# so an interrupted build cannot read as up to date on the next run.
.DELETE_ON_ERROR:

# Lockfile-pinned deps. `make setup` inlines `--locked --group dev --all-extras --group similarity --group m2c`;
# append extras/groups via UV_SYNC_EXTRA (never by overriding the flags).
# --locked, not --frozen: --frozen only skips the lock update, it never checks
# that uv.lock still matches pyproject.toml, so a dependency edited without
# `uv lock` installs the previous set and every gate below then runs against an
# environment the manifest does not describe.  --locked fails that instead.
# --group similarity pulls the sibling resembl path dep (not a PyPI extra);
# --group m2c is git-only (decompiler) and installed by setup so local
# `make test-all` matches CI's test job.
# Keep in step with the `resembl-ref` / `resembl-sha` / `uv-version` input
# defaults in .github/actions/uv-env/action.yml (CI's single pin site) and the
# resembl version recorded in uv.lock (path dep).  `make setup` prints the
# clone command when ../resembl is missing; it does not clone for you.
# RESEMBL_SHA is the commit that tag must resolve to: tags move, and a
# same-version checkout on another commit passes the version string check
# while CI clones this commit.
# Overridable (like RESEMBL_REF/SHA) so a checkout in another layout -- e.g.
# a worktree whose sibling already exists at a shared path -- can point at
# it without re-cloning; a relative override resolves against CURDIR.
# pyproject pins ../resembl, so ensure-resembl links a non-sibling override
# there before any locked sync resolves the wrong path (see ensure-resembl).
RESEMBL_DIR ?= $(abspath $(CURDIR)/../resembl)
RESEMBL_LINK := $(abspath $(CURDIR)/../resembl)
# Match the CI uv pin so local sync/audit behavior tracks CI.
# Match the CI bun pin (tools/ci_install_bun.sh). Bun or
# node presence is hard for `make test`, bun version drift only warns,
# like uv above (the dashboard scripts run under either runtime).
# Rust toolchain pin for the python-flirt sdist build (see CONTRIBUTING.md).
# Keep in step with rust-toolchain.toml at the repo root; `ensure-rust`
# warns (never hard-fails) on drift, like the uv/bun checks, so a newer
# toolchain that still builds the sdist does not block `make setup`.
# Maturin pin for the same sdist build. python-flirt's sdist pins
# `maturin==1.15.0` exactly in its [build-system] requires (`uv.lock`
# records only the dev-extra `maturin>=1.7.4`), and `uv sync` builds in an
# isolated env from that pin, so this host version is advice only:
# `ensure-rust` warns (never hard-fails) on drift, like the uv/bun checks.
# Keep in step with the sdist's pin; a flirt bump that moves it must move
# this line too (tests/test_packaging.py pins both to the same value).
# rustup binary pin for the same install (tools/ci_install_rust.sh). The
# helper only installs the pinned toolchain channel; rustup itself floats
# with the runner image, so drift only warns there, like the uv/bun checks.
# `ensure-rust` warns on rustup drift too, so a local `make setup` names
# the same floating binary CI's helper names instead of silently
# resolving the pin through a newer rustup than buildinfo records.

# tests/test_ci_pins.py checks this version against the CI installer and the
# schema in biome.json. Both CI and make biome use tools/ci_install_biome.sh.
# Toolchain pins above must ignore ambient environment: GNU make takes
# `?=` from the environment, so an exported RUST_VERSION=1.83.0 (common on
# distro/container images) silently replaced the pin and was recorded in
# dist/rebrew.buildinfo as rust-version while rustc reported the real pin.
# Command-line overrides (make FOO=bar) still win over these plain `=`.
RESEMBL_REF = v9.0.0
RESEMBL_SHA = 0e9d758e9322d883d2592a08a5d2faba00f280a0
# Vendored objconv (OMF-to-COFF converter): a bare upstream clone URL with
# no recorded commit compiled whatever a fresh clone carries, under flags
# copied into warn-objconv/CONTRIBUTING prose. Pin the checkout dir (an
# existing clone, default sibling) and the commit it may build from; the
# `build-objconv` recipe verifies HEAD and compiles from that one source.
OBJCONV_DIR ?= $(abspath $(CURDIR)/../objconv)
OBJCONV_SHA = 17d5b78a41f3c0ef77a44b5a1cb8b3646b72ac3a
UV_VERSION = 0.14.0
BUN_VERSION = 1.5.0
RUST_VERSION = 1.100.1
MATURIN_VERSION = 1.15.0
RUSTUP_VERSION = 1.29.3
BIOME_VERSION = 2.6.11
# CI apt pin is 2.16.01-1build1 (tools/ci_apt_install.sh); nasm --version
# prints "NASM version 2.16.01". Drift warns, like bun.
NASM_VERSION = 2.16.01

# Single-file / nodeid override for the edit-test loop:
#   make test-one T=tests/test_annotation_roundtrip.py
#   make test-one T=tests/test_annotation_roundtrip.py::test_roundtrip_multi_target
#   make test-one T=tests/test_annotation_roundtrip.py FLAGS="-k single_value"
# Quotes on FLAGS are required: bare FLAGS=-k expr makes make treat expr as
# another goal and leaves FLAGS=-k (pytest then dies on "expected one argument").
# No default: bare `make test-one` (or T=) refuses instead of silently
# running a fixed file the caller did not ask for.
T ?=
FLAGS ?=

# `make coverage` fail-under percentage; keep in step with [tool.slipcover]
# fail_under in pyproject.toml.
COV_FLOOR = 85

# Build a second copy of the same commit at another path, with different
# file modes, timezone and locale. The EXIT trap removes the scratch copy.
# `make clean` removes a copy left behind by an interrupted build.
BUILD_REPRO_DIR ?= .scratch/rebuild

# Everything `make build` reads that can change what ships, minus build
# residue.  `dist/rebrew.buildinfo` depends on this list, so editing a source
# file refreshes dist/ when `sdist-check` or `build-repro` requests it.
# Exclude __pycache__ and egg-info, which tests or a bare `uv build` can write
# without changing the package.  tools/normalize_sdist.py is here because it rewrites
# both archives after the build, and .python-version because it selects the
# interpreter uv builds with. Changes to shipped docs also require a rebuild.
# Setuptools includes README.md in the sdist, and MANIFEST.in adds CHANGELOG.md
# and SECURITY.md. The project's license-files setting puts LICENSE,
# LICENSE.containerd, and NOTICE in both archives.
#
# uv.lock is here for the manifest, not for the bytes: the archives come from
# build-constraints.txt, but dist/rebrew.buildinfo records uv-lock-sha256 (and
# `make sbom` inventories that same lock), so a lock edit left a provenance
# record naming the lock the artifacts were not built beside.
#
# .gitattributes is here for the same reason: it sets the line endings and the
# binary marking of every tracked file, so flipping eol=lf or marking a pattern
# binary rewrites the bytes setuptools copies into both archives.
#
# The directories are prerequisites too.  `find src -type f` only sees the files
# that exist when make expands this list, and make rebuilds a target when a
# prerequisite is *newer*, not when one disappears: adding or deleting a source
# file leaves every listed file untouched, so dist/ stayed "up to date" and
# `sdist-check` and `build-repro` could verify the previous tree's artifacts.
# A directory's mtime tracks its created, removed and renamed entries.  The same __pycache__ /
# egg-info exclusions apply: a test run rewrites those directories constantly
# and none of it changes a byte of the package.
# The checked-in cmake/ toolchain files are generated by
# `rebrew build cmake-toolchain` (buildsys/cmake_tc.py, under src/): editing
# the generator refreshes them via src/, and editing one by hand must also
# refresh dist/, or sdist-check/build-repro could verify stale artifacts.
ifneq ($(filter build sdist-check build-repro verify-dist smoke-wheel pr-check dist/rebrew.buildinfo,$(MAKECMDGOALS)),)
BUILD_INPUT_DIRS := $(shell find src -type d \
	-not -path '*/__pycache__*' -not -path '*.egg-info*' | LC_ALL=C sort)
BUILD_INPUTS := Makefile pyproject.toml build-constraints.txt MANIFEST.in uv.lock \
	.python-version .bun-version biome.json rust-toolchain.toml tools/__init__.py tools/normalize_sdist.py tools/generate_sbom.py tools/licenses.py tools/check_sdist_wheel.py tools/smoke_wheel_install.py tools/gen_dispatch_schema.py tools/render_skills.py tools/sync_decomp_flags.py tools/ci_install_rust.sh tools/ci_uv_sync.sh tools/ci_apt_install.sh tools/ci_install_biome.sh tools/ci_install_bun.sh tools/ci_clone_resembl.sh tools/check_shell_syntax.py tools/coverage_shards.py tools/check_idempotency.py tools/check_layering.py tools/detect_cycles.py tools/gen_fixtures.py tools/release_check.py tools/require_extras.py tools/validate_skill_commands.py tools/public_surface.py tools/ruff_runnable.py tests/bin_util.py tests/html_validate.py tests/biome-html.jsonc tests/fixtures/dispatch/rebrew.schema.json tools/c_compile_cost.py tools/c-compile-baseline/src/rebrew/compiler/unshare_runner.c .shellcheckrc .yamllint.yml .clang-format .clang-tidy .github/workflows/ci.yml .github/workflows/toolchain-sync.yml .github/actions/uv-env/action.yml .github/dependabot.yml .pre-commit-config.yaml \
	cmake/toolchain-msvc-6.0-docker.cmake cmake/toolchain-rebrew-msvc.cmake cmake/rules-rebrew-msvc.cmake \
	.gitattributes .gitignore \
	README.md CHANGELOG.md SECURITY.md LICENSE LICENSE.containerd NOTICE \
	$(shell find src -type f -not -path '*/__pycache__/*' -not -path '*.egg-info/*' | LC_ALL=C sort)
endif

# Reproducible package builds: honor SOURCE_DATE_EPOCH when set; otherwise use
# the committer timestamp (or 0 for a non-git tree). `make build` rewrites the
# sdist and the wheel with tools/normalize_sdist.py (sorted entries, fixed
# mtimes, fixed modes; sdist owner 0:0). Wheel modes otherwise follow the
# checkout umask: setuptools copies each source file's mode, and git fills
# the non-executable bits from umask.  Every `uv build` line also passes
# `--offline --no-sources --no-create-gitignore`: the build must not fetch
# build deps from live PyPI when the constraints already pin them, must not
# resolve the sibling `resembl` path dep from this checkout (`--no-sources`
# locks against the publishable metadata instead), and must not let `uv`
# drop a `.gitignore` into `dist/` as a side effect.  Every `uv build` /
# normalizer line also
# sets PYTHONDONTWRITEBYTECODE=1: with .pyc files already beside the sources
# (a prior test run) setuptools would ship host-compiled bytecode a clean
# checkout never produces. Every artifact recipe also runs under
# `env -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE
# -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES
# -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT
# -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE
# -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE`
# with PYTHONNOUSERSITE=1: `uv build --offline` still forks the pinned
# setuptools from ambient PYTHONPATH (verified: a shadow setuptools.py on
# PYTHONPATH hijacks the isolated backend despite --require-hashes), ambient
# GIT_* (hooks export them; see .pre-commit-config.yaml) points `git log` /
# `git archive` at another tree, and a user site-packages can shadow the
# pinned stdlib. The same lines also drop the ambient UV_* config vars
# (UV_CACHE_DIR, UV_INDEX_URL, UV_PYTHON, UV_BUILD_CONSTRAINT, ...): an
# exported UV_CACHE_DIR to an empty cache makes `uv build --offline` fail
# outright, and an index/constraint override would silently change what
# resolves. `UV_PROJECT_ENVIRONMENT` and `UV_OFFLINE` stay: recipes set
# them deliberately (smoke-wheel exports the former, every uv line passes
# `--offline` explicitly). Neutralizing them makes the recorded knobs the
# whole story.
# Resolve the timestamp once so repeated expansions reuse the same value
# throughout the build.  The parse-time `git log` runs under the same
# `env -u GIT_*` neutralization as the artifact recipes: recipes only
# neutralize their own shells, so an exported GIT_DIR (pre-commit hooks
# export them) would otherwise point this resolution at another tree --
# or at nothing, yielding epoch 0 -- while the recipe shells correctly
# build *this* tree, and `verify-dist`'s SOURCE_DATE_EPOCH check then
# passes against a stamp the artifacts were not normalized with.
# A tree with no `.git` (a hand-copied extract) has no commit to read:
# fall back to fixed epoch 0, never a file mtime, so the same source
# bytes normalize identically however they were copied/extracted.
# `build-repro`'s git-archive carries the commit time on every file,
# but a plain copy/reset-extract does not, and the stamp would then
# vary with extraction time instead of content.
SOURCE_DATE_EPOCH ?= $(shell env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE git log -1 --pretty=%ct 2>/dev/null)
override SOURCE_DATE_EPOCH := $(or $(SOURCE_DATE_EPOCH),0)
# Fail loud at parse time on a set-but-invalid epoch: normalize_sdist.py and
# generate_sbom.py already reject non-decimal / out-of-range values, but only
# after `make build` has run the full uv build, and `verify-dist` would then
# compare the same bad string on both sides and pass. Validate here (decimal,
# 0..253402300799) so every target refuses before doing work.
_SOURCE_DATE_EPOCH_STRIPPED := $(shell printf '%s' '$(SOURCE_DATE_EPOCH)' | sed 's/^0*//')
# `wc` counts the newline printf omitted: a clean decimal reads 0, any
# non-digit reads >0. When sed/tr/wc are absent (the PATH-less
# ensure-local-gates probe) both pipelines print nothing, so the count
# is empty -- treat that as valid here and let the gate target name the
# missing tools instead of a misleading epoch error.
_SOURCE_DATE_EPOCH_BAD := $(shell printf '%s' '$(SOURCE_DATE_EPOCH)' | tr -d '0123456789' | wc -c)
ifeq ($(_SOURCE_DATE_EPOCH_BAD),)
_SOURCE_DATE_EPOCH_BAD := 0
endif
ifneq ($(_SOURCE_DATE_EPOCH_BAD),0)
$(error SOURCE_DATE_EPOCH must be decimal seconds in 0..253402300799, got '$(SOURCE_DATE_EPOCH)')
endif
ifneq ($(words $(SOURCE_DATE_EPOCH)),1)
$(error SOURCE_DATE_EPOCH must be decimal seconds in 0..253402300799, got '$(SOURCE_DATE_EPOCH)')
endif
_SOURCE_DATE_EPOCH_GT := $(shell test '$(_SOURCE_DATE_EPOCH_STRIPPED)' -gt 253402300799 2>/dev/null && echo 1)
ifneq ($(_SOURCE_DATE_EPOCH_GT),)
$(error SOURCE_DATE_EPOCH must be decimal seconds in 0..253402300799, got '$(SOURCE_DATE_EPOCH)')
endif

# The tools/ helpers run on the pinned interpreter, never an ambient one.
# `uv run --no-project` otherwise takes the first interpreter it discovers: an
# activated venv, a parent checkout's .venv, else /usr/bin/python3.  One of
# these helpers rewrites the artifacts (normalize_sdist.py), so a host on
# another patch could produce bytes the python= line in dist/rebrew.buildinfo
# does not describe.  `.python-version` is the pin `uv build` uses for its
# isolated build env, so the environment that builds the wheel and the one
# that normalizes it are the same interpreter; a host without it fails loud
# instead of silently substituting another.  --offline keeps the no-network
# promise the sbom and normalizer recipes already made.  --managed-python
# pins the uv-managed CPython (the one CI installs and caches): a system
# 3.15.3 reports the same version string but carries a different zlib,
# so the version pin alone left flavor floating while buildinfo recorded
# only the version line.  Every uv-build invocation passes it too, so the
# isolated build env, the normalizer, and the smoke-wheel venv are one
# interpreter, not three that report alike.
PYTHON_PIN := $(shell cat .python-version)
UV_RUN_MANAGED := --managed-python --offline
UV_RUN_TOOLS := uv run --no-project $(UV_RUN_MANAGED) --python $(PYTHON_PIN)

# uv discovers configuration files (uv.toml under $XDG_CONFIG_HOME/uv or
# ~/.config/uv) even when UV_CONFIG_FILE is unset, so scrubbing that one
# knob cannot neutralize a user-level uv.toml (index-url, cache-dir, ...).
# Pin config discovery off for every recipe shell instead: exported here,
# it reaches every uv invocation and overrides any ambient value. The
# per-recipe env-u lists therefore no longer name UV_NO_CONFIG.
export UV_NO_CONFIG := 1
# Cargo honors $CARGO_HOME/config.toml ([build] rustflags / rustc-wrapper)
# even when RUSTFLAGS / RUSTC_WRAPPER are unset, and recipes unset
# CARGO_HOME, so the fallback is $HOME/.cargo/config.toml. Pin the
# wrappers empty and RUSTFLAGS to one constant remap: a set-but-empty
# wrapper outranks the config file (cargo precedence env over config),
# while unset would re-enable it. The remap is the only permitted
# RUSTFLAGS: without it the python-flirt sdist cargo builds during
# `make setup` embeds the absolute checkout path (panic/file!() paths)
# and so varies by clone location under one uv cache key, the same
# leak BUILD_PATH_PREFIX_MAP closes for C. CARGO_ENCODED_RUSTFLAGS
# outranks RUSTFLAGS, so scrubs drop it instead.
export RUSTFLAGS := --remap-path-prefix=$(CURDIR)=.
export RUSTC_WRAPPER :=
export RUSTC_WORKSPACE_WRAPPER :=
export RUSTDOCFLAGS :=
# Same path-remap posture for C (and any tool that honors
# BUILD_PATH_PREFIX_MAP): without a Makefile-wide pin, a forgotten
# recipe inherits the caller's map or embeds $(CURDIR) in objects under
# one uv/ccache key. Per-recipe `BUILD_PATH_PREFIX_MAP=$(CURDIR)=.`
# lines stay as belt-and-suspenders; `make -C` re-parses so a
# build-repro tree gets its own CURDIR, not the parent's.
export BUILD_PATH_PREFIX_MAP := $(CURDIR)=.
# Rustup honors an ambient RUSTUP_TOOLCHAIN over rust-toolchain.toml and
# `rustup default`, and auto-installs a missing channel it names. Pin the
# selection to RUST_VERSION and forbid the fetch here, so every recipe
# (not only tools/ci_uv_sync.sh, which already pins both) builds the
# python-flirt sdist with the recorded compiler or fails fast. A distro
# cargo ignoring both variables is unaffected.
export RUSTUP_TOOLCHAIN := $(RUST_VERSION)
export RUSTUP_AUTO_INSTALL := 0
# Darwin ar stamps member mtimes from the clock unless ZERO_AR_DATE=1;
# GNU ar already honors SOURCE_DATE_EPOCH, and the pin is a no-op there.
# tools/ci_uv_sync.sh already exports it for direct CI syncs; export it
# here so every recipe shell (make build / sdist-check / C gates) pins
# the same clock posture, and dist/rebrew.buildinfo can record it.
export ZERO_AR_DATE := 1
# Force compiler caches off for every recipe shell. Like UV_NO_CONFIG,
# these pins stay out of the per-recipe env -u lists: scrubbing them would
# drop the forced-on values and let a ccache/sccache wrapper on PATH serve
# hits under one compile or uv cache key. C gates also pass them caller-side;
# ci_uv_sync unsets then re-exports (CI invokes it without Make). Same
# posture as tools/c_compile_cost.py.
export CCACHE_DISABLE := 1
export SCCACHE_DISABLE := 1
# Same posture for the Python reproducibility knobs every artifact recipe
# already passes caller-side: export them so a forgotten recipe (for
# example a new gate that shells out to `uv run`) cannot inherit the
# caller's hash seed, bytecode writes, or user-site packages. TZ and
# LC_ALL stay per-recipe: `build-repro` deliberately varies them under
# a recursive make, and exporting them here would cancel that variance.
export PYTHONHASHSEED := 0
export PYTHONDONTWRITEBYTECODE := 1
export PYTHONNOUSERSITE := 1

help:
	@printf '%s\n' \
		'  make help               # this target list' \
		'  make doctor             # check setup, test and lint prerequisites' \
		'  make setup              # uv sync (locked + extras + similarity + m2c) + pre-commit/pre-push hooks' \
		'  make add-dep ADD_DEP_SPEC=<spec>  # uv add --bounds major <spec> (pyproject.toml + uv.lock), then the license-table step' \
		'  make clone-resembl      # clone sibling resembl pin into ../resembl (required for uv sync; reuses a matching dest or links a matching primary-checkout sibling on linked worktrees)' \
		'  make build-objconv      # build vendored objconv from an existing checkout at OBJCONV_DIR (verifies HEAD pin OBJCONV_SHA; OMF-to-COFF tests)' \
		'  make biome              # install the pinned Biome CLI and print the PATH line for it' \
		'  make rust               # install the pinned Rust toolchain (python-flirt sdist build)' \
		'  make clean              # remove build/dist artifacts and caches' \
		'  make test               # everyday suite without the tests in tests/costly_tests.txt + fixture/idempotency gates (tools as for test-all)' \
		'  make test-all           # full suite + fixture/idempotency gates (CI test job; uv, test extras, nasm, bun, GNU patch, cc/pkg-config/json-c; biome optional)' \
		'  make test-one T=<node>  # one file/nodeid, e.g. T=tests/test_annotation_roundtrip.py::test_roundtrip_multi_target; FLAGS="-k …" to narrow (quotes required)' \
		'  make test-failed        # rerun only the failures from the last make test/test-one run (--lf)' \
		'  make coverage           # full suite under slipcover with the COV_FLOOR fail-under gate' \
		'  make lint               # ruff check . + ruff format --check (CI lint job steps)' \
		'  make fix                # ruff check --fix . + ruff format + biome check --write (auto-fixable lint findings, e.g. unsorted __all__)' \
		'  make format             # ruff format (writes)' \
		'  make format-check       # ruff format --check' \
		'  make biome-check        # biome check on dashboard JS (CI pre-commit hook; warns and skips without biome)' \
		'  make biome-format       # biome check --write on dashboard JS (writes)' \
		'  make biome-format-check # biome check on dashboard JS (CI pre-commit job; make all owns it; warns and skips without biome)' \
		'  make clang-format-check # clang-format on shipped C source (CI lint job; warns and skips without it)' \
		'  make clang-tidy-check       # clang-tidy the shipped C source (warns and skips without clang-tidy)' \
		'  make c-unoptimized-check  # cc -O0 compile every shipped C source to a temp object (warns and skips without cc/json-c)' \
		'  make c-optimized-check    # cc -O2 shipped-mode compile of every shipped C source, link+usage run of the unshare helper (warns and skips without cc/json-c)' \
		'  make c-sanitizer-check  # ASan/UBSan compile of every shipped C source, usage run of the unshare helper (warns and skips without gcc/pkg-config/json-c)' \
		'  make c-fast             # edit loop: -O0 compile (C_SRC=<file>|all) + link/usage smoke when the file is the shipped binary, then one test (default tests/test_unshare.py -k compiler_exit_125_preserved); installs nothing' \
		'  make c-compile-cost      # per-source C compile CPU at -O0 and shipped -O2 (fortify) to a temp dir, timed in the same run against its copy in tools/c-compile-baseline/ (blocks >25% growth past both sample spreads and the A/A floor that a second run shows too; shifts inside either read inconclusive on stderr, exit 0; C_COMPILE_REFRESH=1 copies the shipped sources there)' \
		'  make types              # ty (matches CI lint job)' \
		'  make audit              # uv audit --locked --ignore-until-fixed PYSEC-2026-2447 (CI lint job)' \
		'  make check              # pre-commit run --all-files (CI pre-commit job)' \
		'  make cli-contract       # help and schema checks (CI cli-contract job)' \
		'  make platforms          # module-import + ops-serve probe, serial (CI platforms job)' \
		'  make build              # reproducible sdist+wheel + dist/rebrew.buildinfo' \
		'  make sbom               # CycloneDX 1.5 JSON from uv.lock (offline)' \
		'  make sdist-check        # build a wheel from the sdist and diff it against dist/*.whl' \
		'  make build-repro        # rebuild HEAD under .scratch/ at another path/mode/TZ/locale and diff the hashes (clean tree)' \
		'  make verify-dist        # re-check dist/rebrew.buildinfo against the artifacts actually in dist/' \
		'  make smoke-wheel        # install dist/*.whl into .venv-pkg and smoke-import it (CI package job)' \
		'  make all                # lint+coverage floor+cli-contract+shipped-C gates incl. biome-format-check; fails without clang/biome/cc-json-c tools CI installs (make pr-check adds hooks, platforms, package)' \
		'  make pr-check           # full local CI verification (all + check + platforms + build + sdist-check + smoke-wheel + build-repro + verify-dist + sbom; clean tree only — uncommitted: make all)' \
		'  make gen-fixtures       # regenerate tests/fixtures/ from tools/gen_fixtures.py' \
		'  make gen-fixtures-check # tools/gen_fixtures.py --check' \
		'  make gen-dispatch-schema # write the closed sets rebrew enforces into the dispatch schema' \
		'  make gen-dispatch-schema-check # verify the checked-in dispatch schema matches the code and DISPATCH_SCHEMA_SHA256 (tests/test_ops.py also gates it)' \
		'  make gen-skills         # regenerate .agents/skills/ from src/rebrew/agent-skills/' \
		'  make gen-skills-check   # verify .agents/skills/ matches src/rebrew/agent-skills/' \
		'  make gen-flags          # re-sync MSVC flag axes from decomp.me (maintainer; needs network; FLAGS_REF=<ref> required, no Commit: stamp is checked in)' \
		'  make gen-flags-check    # report upstream flag-axis drift (maintainer; needs network; FLAGS_REF=<ref> required, no Commit: stamp is checked in)' \
		'  make cycles-check       # tools/detect_cycles.py (also in pre-commit / make check)' \
		'  make layering-check     # tools/check_layering.py (also in pre-commit / make check)' \
		'  make idempotency-check  # tools/check_idempotency.py' \
		'  make release-check      # version/changelog/tag preflight before tagging' \
		'' \
		'Bootstrap (clean clone):' \
		'  0. make doctor          # read-only: reports this host vs the steps below; exits zero for setup/suite/gate gaps (sibling/venv, nasm/bun/patch/userns, CI-gate tools)' \
		'  1. Linux x86_64 host (or WSL2 on Windows); native Windows/macOS use the CI platforms pytest only (no make).' \
		'     Install uv $(UV_VERSION) exactly (CI pin; warn-uv-version rejects drift), Python per .python-version ($(PYTHON_PIN)), nasm + bun on PATH,' \
		'     Bash, GNU patch (vendor tests), cc, pkg-config, json-c headers (native runner tests), and clang (multi-arch fixtures).' \
		'     Rust (cargo + rustc, make rust) only where python-flirt builds from its sdist: non-wheel hosts. glibc 2.28+ Linux x86_64/aarch64 installs the prebuilt wheel.' \
		'     Optional, install only for the gate that needs them: shellcheck/yamllint (pre-commit hooks), clang-format/clang-tidy/gcc (make check, shipped-C gates in make all), Biome (make biome, also the HTML lint tests) — prints its export PATH= line.' \
		'  2. Clone sibling resembl at $(RESEMBL_REF) into ../resembl (another layout: RESEMBL_DIR=<path> links it to ../resembl, since pyproject pins that path)' \
		'     make clone-resembl   # verifies HEAD is $(RESEMBL_SHA); linked worktrees reuse a matching primary-checkout sibling instead of a second clone' \
		'  3. make setup && make test-one T=tests/test_annotation_roundtrip.py  # day-to-day loop; bare uv sync/run --frozen work without ../resembl (no default groups) — use make setup for the full gate' \
		'  Before a PR: make pr-check  # full local CI mirror (all + check + platforms + package gates)'

# Every recipe below shells out to ``uv run``; without this preflight a
# contributor who has not run ``make setup`` yet gets ``uv: not found`` from
# the shell with no pointer at the missing prerequisite.
ensure-uv:
	@set -eu; \
	if ! command -v uv >/dev/null 2>&1; then \
	  echo "ERROR: uv not on PATH (required for setup/test/lint; CI pins UV_VERSION=$(UV_VERSION))."; \
	  echo "Install uv $(UV_VERSION) exactly (CI pin): download that release (https://github.com/astral-sh/uv/releases/tag/$(UV_VERSION)), verify its checksum, run its installer — not the floating latest installer — then re-run: make doctor"; \
	  exit 1; \
	fi; \
	if ! uv --version >/dev/null 2>&1; then \
	  echo "ERROR: uv launcher present but broken (required for setup/test/lint; CI pins UV_VERSION=$(UV_VERSION))."; \
	  echo "Install a working uv $(UV_VERSION) exactly (CI pin): download that release (https://github.com/astral-sh/uv/releases/tag/$(UV_VERSION)), verify its checksum, run its installer — not the floating latest installer — then re-run: make doctor"; \
	  exit 1; \
	fi; \
	uv_python_data_dir=$${XDG_DATA_HOME:-$$HOME/.local/share}; \
	if [ ! -d "$$uv_python_data_dir/uv/python" ] && ! mkdir -p "$$uv_python_data_dir/uv/python" 2>/dev/null; then \
	  echo "ERROR: cannot create $$uv_python_data_dir/uv/python (the pinned Python $(PYTHON_PIN) there)."; \
	  echo "Point the data dir at a writable location, sync once, then re-run:"; \
	  echo "  XDG_DATA_HOME=$(CURDIR)/.uv-data make setup"; \
	  echo "  XDG_DATA_HOME=$(CURDIR)/.uv-data make doctor"; \
	  exit 1; \
	fi

# Version drift only matters where uv resolves the environment (setup, build,
# add-dep) or produces a shipped artifact (sbom); the day-to-day gates run
# against an already-synced .venv, so they do not re-warn.  Split from
# ensure-uv to keep that one cheap enough for every target. Any mismatch
# fails, not only older: a newer uv resolves the lock with a different
# resolver than CI's pin, so artifacts built with it are not the
# byte-reproducible ones `make build-repro` proves against the pin -- and
# `verify-dist` already refuses a buildinfo whose recorded uv differs from
# the installed one, so a drifted build could never verify anyway. Set
# UV_VERSION explicitly to build with a non-CI uv.
warn-uv-version: ensure-uv
	@set -eu; \
	uv_out=$$(uv --version); \
	uv_ver=$$(printf '%s\n' "$$uv_out" | awk '{print $$2}'); \
	if [ "$$uv_ver" != "$(UV_VERSION)" ]; then \
	  echo "ERROR: uv $$uv_ver differs from CI pin UV_VERSION=$(UV_VERSION)."; \
	  echo "A different uv resolves the lock differently and ships bytes CI" \
	    "cannot reproduce (see 'make verify-dist'). Align to the pin" \
	    "(https://docs.astral.sh/uv/), or build with it explicitly:"; \
	  echo "  make <target> UV_VERSION=$$uv_ver"; \
	  echo "To silence this check: make setup UV_VERSION=$$uv_ver"; \
	  exit 1; \
	fi

ensure-resembl: ensure-uv
	@set -eu; \
	if command -v git >/dev/null 2>&1; then \
	  for name in $$(git rev-parse --local-env-vars); do unset "$$name"; done; \
	fi; \
	if [ ! -e "$(RESEMBL_DIR)/pyproject.toml" ]; then \
	  echo "ERROR: sibling resembl checkout missing at $(RESEMBL_DIR)"; \
	  echo "A locked uv sync (make setup) needs it even without the similarity"; \
	  echo "group, and make audit gates on the same checkout; only frozen syncs"; \
	  echo "(bare 'uv sync --frozen', day-to-day test-one/lint) run without it."; \
	  echo "(pyproject.toml [tool.uv.sources] pins path = \"../resembl\")."; \
	  suggest=""; \
	  if command -v git >/dev/null 2>&1; then \
	    common=$$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true); \
	    if [ -z "$$common" ]; then \
	      common=$$(git rev-parse --git-common-dir 2>/dev/null || true); \
	      if [ -n "$$common" ] && [ "$${common#/}" = "$$common" ]; then \
	        common=$$(CDPATH='' cd -- "$$common" && pwd); \
	      fi; \
	    fi; \
	    case "$$common" in \
	      */.git) main=$${common%/.git} ;; \
	      *) main="" ;; \
	    esac; \
	    if [ -n "$$main" ]; then \
	      candidate=$$(CDPATH='' cd -- "$$main/.." && pwd)/resembl; \
	      if [ "$$candidate" != "$(RESEMBL_DIR)" ] && [ -e "$$candidate/pyproject.toml" ]; then \
	        head_sha=$$(git -C "$$candidate" rev-parse HEAD 2>/dev/null || true); \
	        if [ "$$head_sha" = "$(RESEMBL_SHA)" ]; then \
	          suggest=$$candidate; \
	        fi; \
	      fi; \
	    fi; \
	  fi; \
	  if [ -n "$$suggest" ]; then \
	    echo "Found the CI pin already checked out at $$suggest (primary-checkout sibling)."; \
	    echo "Reuse it: make setup RESEMBL_DIR=$$suggest"; \
	    echo "(ensure-resembl links that path to $(RESEMBL_LINK) for the pyproject ../resembl pin)."; \
	    echo "Or link that pin beside this checkout: make clone-resembl"; \
	    echo "(clone-resembl links the primary-checkout sibling into $(RESEMBL_LINK); it does not fetch a second copy when the pin is already there)."; \
	  else \
	    echo "Run 'make clone-resembl' (verifies HEAD=$(RESEMBL_SHA)), then re-run make setup"; \
	  fi; \
	  exit 1; \
	fi; \
	bridge_link=0; \
	if [ "$(RESEMBL_DIR)" != "$(RESEMBL_LINK)" ]; then \
	  dir_real=$$(readlink -f "$(RESEMBL_DIR)" 2>/dev/null || (CDPATH='' cd -- "$(RESEMBL_DIR)" 2>/dev/null && pwd -P) || echo "$(RESEMBL_DIR)"); \
	  if [ -e "$(RESEMBL_LINK)" ] || [ -L "$(RESEMBL_LINK)" ]; then \
	    link_real=$$(readlink -f "$(RESEMBL_LINK)" 2>/dev/null || (CDPATH='' cd -- "$(RESEMBL_LINK)" 2>/dev/null && pwd -P) || echo "$(RESEMBL_LINK)"); \
	    if [ "$$link_real" != "$$dir_real" ]; then \
	      echo "ERROR: RESEMBL_DIR=$(RESEMBL_DIR) conflicts with existing $(RESEMBL_LINK)"; \
	      echo "pyproject.toml [tool.uv.sources] resolves ../resembl regardless of RESEMBL_DIR, so a locked sync would read the wrong checkout. Point RESEMBL_DIR at $(RESEMBL_LINK), or replace that checkout/link with this one, then re-run."; \
	      exit 1; \
	    fi; \
	  else \
	    bridge_link=1; \
	  fi; \
	fi; \
	resembl_ver=$$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$(RESEMBL_DIR)/pyproject.toml" | head -n 1); \
	want="$(RESEMBL_REF)"; want=$${want#v}; \
	if [ -z "$$resembl_ver" ] || [ "$$resembl_ver" != "$$want" ]; then \
	  echo "ERROR: $(RESEMBL_DIR) version '$$resembl_ver' does not match RESEMBL_REF=$(RESEMBL_REF)"; \
	  echo "Re-clone via 'make clone-resembl' (verifies HEAD=$(RESEMBL_SHA)), then re-run make setup"; \
	  exit 1; \
	fi; \
	if command -v git >/dev/null 2>&1 \
	  && git -C "$(RESEMBL_DIR)" rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
	  head_sha=$$(git -C "$(RESEMBL_DIR)" rev-parse HEAD 2>/dev/null || true); \
	  if [ "$$head_sha" != "$(RESEMBL_SHA)" ]; then \
	    echo "ERROR: $(RESEMBL_DIR) HEAD '$$head_sha' does not match RESEMBL_SHA=$(RESEMBL_SHA)"; \
	    echo "CI accepts $(RESEMBL_REF) only when the tag resolves to that commit."; \
	    echo "Check out the pin (or run 'make clone-resembl'), then re-run make setup:"; \
	    echo "  git -C $(RESEMBL_DIR) fetch --depth 1 origin $(RESEMBL_SHA)"; \
	    echo "  git -C $(RESEMBL_DIR) checkout $(RESEMBL_SHA)"; \
	    echo "To use this checkout locally anyway: make setup RESEMBL_SHA=$$head_sha"; \
	    exit 1; \
	  fi; \
	else \
	  echo "WARNING: $(RESEMBL_DIR) is not a git checkout; RESEMBL_SHA=$(RESEMBL_SHA) was not verified."; \
	  echo "CI refuses a $(RESEMBL_REF) tag that does not resolve to that commit."; \
	fi; \
	if [ "$$bridge_link" = "1" ]; then \
	  link_dir=$$(dirname "$(RESEMBL_LINK)"); \
	  if ! mkdir -p "$$link_dir" 2>/dev/null || [ ! -w "$$link_dir" ]; then \
	    echo "ERROR: cannot link RESEMBL_DIR=$(RESEMBL_DIR) to pinned sibling $(RESEMBL_LINK): $$link_dir is not writable."; \
	    echo "pyproject.toml [tool.uv.sources] resolves ../resembl only, so a locked sync needs a link or checkout there."; \
	    echo "Make $$link_dir writable and re-run, or move this checkout beside a writable resembl sibling (RESEMBL_LINK=$(RESEMBL_LINK))."; \
	    exit 1; \
	  fi; \
	  if ! ln -s "$(RESEMBL_DIR)" "$(RESEMBL_LINK)" 2>/dev/null; then \
	    echo "ERROR: cannot link RESEMBL_DIR=$(RESEMBL_DIR) to pinned sibling $(RESEMBL_LINK)"; \
	    echo "pyproject.toml [tool.uv.sources] resolves ../resembl only. Make $$link_dir writable and re-run, or move this checkout beside a writable resembl sibling; 'make clone-resembl' needs the same writable parent."; \
	    exit 1; \
	  fi; \
	  echo "Linked RESEMBL_DIR $(RESEMBL_DIR) -> $(RESEMBL_LINK) (pyproject source pin)"; \
	fi

# Soft counterpart of ensure-resembl for default-group targets: those
# recipes run sibling-free (see release-check note), so a missing sibling
# only means the optional similarity features are unavailable, exactly as
# a missing nasm only warns in test-one. Full gates that resolve the
# similarity group keep the hard gate.
warn-resembl: ensure-uv
	@set -eu; \
	if [ ! -e "$(RESEMBL_DIR)/pyproject.toml" ]; then \
	  echo "SKIPPED-resembl: sibling checkout missing at $(RESEMBL_DIR) (optional similarity features unavailable; run 'make clone-resembl' + 'make setup' for the full gate)."; \
	  suggest=""; \
	  if command -v git >/dev/null 2>&1; then \
	    common=$$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true); \
	    if [ -z "$$common" ]; then \
	      common=$$(git rev-parse --git-common-dir 2>/dev/null || true); \
	      if [ -n "$$common" ] && [ "$${common#/}" = "$$common" ]; then \
	        common=$$(CDPATH='' cd -- "$$common" && pwd); \
	      fi; \
	    fi; \
	    case "$$common" in \
	      */.git) main=$${common%/.git} ;; \
	      *) main="" ;; \
	    esac; \
	    if [ -n "$$main" ]; then \
	      candidate=$$(CDPATH='' cd -- "$$main/.." && pwd)/resembl; \
	      if [ "$$candidate" != "$(RESEMBL_DIR)" ] && [ -e "$$candidate/pyproject.toml" ]; then \
	        head_sha=$$(git -C "$$candidate" rev-parse HEAD 2>/dev/null || true); \
	        if [ "$$head_sha" = "$(RESEMBL_SHA)" ]; then \
	          suggest=$$candidate; \
	        fi; \
	      fi; \
	    fi; \
	  fi; \
	  if [ -n "$$suggest" ]; then \
	    echo "Found the CI pin already checked out at $$suggest (primary-checkout sibling)."; \
	    echo "Reuse it: make setup RESEMBL_DIR=$$suggest"; \
	    echo "Or link that pin beside this checkout: make clone-resembl"; \
	  fi; \
	elif command -v git >/dev/null 2>&1 \
	  && git -C "$(RESEMBL_DIR)" rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
	  head_sha=$$(git -C "$(RESEMBL_DIR)" rev-parse HEAD 2>/dev/null || true); \
	  if [ "$$head_sha" != "$(RESEMBL_SHA)" ]; then \
	    echo "SKIPPED-resembl: $(RESEMBL_DIR) HEAD '$$head_sha' differs from RESEMBL_SHA=$(RESEMBL_SHA) (CI pin); similarity features may differ — align via 'make clone-resembl' or pass RESEMBL_SHA=$$head_sha."; \
	  fi; \
	fi

ensure-nasm:
	@set -eu; \
	if ! command -v nasm >/dev/null 2>&1; then \
	  echo "ERROR: nasm not on PATH (required for asm round-trip tests, same as CI)."; \
	  echo "Install it, then re-run: e.g. apt install nasm / pacman -S nasm / dnf install nasm"; \
	  exit 1; \
	fi; \
	nasm_out=$$(nasm --version 2>/dev/null || true); \
	nasm_ver=$$(printf '%s\n' "$$nasm_out" | sed -n 's/.*NASM version \([0-9][0-9.]*\).*/\1/p' | head -n 1); \
	if [ -z "$$nasm_ver" ]; then \
	  echo "ERROR: nasm launcher present but broken (required for asm round-trip tests, same as CI)."; \
	  echo "Install a working nasm $(NASM_VERSION), then re-run: e.g. apt install nasm / pacman -S nasm / dnf install nasm"; \
	  exit 1; \
	elif [ "$$nasm_ver" != "$(NASM_VERSION)" ]; then \
	  echo "WARNING: nasm $$nasm_ver differs from CI pin NASM_VERSION=$(NASM_VERSION) (apt 2.16.01-1build1). Asm round-trip bytes may differ; upgrade when you can."; \
	fi

# Soft check for setup / test-one: name the host dep before the first ``make test`` failure.
warn-nasm:
	@set -eu; \
	if ! command -v nasm >/dev/null 2>&1; then \
	  echo "SKIPPED-nasm: nasm not on PATH (required for make test, same as CI; asm round-trip tests skip in make test-one)."; \
	  echo "Install it before running tests: e.g. apt install nasm / pacman -S nasm / dnf install nasm"; \
	else \
	  nasm_out=$$(nasm --version 2>/dev/null || true); \
	  nasm_ver=$$(printf '%s\n' "$$nasm_out" | sed -n 's/.*NASM version \([0-9][0-9.]*\).*/\1/p' | head -n 1); \
	  if [ -z "$$nasm_ver" ]; then \
	    echo "SKIPPED-nasm: nasm launcher present but broken (required for make test, same as CI; asm round-trip tests skip in make test-one)."; \
	    echo "Install a working nasm $(NASM_VERSION) before running tests: e.g. apt install nasm / pacman -S nasm / dnf install nasm"; \
	  elif [ "$$nasm_ver" != "$(NASM_VERSION)" ]; then \
	    echo "WARNING: nasm $$nasm_ver differs from CI pin NASM_VERSION=$(NASM_VERSION) (apt 2.16.01-1build1). Asm round-trip bytes may differ; upgrade when you can."; \
	  fi; \
	fi

# Soft check for cc, pkg-config and json-c for setup and test-one.
warn-unshare-build:
	@set -eu; \
	if ! command -v cc >/dev/null 2>&1 || ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exists json-c; then \
	  echo "SKIPPED-native-runner: cc, pkg-config and json-c development files not on PATH (native runner tests need them, same as CI; they skip in make test-one)."; \
	  echo "Install them before running the full suite: apt install build-essential pkg-config libjson-c-dev"; \
	elif ! cc --version >/dev/null 2>&1 || ! pkg-config --version >/dev/null 2>&1; then \
	  echo "SKIPPED-native-runner: cc/pkg-config launcher present but broken (native runner tests need them, same as CI; they skip in make test-one)."; \
	  echo "Install working build-essential/pkg-config before running the full suite: apt install build-essential pkg-config libjson-c-dev"; \
	elif ! command -v unshare >/dev/null 2>&1; then \
	  echo "SKIPPED-unshare: unshare not on PATH (native namespace tests will skip in make test; CI probes it)."; \
	elif ! unshare --user --map-root-user true >/dev/null 2>&1; then \
	  echo "SKIPPED-unshare: unshare --user --map-root-user failed (native namespace tests will skip in make test; on Ubuntu 24.04+ see kernel.apparmor_restrict_unprivileged_userns / docs/TOOLCHAIN.md)."; \
	fi

# Runner tests require cc, pkg-config and json-c. Probe
# `unshare --user --map-root-user true`. A missing binary or a denial
# both fail: the namespace tests would skip, so a green full-suite gate
# must not read as having run them. CI probes after relaxing Ubuntu
# AppArmor.
ensure-unshare-build:
	@set -eu; \
	if ! command -v cc >/dev/null 2>&1 || ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exists json-c; then \
	  echo "ERROR: native runner tests need cc, pkg-config and json-c development files."; \
	  echo "Install them, then re-run: apt install build-essential pkg-config libjson-c-dev"; \
	  exit 1; \
	fi; \
	if ! command -v unshare >/dev/null 2>&1; then \
	  echo "SKIPPED-unshare: unshare not on PATH (native namespace tests will skip)."; \
	  echo "ERROR: a green 'make test'/'make coverage' here did not run the native namespace tests; fix the probe above (or iterate with 'make test-one') before trusting that green." >&2; \
	  exit 1; \
	fi; \
	if ! unshare --user --map-root-user true >/dev/null 2>&1; then \
	  echo "SKIPPED-unshare: unshare --user --map-root-user failed (native namespace tests will skip)."; \
	  echo "On Ubuntu 24.04+, check: sysctl kernel.apparmor_restrict_unprivileged_userns"; \
	  echo "CI relaxes it with: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 (disposable hosted runner only; see docs/TOOLCHAIN.md)."; \
	  echo "ERROR: a green 'make test'/'make coverage' here did not run the native namespace tests; fix the probe above (or iterate with 'make test-one') before trusting that green." >&2; \
	  exit 1; \
	fi

# GNU patch is optional for setup and test-one.
warn-patch:
	@set -eu; \
	if ! command -v patch >/dev/null 2>&1; then \
	  echo "SKIPPED-patch: GNU patch not on PATH. The vendor tests and 'rebrew library vendor' require it."; \
	  echo "Install it before running the full suite: e.g. apt install patch / pacman -S patch / dnf install patch"; \
	elif ! patch --version >/dev/null 2>&1; then \
	  echo "SKIPPED-patch: patch launcher present but broken. The vendor tests and 'rebrew library vendor' require it."; \
	  echo "Install a working GNU patch before running the full suite: e.g. apt install patch / pacman -S patch / dnf install patch"; \
	fi

# `rebrew library vendor` applies pinned patches with GNU patch.
# CI, make test and make coverage require it for tests/test_vendor.py.
ensure-patch:
	@set -eu; \
	if ! command -v patch >/dev/null 2>&1; then \
	  echo "ERROR: GNU patch not on PATH. The vendor tests and 'rebrew library vendor' require it."; \
	  echo "Install it, then re-run: e.g. apt install patch / pacman -S patch / dnf install patch"; \
	  exit 1; \
	fi; \
	if ! patch --version >/dev/null 2>&1; then \
	  echo "ERROR: patch launcher present but broken. The vendor tests and 'rebrew library vendor' require it."; \
	  echo "Install a working GNU patch, then re-run: e.g. apt install patch / pacman -S patch / dnf install patch"; \
	  exit 1; \
	fi

# python-flirt is wheel-first in pyproject.toml: qualified CPython 3.15
# hosts (Linux x86_64/aarch64 with glibc 2.28+, macOS ARM64, Windows AMD64)
# install a prebuilt wheel and need no Rust; every other host builds the
# pinned sdist from source and needs a Rust toolchain (Rust
# $(RUST_VERSION) + maturin $(MATURIN_VERSION) — CONTRIBUTING.md). Without
# cargo the sdist build fails inside maturin with an unactionable error, so
# gate it here only where the marker selects the sdist: `make setup` runs
# on the Linux x86_64 bootstrap host, so the gate applies unless that host
# is glibc 2.28+ (musl and older glibc select the manylinux wheel above and
# reject it at install; README documents the pinned-sdist override for
# those hosts, which still needs Rust). Version drift only warns (like
# uv/bun), so a newer toolchain that still builds the sdist does not block
# `make setup`.
# A present-but-broken rustc (failing `--version`, empty parse) is hard too:
# POSIX sh reports the pipeline status of awk, so without this check it
# warned `rustc  differs` and `make setup` failed later inside maturin.
# The probe drops RUSTUP_HOME/CARGO_HOME as tools/ci_uv_sync.sh does, so a
# rustc that only runs with a custom rustup home fails here, not in the sync.
ensure-rust:
	@set -eu; \
	host="$$(uname -s 2>/dev/null || echo unknown)-$$(uname -m 2>/dev/null || echo unknown)"; \
	case "$$host" in \
	  Darwin-arm64) \
	    echo "SKIPPED-rust: wheel-qualified host ($$host); python-flirt installs its prebuilt wheel, so no Rust toolchain is required"; \
	    exit 0 ;; \
	  Linux-x86_64|Linux-aarch64) \
	    libc_ver=$$(getconf GNU_LIBC_VERSION 2>/dev/null || true); \
	    if [ -n "$$libc_ver" ]; then \
	      major=$$(printf '%s\n' "$$libc_ver" | awk '{print $$2}' | cut -d. -f1); \
	      minor=$$(printf '%s\n' "$$libc_ver" | awk '{print $$2}' | cut -d. -f2); \
	      if [ -n "$$major" ] && { [ "$$major" -gt 2 ] 2>/dev/null || { [ "$$major" -eq 2 ] 2>/dev/null && [ -n "$$minor" ] && [ "$$minor" -ge 28 ] 2>/dev/null; }; }; then \
	        echo "SKIPPED-rust: wheel-qualified host ($$libc_ver); python-flirt installs its prebuilt wheel, so no Rust toolchain is required"; \
	        exit 0; \
	      fi; \
	    fi ;; \
	esac; \
	if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then \
	  echo "ERROR: Rust toolchain (cargo + rustc) not on PATH. 'make setup' needs it to build python-flirt from source."; \
	  echo "This host selects python-flirt's pinned sdist (no compatible prebuilt wheel): qualified CPython 3.15 hosts with glibc 2.28+ use a wheel and skip Rust."; \
	  echo "Install Rust $(RUST_VERSION) + maturin $(MATURIN_VERSION), then re-run: e.g. rustup toolchain install $(RUST_VERSION) / pacman -S rust"; \
	  exit 1; \
	fi; \
	if ! rustc_out=$$(env -u RUSTUP_HOME -u CARGO_HOME rustc --version 2>&1); then \
	  echo "ERROR: rustc on PATH does not run ('$$rustc_out'). 'make setup' needs a working Rust toolchain to build python-flirt from source."; \
	  case "$$rustc_out" in *rustup*|*".rustup"*|*"RUSTUP_HOME"*|*"could not create home directory"*) \
	    echo "rustup cannot reach its home directory; check HOME writability. 'make setup' builds python-flirt with RUSTUP_HOME and CARGO_HOME unset, so install the pinned toolchain under the default ~/.rustup (rustup toolchain install $(RUST_VERSION)) or put a Rust without rustup on PATH." ;; \
	  esac; \
	  echo "Install Rust $(RUST_VERSION) + maturin $(MATURIN_VERSION), then re-run: e.g. rustup toolchain install $(RUST_VERSION) / pacman -S rust"; \
	  exit 1; \
	fi; \
	rust_ver=$$(printf '%s\n' "$$rustc_out" | awk '{print $$2}'); \
	if [ -z "$$rust_ver" ]; then \
	  echo "ERROR: could not parse a version from 'rustc --version' ('$$rustc_out'). 'make setup' needs a working Rust toolchain to build python-flirt from source."; \
	  echo "Install Rust $(RUST_VERSION) + maturin $(MATURIN_VERSION), then re-run: e.g. rustup toolchain install $(RUST_VERSION) / pacman -S rust"; \
	  exit 1; \
	fi; \
	if [ "$$rust_ver" != "$(RUST_VERSION)" ]; then \
	  echo "WARNING: rustc $$rust_ver differs from pin RUST_VERSION=$(RUST_VERSION) (rust-toolchain.toml). python-flirt usually still builds; upgrade when you can."; \
	fi; \
	if command -v rustup >/dev/null 2>&1; then \
	  if rustup_out=$$(rustup --version 2>&1); then \
	    rustup_ver=$$(printf '%s\n' "$$rustup_out" | awk '{print $$2}'); \
	    if [ -n "$$rustup_ver" ] && [ "$$rustup_ver" != "$(RUSTUP_VERSION)" ]; then \
	      echo "WARNING: rustup $$rustup_ver differs from pin RUSTUP_VERSION=$(RUSTUP_VERSION). rustup usually still installs the pinned channel; upgrade when you can."; \
	    fi; \
	  else \
	    echo "WARNING: rustup on PATH does not run ('$$rustup_out'); 'make setup' builds python-flirt with cargo directly."; \
	  fi; \
	fi; \
	if command -v maturin >/dev/null 2>&1; then \
	  if maturin_out=$$(maturin --version 2>&1); then \
	    maturin_ver=$$(printf '%s\n' "$$maturin_out" | awk '{print $$2}'); \
	    if [ -n "$$maturin_ver" ] && [ "$$maturin_ver" != "$(MATURIN_VERSION)" ]; then \
	      echo "WARNING: maturin $$maturin_ver differs from pin MATURIN_VERSION=$(MATURIN_VERSION). python-flirt usually still builds; upgrade when you can."; \
	    fi; \
	  else \
	    echo "WARNING: maturin on PATH does not run ('$$maturin_out'); 'make setup' builds python-flirt with uv's pinned maturin."; \
	  fi; \
	fi

# tests/dashboard_*.mjs drive the dashboard's JS through a stub DOM and
# use only node: built-ins; the pytest wrapper prefers bun (CI parity)
# and falls back to node, skipping only when neither is on PATH.  Same
# shape as the nasm preflight above: hard for the whole suite, soft for
# a single file.  The bun version drift check only applies to bun.
ensure-bun:
	@set -eu; \
	if ! command -v bun >/dev/null 2>&1 && ! command -v node >/dev/null 2>&1; then \
	  echo "ERROR: bun or node not on PATH (required by the dashboard interaction tests, same as CI)."; \
	  echo "Install bun $(BUN_VERSION) (CI pin; 'bash tools/ci_install_bun.sh' installs + verifies it, then put the printed dir on PATH) or any Node.js, e.g. pacman -S bun / apt install nodejs; then re-run. Upstream installer: https://bun.sh/docs/installation (verify its checksum before piping it to a shell)"; \
	  echo "Or iterate without it: make test-one T=tests/test_annotation_roundtrip.py (dashboard_*.mjs tests skip)."; \
	  exit 1; \
	fi; \
	if command -v bun >/dev/null 2>&1; then \
	  bun_ver=$$(bun --version 2>/dev/null || true); \
	  if [ -z "$$bun_ver" ]; then \
	    echo "ERROR: bun launcher present but broken (required by the dashboard interaction tests, same as CI)."; \
	    echo "Install a working bun $(BUN_VERSION) ('bash tools/ci_install_bun.sh') or any Node.js, then re-run."; \
	    exit 1; \
	  elif [ "$$bun_ver" != "$(BUN_VERSION)" ]; then \
	    echo "WARNING: bun $$bun_ver differs from CI pin BUN_VERSION=$(BUN_VERSION). Dashboard tests usually still pass; upgrade when you can."; \
	  fi; \
	fi

warn-bun:
	@set -eu; \
	if ! command -v bun >/dev/null 2>&1 && ! command -v node >/dev/null 2>&1; then \
	  echo "SKIPPED-dashboard-js: bun or node not on PATH (required by the dashboard interaction tests; they skip in make test-one)."; \
	  echo "Install bun $(BUN_VERSION) (CI pin; 'bash tools/ci_install_bun.sh' installs + verifies it, then put the printed dir on PATH) or any Node.js before running the full suite, e.g. pacman -S bun / apt install nodejs. Upstream installer: https://bun.sh/docs/installation (verify its checksum before piping it to a shell)"; \
	elif command -v bun >/dev/null 2>&1; then \
	  bun_ver=$$(bun --version 2>/dev/null || true); \
	  if [ -z "$$bun_ver" ]; then \
	    echo "SKIPPED-dashboard-js: bun launcher present but broken (dashboard interaction tests skip in make test-one)."; \
	    echo "Install a working bun $(BUN_VERSION) ('bash tools/ci_install_bun.sh') or any Node.js before running the full suite."; \
	  elif [ "$$bun_ver" != "$(BUN_VERSION)" ]; then \
	    echo "WARNING: bun $$bun_ver differs from CI pin BUN_VERSION=$(BUN_VERSION). Dashboard tests usually still pass; upgrade when you can."; \
	  fi; \
	fi

# The shellcheck hook exits 0 when the binary is absent, so a contributor
# without it sees `make check` pass and CI (which installs shellcheck) fail.
# A broken binary on PATH (wrapper stub, missing runtime) reads the same
# way: `command -v` passes while the hook's real run errors or skips, so
# probe that it runs.
warn-shellcheck:
	@set -eu; \
	if ! command -v shellcheck >/dev/null 2>&1; then \
	  echo "SKIPPED-shellcheck: shellcheck not on PATH (pre-commit shell hook skipped; CI installs it)"; \
	  echo "CI installs it, so a clean 'make check' here can still fail after push:"; \
	  echo "  apt install shellcheck / pacman -S shellcheck / dnf install shellcheck"; \
	elif ! shellcheck --version >/dev/null 2>&1; then \
	  echo "SKIPPED-shellcheck: shellcheck launcher present but broken (pre-commit shell hook skipped; CI installs it)"; \
	  echo "CI installs a working shellcheck, so a clean 'make check' here can still fail after push:"; \
	  echo "  apt install shellcheck / pacman -S shellcheck / dnf install shellcheck"; \
	fi

# Same skip-if-absent shape, same consequence, for the YAML gate.
warn-yamllint:
	@set -eu; \
	if ! command -v yamllint >/dev/null 2>&1; then \
	  echo "SKIPPED-yaml: yamllint not on PATH (pre-commit YAML hook skipped; CI installs it)"; \
	  echo "SKIPPED-yaml-config: yamllint not on PATH (yamllint-config hook skipped; CI installs it)"; \
	  echo "CI installs it, so a clean 'make check' here can still fail after push:"; \
	  echo "  apt install yamllint / pacman -S yamllint / dnf install yamllint"; \
	elif ! yamllint --version >/dev/null 2>&1; then \
	  echo "SKIPPED-yaml: yamllint launcher present but broken (pre-commit YAML hook skipped; CI installs it)"; \
	  echo "SKIPPED-yaml-config: yamllint launcher present but broken (yamllint-config hook skipped; CI installs it)"; \
	  echo "CI installs a working yamllint, so a clean 'make check' here can still fail after push:"; \
	  echo "  apt install yamllint / pacman -S yamllint / dnf install yamllint"; \
	fi

# Multi-arch fixture tests assemble with clang --target=<triple>, and
# tests/test_drop_dead_casts.py is whole-module skipped without it
# (pytestmark skipif on clang). Without clang they skip, so a green
# local run exercised none of them.
warn-clang:
	@set -eu; \
	if ! command -v clang >/dev/null 2>&1; then \
	  echo "SKIPPED-clang: clang not on PATH (multi-arch fixture assemblies skip; tests/test_multi_arch_p0.py, tests/test_drop_dead_casts.py)"; \
	  echo "Install it before running the full suite: apt install clang / pacman -S clang / dnf install clang"; \
	else \
	  clang_out=$$(clang --version 2>/dev/null | head -n 1); \
	  case "$$clang_out" in \
	    *"Ubuntu clang version 18."*) ;; \
	    "") echo "SKIPPED-clang: clang launcher present but broken (multi-arch fixture assemblies skip; tests/test_multi_arch_p0.py, tests/test_drop_dead_casts.py)" ;; \
	    *) echo "WARNING: $$clang_out differs from the CI clang-18 payload (tools/ci_apt_install.sh); fixture assemblies may differ — install CI's pin with 'bash tools/ci_apt_install.sh clang' on Ubuntu 24.04, or match that payload on PATH (make setup does not install host compilers)." ;; \
	  esac; \
	fi

# The generated-toolchain tests run a real cmake build and the objdump
# COFF-parse test shells out to objdump (binutils). Both skip silently
# without the binary (only the trailing -rs lines name them), so a green
# local run can have exercised neither while CI (which installs cmake +
# binutils and probes both) ran them.
# Warn-level like warn-clang: name the skip before the full suite.
warn-cmake:
	@set -eu; \
	if ! command -v cmake >/dev/null 2>&1; then \
	  echo "SKIPPED-cmake: cmake not on PATH (generated-toolchain tests skip; tests/test_cmake_tc.py, tests/test_cmake_sources.py, tests/test_cmake_flags.py)"; \
	  echo "Install it before running the full suite: apt install cmake / pacman -S cmake / dnf install cmake"; \
	elif ! cmake --version >/dev/null 2>&1; then \
	  echo "SKIPPED-cmake: cmake launcher present but broken (generated-toolchain tests skip; tests/test_cmake_tc.py, tests/test_cmake_sources.py, tests/test_cmake_flags.py)"; \
	  echo "Install a working cmake before running the full suite: apt install cmake / pacman -S cmake / dnf install cmake"; \
	fi

# The Ninja-generator cases in the generated-toolchain tests skip
# without ninja (only the trailing -rs lines name them), so a green
# local run can have exercised only the Unix Makefiles leg while CI
# (which installs ninja-build and probes it) ran both. Warn-level like
# warn-cmake: name the skip before the full suite.
warn-ninja:
	@set -eu; \
	if ! command -v ninja >/dev/null 2>&1; then \
	  echo "SKIPPED-ninja: ninja not on PATH (generated-toolchain Ninja-generator tests skip; tests/test_cmake_tc.py)"; \
	  echo "Install it before running the full suite: apt install ninja-build / pacman -S ninja / dnf install ninja-build"; \
	elif ! ninja --version >/dev/null 2>&1; then \
	  echo "SKIPPED-ninja: ninja launcher present but broken (generated-toolchain Ninja-generator tests skip; tests/test_cmake_tc.py)"; \
	  echo "Install a working ninja before running the full suite: apt install ninja-build / pacman -S ninja / dnf install ninja-build"; \
	fi

warn-objdump:
	@set -eu; \
	if ! command -v objdump >/dev/null 2>&1; then \
	  echo "SKIPPED-objdump: objdump not on PATH (objdump COFF-parse test skips; tests/test_objdiff_project.py)"; \
	  echo "Install it before running the full suite: apt install binutils / pacman -S binutils / dnf install binutils"; \
	elif ! objdump --version >/dev/null 2>&1; then \
	  echo "SKIPPED-objdump: objdump launcher present but broken (objdump COFF-parse test skips; tests/test_objdiff_project.py)"; \
	  echo "Install a working binutils before running the full suite: apt install binutils / pacman -S binutils / dnf install binutils"; \
	fi; \
	if ! command -v nm >/dev/null 2>&1 || ! command -v strip >/dev/null 2>&1; then \
	  echo "SKIPPED-strip: nm/strip not on PATH (stripped-ELF discovery test skips; tests/test_discover.py)"; \
	  echo "Install binutils before running the full suite: apt install binutils / pacman -S binutils / dnf install binutils"; \
	elif ! nm --version >/dev/null 2>&1 || ! strip --version >/dev/null 2>&1; then \
	  echo "SKIPPED-strip: nm/strip launcher present but broken (stripped-ELF discovery test skips; tests/test_discover.py)"; \
	  echo "Install a working binutils before running the full suite: apt install binutils / pacman -S binutils / dnf install binutils"; \
	fi

# The C check skips itself when clang-format is absent, so a contributor
# without it still sees `make check` pass and CI (which installs it) fail.
warn-clang-format:
	@set -eu; \
	case ",$(SKIP),${SKIP:-}," in \
	*",clang-config,"*) \
	  echo "SKIPPED-clang-config: clang-format and c-compile-cost gates not run by 'make check' (SKIP env; lint job / make all owns them)"; \
	  ;; \
	*) \
	if ! command -v clang-format >/dev/null 2>&1; then \
	  echo "SKIPPED-clang-format: clang-format not on PATH (C format check skipped; CI installs it)"; \
	  echo "CI installs it, so a clean 'make check' here can still fail after push:"; \
	  echo "  apt install clang-format / pacman -S clang-format / dnf install clang-format"; \
	else \
	  cf_out=$$(clang-format --version 2>/dev/null | head -n 1); \
	  case "$$cf_out" in \
	    *"Ubuntu clang-format version 18."*) ;; \
	    "") echo "SKIPPED-clang-format: clang-format launcher present but broken (C format check skipped; CI installs it)" ;; \
	    *) echo "WARNING: $$cf_out differs from the CI clang-format-18 payload (tools/ci_apt_install.sh); C formatting may differ — install CI's pin with 'bash tools/ci_apt_install.sh clang-format' on Ubuntu 24.04, or match that payload on PATH (make setup does not install host compilers)." ;; \
	  esac; \
	fi ;; \
	esac

# The C analysis check skips itself when clang-tidy is absent, so a
# contributor without it sees `make check` pass and CI (which installs
# it) fail.
warn-clang-tidy:
	@set -eu; \
	case ",$(SKIP),${SKIP:-}," in \
	*",clang-config,"*) \
	  echo "SKIPPED-clang-config: clang-tidy and c-compile-cost gates not run by 'make check' (SKIP env; lint job / make all owns them)"; \
	  ;; \
	*) \
	if ! command -v clang-tidy >/dev/null 2>&1; then \
	  echo "SKIPPED-clang-tidy: clang-tidy not on PATH (C analysis check skipped; CI installs it)"; \
	  echo "CI installs it, so a clean 'make check' here can still fail after push:"; \
	  echo "  apt install clang-tidy / pacman -S clang-tidy / dnf install clang-tools-extra"; \
	else \
	  ct_out=$$(clang-tidy --version 2>/dev/null | sed -n 's/.*LLVM version //p' | head -n 1); \
	  case "$$ct_out" in \
	    18.*) ;; \
	    "") echo "SKIPPED-clang-tidy: clang-tidy launcher present but broken (C analysis check skipped; CI installs it)" ;; \
	    *) echo "WARNING: clang-tidy $$ct_out differs from the CI clang-tidy-18 payload (tools/ci_apt_install.sh); C analysis may differ — install CI's pin with 'bash tools/ci_apt_install.sh clang-tidy' on Ubuntu 24.04, or match that payload on PATH (make setup does not install host compilers)." ;; \
	  esac; \
	fi ;; \
	esac

# The C sanitizer check compiles with gcc specifically (cc may be clang,
# which lacks libclang_rt.asan on many hosts), so it skips itself when gcc
# is absent: name it in doctor/check before the gate, like clang-tidy. The
# suite also skips without a host C compiler: test_parsers_elf needs cc (or
# gcc) for every test, test_gen_flirt_pat's ELF-archive tests need gcc, and
# hostcc/preprocessor/ELF tests in test_remote_include_bundle,
# test_discover, test_ops, test_struct_recover, test_source_binding,
# test_function_providers, test_analysis_capture_inventory,
# test_cmake_flags, test_cmake_sources and test_c_compile_cost need cc (or
# gcc). Naming only the native-runner tests read as those files ran, so
# name them here beside warn-clang instead of leaving them to -rs lines.
warn-gcc:
	@set -eu; \
	if ! command -v gcc >/dev/null 2>&1; then \
	  echo "SKIPPED-gcc: gcc not on PATH (C sanitizer check skipped; gcc tests in tests/test_gen_flirt_pat.py skip; CI installs it)"; \
	  echo "CI installs it (build-essential), so a clean 'make check' here can still fail after push:"; \
	  echo "  apt install gcc / pacman -S gcc / dnf install gcc"; \
	elif ! gcc --version >/dev/null 2>&1; then \
	  echo "SKIPPED-gcc: gcc launcher present but broken (C sanitizer check skipped; gcc tests in tests/test_gen_flirt_pat.py skip; CI installs it)"; \
	else \
	  gcc_out=$$(gcc --version 2>/dev/null | head -n 1); \
	  case "$$gcc_out" in \
	    *"13."*) ;; \
	    *) echo "WARNING: $$gcc_out differs from the CI gcc-13 payload (tools/ci_apt_install.sh); sanitizer findings may differ — install CI's pin with 'bash tools/ci_apt_install.sh build-essential' on Ubuntu 24.04, or match that payload on PATH (make setup does not install host compilers)." ;; \
	  esac; \
	fi; \
	if ! command -v cc >/dev/null 2>&1; then \
	  echo "SKIPPED-cc: cc not on PATH (hostcc/preprocessor/ELF tests skip in tests/test_remote_include_bundle.py, tests/test_discover.py, tests/test_ops.py, tests/test_struct_recover.py, tests/test_source_binding.py, tests/test_function_providers.py, tests/test_analysis_capture_inventory.py, tests/test_cmake_flags.py, tests/test_cmake_sources.py, tests/test_c_compile_cost.py; whole module tests/test_parsers_elf.py skips only when gcc is also absent; CI installs it)"; \
	  echo "CI installs it (build-essential), so a clean 'make test' here can still fail after push:"; \
	  echo "  apt install build-essential / pacman -S base-devel / dnf install gcc"; \
	elif ! cc --version >/dev/null 2>&1; then \
	  echo "SKIPPED-cc: cc launcher present but broken (hostcc/preprocessor/ELF tests skip in tests/test_remote_include_bundle.py, tests/test_discover.py, tests/test_ops.py, tests/test_struct_recover.py, tests/test_source_binding.py, tests/test_function_providers.py, tests/test_analysis_capture_inventory.py, tests/test_cmake_flags.py, tests/test_cmake_sources.py, tests/test_c_compile_cost.py; whole module tests/test_parsers_elf.py skips only when gcc is also absent; CI installs it)"; \
	fi

# The OMF-to-COFF tests skip without objconv (vendored tools/objconv/objconv
# is gitignored, so a fresh clone never has it; CI skips too). Doctor names
# the build once, like warn-clang, instead of leaving it to -rs skip lines.
warn-objconv:
	@set -eu; \
	if ! command -v objconv >/dev/null 2>&1 && [ ! -x tools/objconv/objconv ]; then \
	  echo "SKIPPED-objconv: objconv not on PATH and no vendored tools/objconv/objconv (OMF-to-COFF tests skip; tests/test_parsers_relocs_full.py)"; \
	  echo "Build it: git clone https://github.com/gitGNU/objconv $(OBJCONV_DIR) (then 'make build-objconv OBJCONV_DIR=$(OBJCONV_DIR)' verifies HEAD=$(OBJCONV_SHA)), or set OBJCONV_DIR=<existing checkout>."; \
	  echo "Or install objconv on PATH. See CONTRIBUTING.md prerequisites."; \
	fi

# Optional host tools whose tests skip silently: name the skip in the
# full-suite gates (like warn-objconv), not only in the -rs lines, so a
# green run that never exercised them is visible without reading skips.
# Presence alone is not the probe: a broken launcher on PATH (wrapper
# stub, missing runtime) passes ``command -v`` while the gated tests
# still skip or fail unseen, so each warn- probes that the binary runs,
# like warn-git/warn-jq.
warn-pdbutil:
	@set -eu; \
	if ! command -v llvm-pdbutil >/dev/null 2>&1; then \
	  echo "SKIPPED-pdbutil: llvm-pdbutil not on PATH (PDB export tests skip; tests/test_pdb_export.py only — tests/test_pdb_info.py monkeypatches shutil.which and runs regardless)"; \
	elif ! llvm-pdbutil --version >/dev/null 2>&1; then \
	  echo "SKIPPED-pdbutil: llvm-pdbutil launcher present but broken (PDB export tests skip; tests/test_pdb_export.py only — tests/test_pdb_info.py monkeypatches shutil.which and runs regardless)"; \
	fi

warn-kuna:
	@set -eu; \
	if ! command -v kuna >/dev/null 2>&1; then \
	  echo "SKIPPED-kuna: kuna not on PATH (Kuna decompiler tests skip; tests/test_named_snapshot.py, tests/test_decompiler.py, tests/test_ne_decompile.py)"; \
	elif ! kuna --version >/dev/null 2>&1; then \
	  echo "SKIPPED-kuna: kuna launcher present but broken (Kuna decompiler tests skip; tests/test_named_snapshot.py, tests/test_decompiler.py, tests/test_ne_decompile.py)"; \
	fi

warn-mingw:
	@set -eu; \
	if ! command -v i686-w64-mingw32-gcc >/dev/null 2>&1; then \
	  echo "SKIPPED-mingw: i686-w64-mingw32-gcc not on PATH (data-layout MinGW test skips; tests/test_data_layout.py)"; \
	elif ! i686-w64-mingw32-gcc --version >/dev/null 2>&1; then \
	  echo "SKIPPED-mingw: i686-w64-mingw32-gcc launcher present but broken (data-layout MinGW test skips; tests/test_data_layout.py)"; \
	fi; \
	if ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then \
	  echo "SKIPPED-mingw: x86_64-w64-mingw32-gcc not on PATH (PE64 dispatch test skips; tests/test_native_strict_dispatch.py)"; \
	elif ! x86_64-w64-mingw32-gcc --version >/dev/null 2>&1; then \
	  echo "SKIPPED-mingw: x86_64-w64-mingw32-gcc launcher present but broken (PE64 dispatch test skips; tests/test_native_strict_dispatch.py)"; \
	fi; \
	if ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 || ! command -v x86_64-w64-mingw32-nm >/dev/null 2>&1 || ! command -v x86_64-w64-mingw32-strip >/dev/null 2>&1; then \
	  echo "SKIPPED-mingw: x86_64-w64-mingw32 gcc/nm/strip not all on PATH (MinGW discovery test skips; tests/test_discover.py)"; \
	elif ! x86_64-w64-mingw32-gcc --version >/dev/null 2>&1 || ! x86_64-w64-mingw32-nm --version >/dev/null 2>&1 || ! x86_64-w64-mingw32-strip --version >/dev/null 2>&1; then \
	  echo "SKIPPED-mingw: x86_64-w64-mingw32 gcc/nm/strip launcher present but broken (MinGW discovery test skips; tests/test_discover.py)"; \
	fi

warn-openssl:
	@set -eu; \
	if ! command -v openssl >/dev/null 2>&1; then \
	  echo "SKIPPED-openssl: openssl not on PATH (tests/test_ops.py openssl test skips)"; \
	elif ! openssl version >/dev/null 2>&1; then \
	  echo "SKIPPED-openssl: openssl launcher present but broken (tests/test_ops.py openssl test skips)"; \
	fi

warn-diec:
	@set -eu; \
	if ! command -v diec >/dev/null 2>&1; then \
	  echo "SKIPPED-diec: diec not on PATH (Detect It Easy tests skip; tests/test_toolchain_detect.py)"; \
	elif ! diec --version >/dev/null 2>&1; then \
	  echo "SKIPPED-diec: diec launcher present but broken (Detect It Easy tests skip; tests/test_toolchain_detect.py)"; \
	fi

# The toolchain catalog, vendored MSVC 1.52, Delphi image, and Quantum
# pak_extract cases skip without the sibling recompile-toolchains
# checkout (or its images / decoder). CI clones only resembl, so the CI
# test job names the same skip up front; local full gates name it here
# instead of leaving only the -rs lines. test_pak_extract.py loads the
# decoder from delphi/1.0-win16/source/pak_extract.py there (legacy
# tools/DELPHI10/ is a fallback), so an absent checkout skipped that
# whole file with no gate-level name.
warn-toolchains:
	@set -eu; \
	tc_dir="$${REBREW_TOOLCHAINS_DIR:-../recompile-toolchains}"; \
	tc_dir=$$(eval echo "$$tc_dir"); \
	if [ ! -f "$$tc_dir/sources.json" ]; then \
	  echo "SKIPPED-toolchains: no recompile-toolchains checkout at $$tc_dir (toolchain catalog, vendored Turbo C++ 3.1, Delphi image and Quantum pak_extract tests skip; tests/test_toolchain.py, tests/test_borland31_roundtrip.py, tests/test_delphi16.py, tests/test_pak_extract.py)"; \
	fi

# The notepad analysis-identity case skips without the sibling
# rebrew-test-projects checkout (or when notepad.exe's digest drifts).
# CI clones only resembl, so the CI test job names the same skip up
# front; local full gates name it here instead of leaving only the
# -rs line. Presence alone matches warn-toolchains: the test also
# refuses a wrong digest, and that skip reason stays in -rs.
warn-test-projects:
	@set -eu; \
	np="$${REBREW_TEST_PROJECTS_DIR:-../rebrew-test-projects}/win2k-notepad-rebrew/notepad.exe"; \
	np=$$(eval echo "$$np"); \
	if [ ! -f "$$np" ]; then \
	  echo "SKIPPED-test-projects: no rebrew-test-projects notepad.exe at $$np (notepad analysis-identity test skips; tests/test_analysis_capture_inventory.py)"; \
	fi

# The dashboard JavaScript hook and the HTML lint tests (tests/html_validate.py)
# skip when Biome is absent.
# A broken binary on PATH passes ``command -v`` while the hook's real run
# errors, so probe that it runs, like warn-shellcheck.
warn-biome:
	@set -eu; \
	if ! command -v biome >/dev/null 2>&1; then \
	  echo "SKIPPED-biome: biome not on PATH (dashboard-JS hook and HTML lint tests skipped; CI installs it)"; \
	  echo "CI installs it, so a clean 'make check' here can still fail after push:"; \
	  echo "  make biome    # then eval the line it prints"; \
	elif ! biome --version >/dev/null 2>&1; then \
	  echo "SKIPPED-biome: biome launcher present but broken (dashboard-JS hook and HTML lint tests skipped; CI installs it)"; \
	  echo "CI installs a working biome, so a clean 'make check' here can still fail after push:"; \
	  echo "  make biome    # then eval the line it prints"; \
	fi

# Install the pinned Rust toolchain as CI and verify rustc reports it.
# `make setup` only warns on drift (the pin is advice locally); this
# target makes the pin enforceable on a clean host, mirroring `make biome`.
rust: ensure-bash
	@set -eu; \
	bash tools/ci_install_rust.sh

# Install the same verified Biome binary as CI and print its PATH setup.
biome: ensure-bash warn-curl
	@set -eu; \
	dir=$$(bash tools/ci_install_biome.sh); \
	echo "biome installed; add this to your shell to run the dashboard-JS and HTML gates:"; \
	echo "  export PATH=\"$$dir:\$$PATH\""

# tools/ci_clone_resembl.sh and tools/ci_uv_sync.sh are bash (${var:?}, bash-only options, (( )) loops).
# A minimal host without it would read "bash: not found" as a clone or sync failure.
ensure-bash:
	@set -eu; \
	if ! command -v bash >/dev/null 2>&1; then \
	  echo "ERROR: bash not on PATH (make clone-resembl and make setup run tools/ci_clone_resembl.sh and tools/ci_uv_sync.sh with it)."; \
	  echo "Install it: e.g. apk add bash / apt install bash / dnf install bash"; \
	  echo "Install bash, then run 'make clone-resembl' (verifies the resembl pin) and re-run make setup."; \
	  exit 1; \
	fi

# git clones the sibling resembl pin and reads HEAD in build/release gates;
# without it the failure surfaces inside the clone retry loop or git archive.
ensure-git:
	@set -eu; \
	if ! command -v git >/dev/null 2>&1; then \
	  echo "ERROR: git not on PATH (make clone-resembl clones the sibling resembl pin with it; make build and make pr-check read HEAD)."; \
	  echo "Install it, then re-run: e.g. apt install git / pacman -S git / dnf install git"; \
	  exit 1; \
	fi

# The BinSync tests skipif on git (whole-module in test_binsync_cli.py and
# test_binsync_init.py); without this preflight a green full-suite run
# never names that the files skipped. Warn only, like warn-clang: a
# contributor without git still gets the rest of the suite.
warn-git:
	@set -eu; \
	if ! command -v git >/dev/null 2>&1; then \
	  echo "SKIPPED-git: git not on PATH (BinSync tests skip; tests/test_binsync_cli.py, tests/test_binsync_init.py)"; \
	  echo "Install it before running the full suite: apt install git / pacman -S git / dnf install git"; \
	elif ! git --version >/dev/null 2>&1; then \
	  echo "SKIPPED-git: git launcher present but broken (BinSync tests skip; tests/test_binsync_cli.py, tests/test_binsync_init.py)"; \
	  echo "Install a working git before running the full suite: apt install git / pacman -S git / dnf install git"; \
	fi

# One drift-gate case in tests/test_ci_pins.py skips without jq (CI
# installs it beside gh); without this preflight a green local run
# never names that the case skipped. Warn only, like warn-git.
# A broken binary on PATH passes ``command -v`` while the drift-gate
# case still cannot run jq, so probe that it runs, like warn-git.
warn-jq:
	@set -eu; \
	if ! command -v jq >/dev/null 2>&1; then \
	  echo "SKIPPED-jq: jq not on PATH (toolchain drift-gate test skips; tests/test_ci_pins.py)"; \
	  echo "Install it before running the full suite: apt install jq / pacman -S jq / dnf install jq"; \
	elif ! jq --version >/dev/null 2>&1; then \
	  echo "SKIPPED-jq: jq launcher present but broken (toolchain drift-gate test skips; tests/test_ci_pins.py)"; \
	  echo "Install a working jq before running the full suite: apt install jq / pacman -S jq / dnf install jq"; \
	fi

# The promo video contract and encode-refusal cases in
# tests/test_asset_pipeline.py skip without ffmpeg/ffprobe and no gate
# installs them (promo/encode.sh also needs them), so without this
# preflight a green local run never names that the cases skipped.
# Warn only, like warn-jq. A broken binary on PATH passes ``command -v``
# while the cases still cannot run it, so probe that it runs. One
# binary missing (not the other) must name itself: each case gates on
# the pair, but a lone absent ffmpeg leaves the encode test skipped
# while the probe test still runs.
warn-ffmpeg:
	@set -eu; \
	if ! command -v ffmpeg >/dev/null 2>&1; then \
	  echo "SKIPPED-ffmpeg: ffmpeg not on PATH (promo encode refusal test skips; tests/test_asset_pipeline.py)"; \
	  echo "Install it before running the full suite: apt install ffmpeg / pacman -S ffmpeg / dnf install ffmpeg"; \
	elif ! ffmpeg -version >/dev/null 2>&1; then \
	  echo "SKIPPED-ffmpeg: ffmpeg launcher present but broken (promo encode refusal test skips; tests/test_asset_pipeline.py)"; \
	  echo "Install a working ffmpeg before running the full suite: apt install ffmpeg / pacman -S ffmpeg / dnf install ffmpeg"; \
	fi; \
	if ! command -v ffprobe >/dev/null 2>&1; then \
	  echo "SKIPPED-ffmpeg: ffprobe not on PATH (promo mp4 contract and encode refusal tests skip; tests/test_asset_pipeline.py)"; \
	  echo "Install it before running the full suite: apt install ffmpeg / pacman -S ffmpeg / dnf install ffmpeg"; \
	elif ! ffprobe -version >/dev/null 2>&1; then \
	  echo "SKIPPED-ffmpeg: ffprobe launcher present but broken (promo mp4 contract and encode refusal tests skip; tests/test_asset_pipeline.py)"; \
	  echo "Install a working ffmpeg before running the full suite: apt install ffmpeg / pacman -S ffmpeg / dnf install ffmpeg"; \
	fi

# curl downloads the pinned Biome binary (make biome).
# Warn only: the installer hard-fails naming curl itself; this
# preflight moves the message to the first documented step (doctor/setup).
warn-curl:
	@set -eu; \
	if ! command -v curl >/dev/null 2>&1; then \
	  echo "WARNING: curl not on PATH; 'make biome' downloads the pinned binary with it."; \
	  echo "Install it before that target: e.g. apt install curl / pacman -S curl / dnf install curl"; \
	fi

# Clone sibling resembl pin matching CI and uv.lock into ../resembl.
# Reuses a dest already at RESEMBL_SHA, or links a matching primary-checkout
# sibling on a linked worktree (REUSED-resembl), instead of a second clone.
clone-resembl: ensure-bash ensure-git
	@set -eu; \
	RESEMBL_REF=$(RESEMBL_REF) RESEMBL_SHA=$(RESEMBL_SHA) bash tools/ci_clone_resembl.sh "$(RESEMBL_DIR)"

# Build vendored objconv from an existing upstream checkout at OBJCONV_SHA
# (clone https://github.com/gitGNU/objconv "$(OBJCONV_DIR)" and check out
# the pin first, or pass OBJCONV_DIR=<checkout>). Verifies HEAD so the
# compiled binary is the pinned source, not whatever a fresh clone carries;
# flags mirror the shipped unshare_runner hardening in
# src/rebrew/compiler/unshare.py (PIE, stack protector, RELRO, path maps).
# Both trees are prefix-mapped: OBJCONV_DIR is a sibling checkout outside
# $(CURDIR), so mapping only $(CURDIR) left its absolute path in __FILE__
# strings, and ambient CPATH/LIBRARY_PATH-class variables reached g++
# unscrubbed (every other native recipe unsets them).
build-objconv: ensure-bash ensure-git
	@set -eu; \
	if [ ! -d "$(OBJCONV_DIR)/.git" ] && ! git -C "$(OBJCONV_DIR)" rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
	  echo "ERROR: OBJCONV_DIR=$(OBJCONV_DIR) is not a git checkout; clone https://github.com/gitGNU/objconv there and check out OBJCONV_SHA=$(OBJCONV_SHA)"; \
	  exit 1; \
	fi; \
	head_sha=$$(git -C "$(OBJCONV_DIR)" rev-parse HEAD); \
	if [ "$$head_sha" != "$(OBJCONV_SHA)" ]; then \
	  echo "ERROR: $(OBJCONV_DIR) HEAD '$$head_sha' does not match OBJCONV_SHA=$(OBJCONV_SHA)"; \
	  echo "Check out the pin: git -C $(OBJCONV_DIR) fetch --depth 1 origin $(OBJCONV_SHA) && git -C $(OBJCONV_DIR) checkout $(OBJCONV_SHA)"; \
	  exit 1; \
	fi; \
	if [ ! -f "$(OBJCONV_DIR)/src/objconv.cpp" ]; then \
	  echo "ERROR: $(OBJCONV_DIR)/src/objconv.cpp missing (unexpected objconv layout at OBJCONV_SHA)"; \
	  exit 1; \
	fi; \
	mkdir -p tools/objconv; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	  -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	  -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	  -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	  LC_ALL=C TZ=UTC ZERO_AR_DATE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) BUILD_PATH_PREFIX_MAP=$(CURDIR)=.:$(OBJCONV_DIR)=. CCACHE_DISABLE=1 SCCACHE_DISABLE=1 \
	  g++ -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -fcf-protection -ffile-prefix-map=$(OBJCONV_DIR)=. -ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(OBJCONV_DIR)=. -fdebug-prefix-map=$(CURDIR)=. -fmacro-prefix-map=$(OBJCONV_DIR)=. -fmacro-prefix-map=$(CURDIR)=. -fno-ident -Wdate-time -Wl,--build-id=none "$(OBJCONV_DIR)/src/objconv.cpp" -o tools/objconv/objconv; \
	chmod 0755 tools/objconv/objconv; \
	echo "built tools/objconv/objconv from $(OBJCONV_DIR)@$$head_sha"

# Setup the development environment. Same ambient-env neutralization as
# `build`/`test`: a shadow setuptools on PYTHONPATH or a hook-exported
# GIT_DIR must not change what the locked sync builds (python-flirt compiles
# from source here), and TZ/LC_ALL/HASHSEED stay pinned so a rebuilt helper
# cache matches CI's.
setup: ensure-resembl ensure-bash ensure-git warn-nasm warn-bun warn-patch warn-unshare-build ensure-rust warn-curl warn-uv-version
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		bash tools/ci_uv_sync.sh --locked --group dev --all-extras --group similarity --group m2c $(UV_SYNC_EXTRA)
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		sh -c 'if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE uv run --frozen --offline --managed-python --python $(PYTHON_PIN) --no-default-groups pre-commit install; else echo "SKIPPED-pre-commit-hooks: not a git work tree (downloaded archive/sdist checkout); hooks install skipped, sync above still applies. Run make setup inside a git clone to install them."; fi'

# Add a dependency.  `uv add` is the only way a new one may land: it edits
# pyproject.toml and uv.lock together, and `make setup` / CI sync with
# --locked, which fails outright on a manifest edit the lock does not
# describe.  Editing pyproject.toml by hand is the drift that --locked exists
# to catch, several commands later.  `--bounds major` caps the newest
# admissible version at the next major for 1.x+, and at the next minor for
# 0.x (a 0.x minor may break as a major would; see
# tests/test_package_metadata.py::TestDeclaredDependencies), so the written
# ceiling always satisfies the metadata gate.
#
# The license table is not something uv can fill in: `tools/licenses.py`
# records the string the pinned artifact declares in its own METADATA, and
# tests/test_packaging.py::TestCycloneDxSbom::test_license_table_covers_the_lock_exactly
# lists every distribution missing from the table.  Print that here, at the
# point the author is adding the package, rather than leaving it to the first
# full test run.
ADD_DEP_SPEC ?=
add-dep: warn-uv-version
	@set -eu; \
	if [ -z "$(ADD_DEP_SPEC)" ]; then \
	  echo "usage: make add-dep ADD_DEP_SPEC='<package-spec>'"; \
	  echo "  e.g. make add-dep ADD_DEP_SPEC='rapidfuzz'"; \
	  echo "       make add-dep ADD_DEP_SPEC='--dev pytest-timeout'"; \
	  echo "Wraps 'uv add --bounds major' (next-major cap; next-minor for 0.x),"; \
	  echo "which writes pyproject.toml and uv.lock together."; \
	  exit 2; \
	fi
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv add --bounds major $(ADD_DEP_SPEC)
	@echo ""
	@echo "next: record the new distribution's declared license in tools/licenses.py"
	@echo "      (name==version -> the License-Expression / License / Classifier"
	@echo "      string its own METADATA declares, verbatim), and add a NOTICE"
	@echo "      section when the grant is copyleft or restrictive.  Then:"
	@echo "  make setup && make test"

# `uv run` syncs the default groups, never the optional extras, so a venv made
# by a bare `uv sync` has no angr.  ty then reports a wall of phantom errors
# (unknown SimProcedure, import-not-found, unused-ignore) whose real cause is
# the missing extra.  Name it before the run instead of after.
#
# Scoring uses rapidfuzz from the base install and resembl from the similarity
# group. CI installs both. The similarity tests skip without resembl, and ty
# permits its import to be missing.
#
# `uv run` creates .venv on first use, so the probe cannot go through it on a
# clean clone: `make doctor` is documented as read-only, and a venv it built
# itself would then be a half-synced one the next command has to repair.  A
# missing selected environment is a refusal or warning and is not probed.
# Recipes scrub ambient UV_CACHE_DIR (an empty export breaks `uv build`), then
# set UV_NO_CACHE=1 for these --no-sync probes and day-to-day frozen runs so a
# host whose default ~/.cache/uv is not writable still gets the extras message
# or runs test/gen-*/cycles/layering/types instead of "Could not acquire lock".
ensure-extras: ensure-uv
	@if [ -d "$${UV_PROJECT_ENVIRONMENT:-.venv}" ]; then \
	  env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
	    UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	    uv run --frozen --managed-python --python $(PYTHON_PIN) --no-sync python tools/require_extras.py --context=ty $(RESEMBL_DIR); \
	else \
	  echo "ERROR: no $${UV_PROJECT_ENVIRONMENT:-.venv}, so the 'prove' and 'binsync'"; \
	  echo "extras, 'similarity' and 'm2c' groups cannot be checked."; \
	  echo "Run 'make setup', or 'uv sync --locked --group dev --all-extras --group similarity --group m2c', then re-run."; \
	  exit 1; \
	fi

# Same probe, the whole-suite consequence instead of the type-check one: a venv
# made by a bare `uv sync` (or by `uv run` itself, which syncs the default
# groups and never the optional extras) has neither group, so the prove and
# similarity tests skip and `make test` / `make coverage` report a green suite
# that never exercised the code CI's test job runs.  CI syncs
# --group dev --all-extras --group similarity --group m2c, so refusing here is parity, not strictness.
ensure-test-extras: ensure-uv
	@if [ -d "$${UV_PROJECT_ENVIRONMENT:-.venv}" ]; then \
	  env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
	    UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	    uv run --frozen --managed-python --python $(PYTHON_PIN) --no-sync python tools/require_extras.py --context=test $(RESEMBL_DIR); \
	else \
	  echo "ERROR: no $${UV_PROJECT_ENVIRONMENT:-.venv}, so the 'prove' and 'binsync'"; \
	  echo "extras, 'similarity' and 'm2c' groups cannot be checked."; \
	  echo "Run 'make setup', or 'uv sync --locked --group dev --all-extras --group similarity --group m2c', then re-run."; \
	  exit 1; \
	fi

# Soft counterpart for the single-file loop: a contributor iterating on an
# unrelated file must stay able to run it, exactly as a missing nasm only warns
# there.  The skip reason the affected tests print names the same fix.
warn-test-extras: ensure-uv
	@if [ -d "$${UV_PROJECT_ENVIRONMENT:-.venv}" ]; then \
	  env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
	    UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	    uv run --frozen --managed-python --python $(PYTHON_PIN) --no-sync python tools/require_extras.py --context=test --soft $(RESEMBL_DIR); \
	else \
	  echo "SKIPPED-extras: no $${UV_PROJECT_ENVIRONMENT:-.venv}, so the 'prove' and 'binsync'"; \
	  echo "extras, 'similarity' and 'm2c' groups cannot be checked."; \
	  echo "Run 'make setup', or 'uv sync --locked --group dev --all-extras --group similarity --group m2c', then re-run."; \
	fi

# Whole-environment preflight. Installs nothing and leaves .venv intact.
# Each failed check prints its fix. Required host-tool failures (uv
# missing entirely, bash,
# git, Rust where the sdist builds) exit 1 and block setup. Suite-only
# gaps (nasm/bun/patch/native-runner+userns) and CI-gate tools
# (ensure-local-gates) print CHECK but exit 0 so bootstrap continues —
# setup and test-one only warn on those. Missing ../resembl or venv
# extras alone also exit 0 and name the setup targets; a present-but-
# drifted uv is the same shape (warn-uv-version already names the pin
# and the UV_VERSION=<installed> override, and day-to-day frozen runs
# work on a drifted uv), so it buckets as setup, not host.
# Wall clock: run ensure-uv first (uv-dependent skips need it), fan the
# rest out in parallel, then print in list order. .NOTPARALLEL: pr-check
# only serializes that goal's direct prerequisites; shell jobs inside this
# recipe are fine either way.
doctor:
	@set -u; \
	rc=0; setup_rc=0; suite_rc=0; gates_rc=0; uv_rc=0; resembl_rc=0; extras_rc=0; uv_pin_rc=0; \
	tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	out=$$($(MAKE) --no-print-directory ensure-uv 2>&1); \
	st=$$?; \
	printf '%s' "$$out" > "$$tmpdir/ensure-uv.out"; \
	printf '%s\n' "$$st" > "$$tmpdir/ensure-uv.st"; \
	if [ $$st -ne 0 ]; then uv_rc=1; fi; \
	for check in ensure-uv warn-uv-version ensure-resembl ensure-bash ensure-git warn-git ensure-nasm ensure-bun ensure-unshare-build ensure-patch ensure-rust warn-shellcheck warn-yamllint warn-biome warn-clang warn-cmake warn-ninja warn-objdump warn-clang-format warn-clang-tidy warn-gcc ensure-local-gates ensure-clean-tree warn-curl warn-objconv warn-jq warn-pdbutil warn-kuna warn-mingw warn-openssl warn-diec warn-toolchains warn-test-projects warn-ffmpeg ensure-extras; do \
	  [ "$$check" = ensure-uv ] && continue; \
	  case $$check in \
	    warn-uv-version|ensure-resembl|ensure-extras) \
	      if [ $$uv_rc -ne 0 ]; then \
	        : > "$$tmpdir/$$check.out"; \
	        printf '%s\n' skip-uv > "$$tmpdir/$$check.st"; \
	        continue; \
	      fi ;; \
	  esac; \
	  ( \
	    out=$$($(MAKE) --no-print-directory $$check 2>&1); \
	    st=$$?; \
	    printf '%s' "$$out" > "$$tmpdir/$$check.out"; \
	    printf '%s\n' "$$st" > "$$tmpdir/$$check.st"; \
	  ) & \
	done; \
	wait; \
	for check in ensure-uv warn-uv-version ensure-resembl ensure-bash ensure-git warn-git ensure-nasm ensure-bun ensure-unshare-build ensure-patch ensure-rust warn-shellcheck warn-yamllint warn-biome warn-clang warn-cmake warn-ninja warn-objdump warn-clang-format warn-clang-tidy warn-gcc ensure-local-gates ensure-clean-tree warn-curl warn-objconv warn-jq warn-pdbutil warn-kuna warn-mingw warn-openssl warn-diec warn-toolchains warn-test-projects warn-ffmpeg ensure-extras; do \
	  case $$check in \
	    ensure-uv) label='uv on PATH' ;; \
	    warn-uv-version) label="uv $(UV_VERSION) on PATH (CI pin)" ;; \
	    ensure-resembl) label="sibling resembl at $(RESEMBL_DIR)" ;; \
	    ensure-bash) label='bash on PATH (clone-resembl, setup, smoke-wheel, biome)' ;; \
	    ensure-git) label='git on PATH (clone-resembl, build, pr-check)' ;; \
	    warn-git) label='git on PATH (BinSync tests)' ;; \
	    ensure-nasm) label="nasm $(NASM_VERSION) on PATH (make test; optional for test-one)" ;; \
	    ensure-bun) label="bun $(BUN_VERSION) or node on PATH (CI pin / fallback; dashboard interaction tests; optional for test-one)" ;; \
	    ensure-unshare-build) label='cc, pkg-config, json-c, and unshare userns (native runner / make test)' ;; \
	    ensure-patch) label='GNU patch on PATH (vendor tests / library vendor)' ;; \
	    ensure-rust) label='Rust toolchain (cargo + rustc) on PATH (python-flirt sdist build for make setup; skipped on wheel-qualified hosts)' ;; \
	    warn-shellcheck) label='shellcheck on PATH (pre-commit shell hook)' ;; \
	    warn-yamllint) label='yamllint on PATH (pre-commit YAML and yamllint-config hooks)' ;; \
	    warn-biome) label='biome on PATH (pre-commit dashboard-JS hook, HTML lint tests)' ;; \
	    warn-clang) label='clang on PATH (multi-arch fixture assembly)' ;; \
	    warn-cmake) label='cmake on PATH (generated-toolchain tests)' ;; \
	    warn-ninja) label='ninja on PATH (generated-toolchain Ninja-generator tests)' ;; \
	    warn-objdump) label='objdump/nm/strip on PATH (binutils; objdump parse + stripped-ELF tests)' ;; \
	    warn-clang-format) label='clang-format on PATH (C format check, CI lint job; make check)' ;; \
	    warn-clang-tidy) label='clang-tidy on PATH (C analysis check, CI lint job; make check)' ;; \
	    warn-gcc) label='gcc/cc on PATH (C sanitizer check, CI lint job; make check; host-compiler test skips)' ;; \
	    ensure-local-gates) label='all CI gate tools (clang-format/tidy, gcc, biome, shellcheck, yamllint, cc+pkg-config/json-c; required by make all/pr-check)' ;; \
	    ensure-clean-tree) label='clean tree (make pr-check rebuilds HEAD; uncommitted work uses make all)' ;; \
	    warn-curl) label='curl on PATH (make biome download)' ;; \
	    warn-jq) label='jq on PATH (toolchain drift-gate test)' ;; \
	    warn-objconv) label='objconv on PATH or vendored tools/objconv/objconv (OMF-to-COFF tests)' ;; \
	    warn-pdbutil) label='llvm-pdbutil on PATH (PDB export tests)' ;; \
	    warn-kuna) label='kuna on PATH (Kuna decompiler tests)' ;; \
	    warn-mingw) label='MinGW gcc on PATH (MinGW-dependent tests)' ;; \
	    warn-openssl) label='openssl on PATH (tests/test_ops.py)' ;; \
	    warn-diec) label='diec on PATH (Detect It Easy tests; tests/test_toolchain_detect.py)' ;; \
	    warn-toolchains) label='recompile-toolchains checkout (toolchain catalog, MSVC 1.52, Delphi image, Quantum pak_extract tests)' ;; \
	    warn-test-projects) label='rebrew-test-projects notepad.exe (analysis-identity test; tests/test_analysis_capture_inventory.py)' ;; \
	    warn-ffmpeg) label='ffmpeg/ffprobe on PATH (promo video contract tests; tests/test_asset_pipeline.py)' ;; \
	    ensure-extras) label="venv extras (angr with bundled Claripy, rapidfuzz/resembl, m2c)" ;; \
	  esac; \
	  case $$check in \
	    ensure-resembl|ensure-extras|warn-uv-version) bucket=setup ;; \
	    ensure-nasm|ensure-bun|ensure-patch|ensure-unshare-build) bucket=suite ;; \
	    ensure-local-gates|ensure-clean-tree) bucket=gates ;; \
	    *) bucket=host ;; \
	  esac; \
	  # Without uv, the uv-dependent checks would each repeat the uv error \
	  # instead of what they check, so they print SKIP; they still count in \
	  # rc/setup_rc, so the exit code is unchanged. \
	  st=$$(cat "$$tmpdir/$$check.st" 2>/dev/null || echo 1); \
	  if [ "$$st" = skip-uv ]; then \
	    case $$check in \
	      ensure-resembl) setup_rc=1; resembl_rc=1 ;; \
	      ensure-extras) setup_rc=1; extras_rc=1 ;; \
	      *) rc=1 ;; \
	    esac; \
	    printf 'SKIP  %s (needs uv; re-run make doctor once uv is installed)\n' "$$label"; \
	    continue; \
	  fi; \
	  out=$$(cat "$$tmpdir/$$check.out" 2>/dev/null || true); \
	  if [ -z "$$out" ]; then \
	    printf 'ok    %s\n' "$$label"; \
	  else \
	    printf 'CHECK %s\n' "$$label"; \
	    printf '%s\n' "$$out" | grep -v '^make\[[0-9]*\]: \*\*\*' | sed 's/^/      /'; \
	  fi; \
	  if [ $$st -ne 0 ]; then \
	    case $$bucket in \
	      host) rc=1 ;; \
	      setup) setup_rc=1 ;; \
	      suite) suite_rc=1 ;; \
	      gates) gates_rc=1 ;; \
	    esac; \
	    if [ $$check = ensure-resembl ]; then resembl_rc=1; fi; \
	    if [ $$check = ensure-extras ]; then extras_rc=1; fi; \
	    if [ $$check = warn-uv-version ]; then uv_pin_rc=1; fi; \
	  fi; \
	done; \
	if [ $$rc -ne 0 ]; then \
	  echo 'environment incomplete: fix the failing host-tool CHECK lines above before make setup' >&2; \
	  echo '(CHECK lines that only warn, or suite/gate gaps, do not block setup; see make doctor output above.)' >&2; \
	  exit 1; \
	fi; \
	if [ $$setup_rc -ne 0 ]; then \
	  echo 'host tools ok (or uv present at a non-CI pin): bootstrap steps below'; \
	  echo 'install what setup/suite gaps remain, so this host is ready for them:'; \
	  if [ "$$uv_pin_rc" -ne 0 ]; then \
	    echo "  install uv $(UV_VERSION) exactly, or pass UV_VERSION=<installed> to make setup/build"; \
	  fi; \
	  if [ "$$resembl_rc" -ne 0 ]; then \
	    echo "  make clone-resembl    # sibling resembl at $(RESEMBL_DIR)"; \
	  fi; \
	  if [ "$$extras_rc" -ne 0 ]; then \
	    echo '  make setup            # locked sync (extras + similarity + m2c) + pre-commit hooks'; \
	  fi; \
	  if [ $$suite_rc -ne 0 ] || [ $$gates_rc -ne 0 ]; then \
	    echo 'Note: make test / make coverage / make all still need the suite/gate CHECK lines above.'; \
	  fi; \
	  echo 'Then re-run make doctor, which then reports the host tools alone.'; \
	elif [ $$suite_rc -ne 0 ] || [ $$gates_rc -ne 0 ]; then \
	  echo 'host tools and setup ok; continue with make test-one T=<file-or-node-id> (day-to-day loop).'; \
	  echo 'make test / make coverage / make all still need the suite/gate CHECK lines above.'; \
	else \
	  echo 'environment ready: run make test-one T=<file-or-node-id> (e.g. tests/test_annotation_roundtrip.py); make setup is unnecessary until extras are missing'; \
	fi

# Run tests.  Match CI: a TTY / FORCE_COLOR / GITHUB_ACTIONS makes Rich/typer
# emit ANSI, which splits numbers and option names and breaks assertions on
# help/status text.  The pytest plugin ``pytest_ansi_env`` sets the same
# trio for bare ``uv run --frozen pytest``; export here too so the recipe stays
# self-documenting and covers any non-pytest child processes.  Pin
# SOURCE_DATE_EPOCH to the Makefile-resolved committer timestamp (or 0):
# tests that compile C embed `__DATE__`/`__TIME__` expansions whose bytes
# otherwise depend on the wall clock and the host timezone, so a bare run
# here would cache different objects than CI's pinned run. The CPATH-family
# scrub (CPATH/C_INCLUDE_PATH/…) matches the c-*-check recipes: an ambient
# include or compiler-path variable would otherwise leak into the cc
# subprocesses tests spawn and change the objects they build.
# `make test` leaves out the tests in tests/costly_tests.txt (tests/everyday.py);
# `make test-all`, the pre-push hook, `make coverage` and CI run every test.
# The gen-fixtures + idempotency gates run after the suite so a green
# `make test-all` matches CI's test job (coverage owns the floor there;
# `make coverage` still runs only the suite under slipcover).
# `tests/test_platforms.py` is ignored here (and dropped from the coverage
# shards): `make platforms` / the CI platforms job run it alone on every
# OS, so collecting it in the full suite paid its ~12 s twice per push.
# It stays collected by bare `pytest tests` (the collection audits prove
# it) and runnable via `make test-one T=tests/test_platforms.py`; a
# platform-only failure now surfaces in `make platforms`, not pre-push.
EVERYDAY = --everyday
test: ensure-resembl ensure-nasm ensure-bun ensure-unshare-build ensure-patch warn-biome warn-clang warn-gcc warn-cmake warn-ninja warn-objdump warn-objconv warn-jq warn-pdbutil warn-kuna warn-mingw warn-openssl warn-diec warn-toolchains warn-test-projects warn-git warn-ffmpeg ensure-uv ensure-test-extras
	@echo "SKIPPED-test-platforms: tests/test_platforms.py excluded here (runs under 'make platforms' / CI platforms job only)"
	mkdir -p build/coverage
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONPYCACHEPREFIX=$(CURDIR)/.pytest_cache/pycache PYTHONNOUSERSITE=1 NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) pytest tests/ --ignore=tests/test_platforms.py $(EVERYDAY) -v -rs --tb=short --durations=50 --junitxml=build/coverage/junit-test.xml
	@$(MAKE) --no-print-directory gen-fixtures-check idempotency-check

test-all:
	@$(MAKE) --no-print-directory test EVERYDAY=

# Fast edit-test loop: one file or pytest node id.  Only warns about the host
# deps (nasm, bun, patch, cc/json-c): their tests skip without those binaries,
# so unrelated files still run. `--durations` plus the kept junit record
# per-test times as `make test` does (without them a growing test leaves only
# a log line); $(FLAGS) follows every default, so a FLAGS `--junitxml=` /
# `--durations=` / `--tb=` / `-q` still wins (pytest keeps the last value).
TEST_ONE_JUNITXML ?= build/coverage/junit-test-one.xml
TEST_ONE_NO_PLUGINS = $(if $(filter -n -n% --numprocesses --numprocesses=% --dist --dist=%,$(FLAGS)),,-p no:xdist) $(if $(filter --slipcover --slipcover=%,$(FLAGS)),,-p no:slipcover)
# Refuse empty or option-shaped T before host soft-warns bury the usage error.
ensure-test-one-t:
	@if [ -z "$(T)" ]; then \
	  echo "ERROR: make test-one needs a target (empty T would run the full suite)."; \
	  echo "Usage: make test-one T=tests/test_annotation_roundtrip.py"; \
	  echo "       make test-one T=tests/test_dashboard.py::TestSummaryRequests"; \
	  echo "For the full suite use 'make test'."; \
	  exit 1; \
	fi; \
	case "$(T)" in \
	  -*) \
	    echo "ERROR: make test-one T must be a path or nodeid, not a pytest option."; \
	    echo "Usage: make test-one T=tests/test_annotation_roundtrip.py"; \
	    echo "Pass pytest options with FLAGS=..., e.g. FLAGS=\"-k single_value\"."; \
	    exit 1 ;; \
	esac

# Refuse FLAGS that end with a pytest option needing a value. Bare
# `FLAGS=-k expr` makes make treat `expr` as another goal and leaves
# FLAGS=-k, so pytest dies on "argument -k: expected one argument" with
# no pointer at the quote spelling. Same shape for --tb/--maxfail/etc.
ensure-flags-value:
	@flags_val='$(FLAGS)'; \
	flags_tail=$$(printf '%s\n' "$$flags_val" | awk '{print $$NF}'); \
	case "$$flags_tail" in \
	  -k|-m|-n|--maxfail|--tb|--junitxml|--dist|-p|--basetemp|-o) \
	    echo "ERROR: FLAGS ends with $$flags_tail but has no value (got: $$flags_val)."; \
	    echo "Unquoted FLAGS=-k expr makes make treat 'expr' as another goal, leaving FLAGS=-k."; \
	    echo "Quote the assignment: FLAGS=\"-k single_value\""; \
	    echo "For spaces in -k: FLAGS='-k \"foo or bar\"'"; \
	    exit 1 ;; \
	esac

test-one: ensure-test-one-t ensure-flags-value warn-resembl warn-nasm warn-bun warn-patch warn-unshare-build warn-clang warn-gcc warn-cmake warn-ninja warn-objdump warn-objconv warn-git warn-jq warn-ffmpeg ensure-uv warn-test-extras
	@if [ -z "$(T)" ]; then \
	  echo "ERROR: make test-one needs a target (empty T would run the full suite)."; \
	  echo "Usage: make test-one T=tests/test_annotation_roundtrip.py"; \
	  echo "       make test-one T=tests/test_dashboard.py::TestSummaryRequests"; \
	  echo "For the full suite use 'make test'."; \
	  exit 1; \
	fi; \
	case "$(T)" in \
	  -*) \
	    echo "ERROR: make test-one T must be a path or nodeid, not a pytest option."; \
	    echo "Usage: make test-one T=tests/test_annotation_roundtrip.py"; \
	    echo "Pass pytest options with FLAGS=..., e.g. FLAGS=\"-k single_value\"."; \
	    exit 1 ;; \
	esac; \
	t_items_file=$$(mktemp); \
	T_VAL='$(T)'; \
	case "$$T_VAL" in \
	  *"::"*) printf '%s\n' "$$T_VAL" ;; \
	  *) for t_only in $$T_VAL; do printf '%s\n' "$$t_only"; done ;; \
	esac > "$$t_items_file.input"; \
	while IFS= read -r t_only; do [ -n "$$t_only" ] || continue; \
	  t_path=$$(printf '%s' "$$t_only" | cut -d: -f1); \
	  t_suffix=$$(printf '%s' "$$t_only" | sed 's/^[^:]*:://'); \
	  case "$$t_path" in \
	    -*|*/*|*.py) \
	      if [ ! -e "$$t_path" ] && [ -e "tests/$$t_path" ]; then \
	        t_path="tests/$$t_path"; \
	      fi; \
	      if [ ! -e "$$t_path" ]; then \
	        echo "ERROR: make test-one T='$(T)' does not exist (checked '$$t_path')."; \
	        echo "Usage: make test-one T=tests/test_annotation_roundtrip.py"; \
	        echo "       make test-one T=tests/test_dashboard.py::TestSummaryRequests"; \
	        echo "Find tests with: ls tests/test_*.py, or narrow with FLAGS=\"-k <expr>\"."; \
	        exit 1; \
	      fi; \
	      case "$$t_only" in \
	        *"::"*) \
	          t_head=$$(printf '%s' "$$t_suffix" | cut -d: -f1 | cut -d'[' -f1); \
	          if ! grep -qE "(^|[[:space:]])(class|def)[[:space:]]+$$t_head([[:space:](:]|$$)" "$$t_path" 2>/dev/null; then \
	            echo "ERROR: make test-one T='$$t_only' names '$$t_head', which '$$t_path' does not define."; \
	            echo "Usage: make test-one T=tests/test_annotation_roundtrip.py"; \
	            echo "       make test-one T=tests/test_dashboard.py::TestSummaryRequests"; \
	            echo "Find tests with: grep -n '^def test_\\|^class Test' $$t_path, or FLAGS=\"-k <expr>\"."; \
	            exit 1; \
	          fi; \
	          t_item="$$t_path::$$t_suffix" ;; \
	        *) t_item="$$t_path" ;; \
	      esac; \
	      printf '%s\n' "$$t_item" >> $$t_items_file ;; \
	    *) \
	      if [ ! -e "$$t_only" ] && [ ! -e "$$t_path" ] && [ ! -e "tests/$$t_path" ]; then \
	        echo "ERROR: make test-one T='$(T)' does not exist (checked '$$t_path', 'tests/$$t_path')."; \
	        echo "Usage: make test-one T=tests/test_annotation_roundtrip.py"; \
	        echo "       make test-one T=tests/test_dashboard.py::TestSummaryRequests"; \
	        echo "Find tests with: ls tests/test_*.py, or narrow with FLAGS=\"-k <expr>\"."; \
	        exit 1; \
	      fi; \
	      printf '%s\n' "$$t_only" >> $$t_items_file ;; \
	  esac; \
	done < $$t_items_file.input; \
	set --; \
	while IFS= read -r t_item; do set -- "$$@" "$$t_item"; done < $$t_items_file; \
	rm -f $$t_items_file $$t_items_file.input; \
	mkdir -p build/coverage; \
	set +e; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONPYCACHEPREFIX=$(CURDIR)/.pytest_cache/pycache PYTHONNOUSERSITE=1 NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev pytest "$$@" --durations=20 --junitxml=$(TEST_ONE_JUNITXML) -v -rs --tb=short $(TEST_ONE_NO_PLUGINS) $(FLAGS); \
	pytest_rc=$$?; \
	set -e; \
	flags_val='$(FLAGS)'; \
	if [ $$pytest_rc -eq 5 ]; then \
	  echo "ERROR: make test-one collected no tests (T='$(T)' FLAGS=$$flags_val); the filter named nothing that ran. Re-run with a -k expr matching a test in $(T), or T=<file>::<test>. (junit: $(TEST_ONE_JUNITXML))" >&2; \
	fi; \
	if [ $$pytest_rc -ne 0 ] && [ $$pytest_rc -ne 5 ]; then \
	  case " $$flags_val " in \
	    *" or "*|*" and "*|*" not "*) \
	      echo "HINT: FLAGS=-k expressions with spaces need nested quotes so make keeps one argv, e.g. FLAGS='-k \"foo or bar\"' (bare 'or'/'and'/'not' otherwise become extra pytest paths)." >&2 ;; \
	  esac; \
	fi; \
	exit $$pytest_rc

# Re-run only the failures recorded by the last pytest run (--lf).
# test-one/test share the default cacheprovider, so .pytest_cache/v/cache/
# lastfailed names them; with no failures recorded this refuses instead of
# silently collecting the whole suite. A stale id (renamed/removed test or a
# parametrize id whose size moved) also refuses: pytest --lf falls back to
# the whole suite when none of the cached ids match current collection, and
# nodeids is equally stale, so the recipe re-collects the failing files and
# refuses when none of the cached ids survives. The final run names the
# live ids explicitly (pytest would keep the stale tail: its pruning only
# drops selected ids) and truncates lastfailed first, so a still-failing
# rerun re-records exactly the live ids instead of the stale ones.
# FLAGS follows every default, as in test-one, so a caller's
# --junitxml=/--durations=/--tb=/-q still wins.
test-failed: ensure-flags-value warn-resembl warn-nasm warn-bun warn-patch warn-unshare-build warn-clang warn-gcc warn-cmake warn-ninja warn-objdump warn-objconv warn-git warn-jq warn-ffmpeg ensure-uv warn-test-extras
	@if [ ! -f .pytest_cache/v/cache/lastfailed ]; then \
	  if [ -f .pytest_cache/v/cache/nodeids ]; then \
	    echo "ERROR: make test-failed found no recorded failures (.pytest_cache/v/cache/lastfailed missing)."; \
	    echo "The last pytest run passed (a passing run records no failures); nothing to rerun."; \
	  else \
	    echo "ERROR: make test-failed needs a recorded failure (.pytest_cache/v/cache/lastfailed missing)."; \
	    echo "Run 'make test' or 'make test-one T=<node>' first; test-failed reruns only its failures."; \
	  fi; \
	  exit 1; \
	fi; \
	if ! grep -q '"' .pytest_cache/v/cache/lastfailed; then \
	  echo "ERROR: make test-failed found no recorded failures (lastfailed is empty)."; \
	  echo "The last pytest run passed; nothing to rerun."; \
	  exit 1; \
	fi; \
	lf_ids=$$(sed -n 's/^[[:space:]]*"\([^"]*\)".*/\1/p' .pytest_cache/v/cache/lastfailed); \
	lf_files=$$(printf '%s\n' "$$lf_ids" | cut -d: -f1 | LC_ALL=C sort -u); \
	lf_collect=$$(mktemp); \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONPYCACHEPREFIX=$(CURDIR)/.pytest_cache/pycache PYTHONNOUSERSITE=1 NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev \
		pytest $$lf_files --collect-only -q >$$lf_collect 2>&1 || true; \
	lf_stale=""; lf_live=0; \
	lf_ids_file=$$(mktemp); printf '%s\n' "$$lf_ids" > $$lf_ids_file; lf_items_file=$$(mktemp); : > $$lf_items_file; \
	while IFS= read -r lf_id; do \
	  if grep -Fqx "$$lf_id" $$lf_collect; then lf_live=1; printf '%s\n' "$$lf_id" >> $$lf_items_file; else lf_stale="$$lf_stale $$lf_id"; fi; \
	done < $$lf_ids_file; \
	set --; while IFS= read -r lf_item; do set -- "$$@" "$$lf_item"; done < $$lf_items_file; \
	rm -f $$lf_collect $$lf_ids_file $$lf_items_file; \
	if [ $$lf_live -eq 0 ]; then \
	  echo "ERROR: make test-failed recorded failures no longer exist (stale lastfailed:$${lf_stale})."; \
	  echo "'pytest --lf' would fall back to the whole suite; re-run the failing test first"; \
	  echo "('make test' or 'make test-one T=<node>') to record a fresh failure."; \
	  exit 1; \
	fi; \
	if [ -n "$$lf_stale" ]; then \
	  echo "SKIPPED-stale-failures:$$lf_stale (renamed or removed since the last run; rerunning the live ones)"; \
	fi; \
	mkdir -p build/coverage; \
	printf '{}' > .pytest_cache/v/cache/lastfailed; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONPYCACHEPREFIX=$(CURDIR)/.pytest_cache/pycache PYTHONNOUSERSITE=1 NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev pytest "$$@" --durations=20 --junitxml=$(TEST_ONE_JUNITXML) -v -rs --tb=short $(FLAGS)

# Coverage floor (AGENTS.md: ratchet up, never down).  The floor is passed
# on the command line so it binds the merge step; keep it equal to
# [tool.slipcover] fail_under in pyproject.toml.
# tools/coverage_shards.py runs the shards concurrently, with one serial
# pytest process per shard, and merges the results. Slipcover undercounts
# coverage when pytest uses xdist inside a shard. COVERAGE_TIMINGS_DIR,
# when CI restored the previous run's junit records there, balances the
# shards by those times instead of byte size; unset (local) reads the
# previous run in build/coverage (shard records plus `make test`'s
# junit-test.xml, consumed after reading) and clears the shard ones.
COVERAGE_TIMINGS_DIR ?=
coverage: ensure-resembl ensure-nasm ensure-bun ensure-unshare-build ensure-patch warn-biome warn-clang warn-gcc warn-cmake warn-ninja warn-objdump warn-objconv warn-jq warn-pdbutil warn-kuna warn-mingw warn-openssl warn-diec warn-toolchains warn-test-projects warn-git warn-ffmpeg ensure-uv ensure-test-extras
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONPYCACHEPREFIX=$(CURDIR)/.pytest_cache/pycache PYTHONNOUSERSITE=1 NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) python tools/coverage_shards.py --fail-under $(COV_FLOOR) $(if $(COVERAGE_TIMINGS_DIR),--timings-dir $(COVERAGE_TIMINGS_DIR),)

# Run linting.  The path is `.` (ruff's default, the same scope the
# pre-commit `ruff-check` hook resolves filenames against) rather than an
# explicit src/ tests/ tools/ list: a new top-level Python script would
# otherwise be invisible to the CI gate while the local hook still flagged it.
# Gitignored scratch trees are excluded in [tool.ruff] extend-exclude.
# Depend on `format-check` so the local gate covers both halves of CI
# lint job's first step (ruff check, ruff format check) with one command.
lint: format-check warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev ruff check .
# Apply safe ruff fixes (same scope/flags as `lint`'s check, plus `--fix`),
# then write formatting: `make lint` is `ruff check` + `ruff format --check`,
# so fixing only the check half left format drift failing the next `make lint`.
# Auto-fixable findings like an unsorted `__all__` otherwise need a hand-run
# `ruff check --fix` that `make help` never mentions. Unsafe fixes stay manual:
# re-run `make lint`.
fix: format biome-format warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev ruff check --fix .


# Run formatting.  Same scope as `lint` (`.`): docs/ is excluded in
# pyproject.toml's extend-exclude (its Markdown Python snippets are never
# rewritten, matching the pre-commit ruff-format hook), so a bare
# `ruff format .` and this target check the same files.  Listing `.`
# rather than src/ tests/ tools/ keeps a new top-level script in the gate.
format: warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev ruff format .

# Verify formatting without mutating the source tree. Name make format on
# drift so a clean-tree failure is not a wall of ruff diffs with no fix.
format-check: warn-resembl ensure-uv
	@set -eu; \
	if ! env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev ruff format --check .; then \
	  echo "ERROR: formatting drifted from the locked ruff (pyproject.toml [tool.ruff])."; \
	  echo "Fix with: make format"; \
	  exit 1; \
	fi

# Dashboard-JS gate (biome.json includes). Mirrors the pre-commit
# biome-check hook and `make check`'s inline copy: warns and skips
# without biome (see warn-biome); CI installs the pin so it blocks there.
# biome-format writes; biome-check only reports. `biome` alone installs
# the pinned CLI (see below).
biome-check: warn-biome
	@set -eu; \
	if ! command -v biome >/dev/null 2>&1; then \
	  echo "SKIPPED-biome: not on PATH (dashboard-JS hook skipped; CI's pre-commit job installs it)"; \
	elif ! biome --version >/dev/null 2>&1; then \
	  echo "SKIPPED-biome: biome launcher present but broken (dashboard-JS hook skipped; CI's pre-commit job installs it)"; \
	else \
	  env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	    -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	    -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	    -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	    LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) biome check; \
	fi

biome-format: warn-biome
	@set -eu; \
	if ! command -v biome >/dev/null 2>&1; then \
	  echo "SKIPPED-biome-format: biome not on PATH (run 'make biome' to install the pin)"; \
	elif ! biome --version >/dev/null 2>&1; then \
	  echo "SKIPPED-biome-format: biome launcher present but broken (run 'make biome' to install the pin)"; \
	else \
	  env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	    -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	    -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	    -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	    LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) biome check --write; \
	fi

# Verify every dashboard JS file is biome-clean (same check the
# biome-check pre-commit hook runs: biome.json selects the includes).
# Warns and skips when biome is absent, matching the other native
# gates; CI's pre-commit job installs it so the check is blocking there.
biome-format-check:
	@set -eu; \
	if ! command -v biome >/dev/null 2>&1; then \
	  echo "SKIPPED-biome: biome not on PATH; dashboard-JS check skipped (see warn-biome; CI's pre-commit job installs it)"; \
	elif ! biome --version >/dev/null 2>&1; then \
	  echo "SKIPPED-biome: biome launcher present but broken; dashboard-JS check skipped (see warn-biome; CI's pre-commit job installs it)"; \
	else \
	  env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	    -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	    -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	    -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	    LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) biome check; \
	fi

# Verify every shipped C source is clang-formatted (see .clang-format),
# derived from `find src -name '*.c' | LC_ALL=C sort` like c-unoptimized-check, so a new
# shipped .c enters without a hand-kept list.
# Warns and skips when clang-format is absent, matching the other native
# gates; CI installs it so the check is blocking there.
clang-format-check:
	@set -eu; \
	if command -v clang-format >/dev/null 2>&1; then \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  find src -name '*.c' -print > "$$tmp/c.list"; \
	  set -- $$(LC_ALL=C sort "$$tmp/c.list"); \
	  [ "$$#" -gt 0 ]; \
	  env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	    -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	    -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	    -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	    LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) clang-format --dry-run --Werror "$$@"; \
	else \
	  echo "SKIPPED-clang-format: clang-format not on PATH; C format check skipped (see warn-clang-format; CI installs it)"; \
	fi

# Static analysis for every shipped C source (see .clang-tidy), from the
# same `find src -name '*.c' | LC_ALL=C sort` set.
# Warns and skips when clang-tidy is absent, matching the other native
# gates; CI installs it so the check is blocking there.
clang-tidy-check:
	@set -eu; \
	if command -v clang-tidy >/dev/null 2>&1; then \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  find src -name '*.c' -print > "$$tmp/c.list"; \
	  set -- $$(LC_ALL=C sort "$$tmp/c.list"); \
	  [ "$$#" -gt 0 ]; \
	  for c_src in "$$@"; do \
	    env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	      -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	      -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	      -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	      LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) clang-tidy "$$c_src" -- -std=c11; \
	  done; \
	else \
	  echo "SKIPPED-clang-tidy: clang-tidy not on PATH; C analysis check skipped (see warn-clang-tidy; CI installs it)"; \
	fi

# Compile every shipped C source unoptimized (-O0), from the shipped set
# itself: `find src -name '*.c' | LC_ALL=C sort` (the wheel ships `compiler/*.c`, so a new
# shipped .c enters this gate without a hand-kept list). The shipped
# helper is built -O2 with -D_FORTIFY_SOURCE=2 in compiler/unshare.py
# (fortify needs -O), so an error only -O0 hits — or only a compiler
# crash at -O0 — would otherwise reach the edit loop first.
# -Wshadow/-Wformat=2/-Wpedantic/-Wdouble-promotion/-Wstrict-prototypes/
# -Wold-style-definition/-Wnull-dereference/-Wcast-align/-Wstrict-overflow=5/
# -Wvla/-Wwrite-strings/-Wfloat-equal/-Wredundant-decls/-Wunused-macros/
# -Wmissing-declarations/-Wmissing-prototypes/-Wimplicit-fallthrough/
# -Wunreachable-code/-Waggregate-return/-Wpadded/-Wpacked/-Wnested-externs/
# -Woverlength-strings/-Wdate-time/-Wconversion/-Wsign-conversion/
# -Wstrict-aliasing=2/-Wtautological-compare/-Wtype-limits/-Wsign-compare/
# -Wfloat-conversion/-Wmissing-field-initializers/-Wswitch-enum/
# -Wformat-nonliteral/-Wformat-security/-Wnonnull/-Wsequence-point/
# -Wduplicate-decl-specifier/-Wempty-body/-Wenum-compare/-Winit-self/
# -Wmissing-braces/-Wuninitialized/-Wreturn-local-addr/-Wformat-overflow/
# -Wformat-truncation/-Wswitch/-Wmain/-Wpointer-arith/
# -Wsizeof-pointer-memaccess/-Wshift-negative-value/-Wmisleading-indentation/
# -Woverride-init/-Wunused-parameter/-Wunused-variable/-Wunused-function/
# -Wunused-but-set-variable/-Wunused-but-set-parameter/
# -Wmissing-format-attribute/-Warray-bounds/-Wshift-overflow/
# -Wfree-nonheap-object verified
# clean (gcc and clang cc) on the shipped source (2026-12). Only flags both
# compilers accept without -Werror=unknown-warning-option join: gcc-only
# options would fail a
# clang cc and vice versa.
# Compile to a temp object, never -fsyntax-only (that stops before
# code generation, so an -O0 backend error or crash passes unchecked);
# the temp dir installs nothing and leaves the -O2 output untouched.
# -U_FORTIFY_SOURCE drops the coupled define; distro specs may still
# inject fortify, whose #warning is not -Werror here (no -Werror=cpp).
# Warns and skips without cc/pkg-config/json-c, like the other native
# gates; CI's test job installs them, so the check is blocking there.
# Edit loop (`make c-fast`): compile one shipped C source at -O0 to a
# temp object (same recipe as c-unoptimized-check), link+usage-run it
# when it is the shipped binary, and run one named test
# (T=, default the compiler_exit_125_preserved test). `make c-fast
# C_SRC=src/rebrew/compiler/unshare_runner.c` is the one-file case;
# `make c-fast C_SRC=all` compiles every shipped source (the gate
# form). Installs nothing: the cached -O2 helper and every other
# output stay untouched, and an empty output directory stays empty.
# -O2/-O1 gates stay in `make all`/CI; this loop is the fast -O0
# answer, never a shipped-mode figure.
C_FAST_TEST ?= tests/test_unshare.py
C_FAST_FLAGS ?= -k compiler_exit_125_preserved
C_SRC ?= src/rebrew/compiler/unshare_runner.c
c-fast:
	@set -eu; \
	if [ "$(C_SRC)" = "all" ]; then \
	  $(MAKE) --no-print-directory c-unoptimized-check; \
	elif ! command -v cc >/dev/null 2>&1 || ! command -v pkg-config >/dev/null 2>&1 \
	    || ! pkg-config --exists json-c; then \
	  echo "SKIPPED-c-fast-compile: cc/pkg-config/json-c not available; -O0 compile skipped (see warn-unshare-build; CI installs them)"; \
	else \
	  case "$(C_SRC)" in \
	    src/*.c) ;; \
	    *) echo "ERROR: C_SRC=$(C_SRC) is not a shipped C source (src/*.c); use C_SRC=all for every shipped source" >&2; exit 1 ;; \
	  esac; \
	  [ -f "$(C_SRC)" ] || { echo "ERROR: C_SRC=$(C_SRC) does not exist" >&2; exit 1; }; \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  echo "cc -O0 (unoptimized): $(C_SRC)"; \
	  env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	    -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	    -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	    -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	    LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) BUILD_PATH_PREFIX_MAP=$(CURDIR)=. CCACHE_DISABLE=1 SCCACHE_DISABLE=1 \
	    cc -O0 -ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=. -fmacro-prefix-map=$(CURDIR)=. -fno-ident -fstack-protector-strong -Wall -Wextra -Wshadow -Wformat=2 -Wpedantic -Wdouble-promotion -Wstrict-prototypes -Wold-style-definition -Wnull-dereference -Wcast-align -Wstrict-overflow=5 -Wvla -Wwrite-strings -Wfloat-equal -Wredundant-decls -Wunused-macros -Wmissing-declarations -Wmissing-prototypes -Wimplicit-fallthrough -Wunreachable-code -Waggregate-return -Wpadded -Wpacked -Wnested-externs -Woverlength-strings -Wdate-time -Wconversion -Wsign-conversion -Wstrict-aliasing=2 -Wtautological-compare -Wtype-limits -Wsign-compare -Wfloat-conversion -Wmissing-field-initializers -Wswitch-enum -Wformat-nonliteral -Wformat-security -Wnonnull -Wsequence-point -Wduplicate-decl-specifier -Wempty-body -Wenum-compare -Winit-self -Wmissing-braces -Wuninitialized -Wreturn-local-addr -Wformat-overflow -Wformat-truncation -Wswitch -Wswitch-default -Wbad-function-cast -Wmain -Wpointer-arith -Wsizeof-pointer-memaccess -Wshift-negative-value -Wmissing-format-attribute -Warray-bounds -Wshift-overflow -Wfree-nonheap-object -Wmisleading-indentation -Woverride-init -Wunused-parameter -Wunused-variable -Wunused-function -Wunused-but-set-variable -Wunused-but-set-parameter -Walloca -Wstack-protector -Werror -U_FORTIFY_SOURCE -std=c11 -c \
	    "$(C_SRC)" -o "$$tmp/$$(basename "$(C_SRC)" .c).o" $$(pkg-config --cflags json-c); \
	fi
	@set -eu; \
	if [ "$(C_SRC)" != "src/rebrew/compiler/unshare_runner.c" ] && [ "$(C_SRC)" != "all" ]; then \
	  echo "c-fast: $(C_SRC) is compile-only (not the shipped binary); link+usage smoke skipped"; \
	elif command -v cc >/dev/null 2>&1 && command -v pkg-config >/dev/null 2>&1 \
	    && pkg-config --exists json-c; then \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	    -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	    -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	    -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	    LC_ALL=C TZ=UTC ZERO_AR_DATE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) BUILD_PATH_PREFIX_MAP=$(CURDIR)=. CCACHE_DISABLE=1 SCCACHE_DISABLE=1 \
	    cc -O0 -U_FORTIFY_SOURCE -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -fcf-protection -fno-ident -Wdate-time -Wl,--build-id=none -std=c11 -Wall -Wextra -Werror \
	    -ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=. -fmacro-prefix-map=$(CURDIR)=. \
	    src/rebrew/compiler/unshare_runner.c -o "$$tmp/runner" \
	    $$(pkg-config --cflags --libs json-c); \
	  out=$$("$$tmp/runner" 2>&1) && rc=0 || rc=$$?; \
	  printf '%s\n' "$$out"; \
	  [ "$$rc" -eq 125 ] || { echo "ERROR: -O0 helper usage run exited $$rc, want 125" >&2; exit 1; }; \
	  case "$$out" in *"usage: rebrew-unshare"*) ;; *) echo "ERROR: -O0 helper usage run did not print usage" >&2; exit 1 ;; esac; \
	else \
	  echo "SKIPPED-c-fast-link: cc/pkg-config/json-c not available; -O0 link smoke skipped (see warn-unshare-build; CI installs them)"; \
	fi
	@$(MAKE) --no-print-directory test-one T="$(C_FAST_TEST)" FLAGS="$(C_FAST_FLAGS)"

# Per-source compile cost (tools/c_compile_cost.py, installs nothing):
# each shipped C source and its checked-in baseline copy under
# tools/c-compile-baseline/ (same relative path) compile at -O0 and
# shipped -O2 (fortify + stack protector + PIE + CET, like
# c-optimized-check's object compile) to a temp dir in the same run,
# one untimed compile each, then 5 interleaved rounds; the minimum
# child-rusage CPU of each side decides, and growth past MAX_GROWTH
# (25%) over the copy blocks when a second run shows it too. Timing both sides together on one
# compiler cancels host speed, which a stored figure could not
# (D-engines16-1606). Sources without a copy, copies without a
# source, and a short source×mode row set are refused.
# `C_COMPILE_REFRESH=1` copies the shipped sources into the baseline
# directory (commit it as its own reviewed change); CI only checks.
# C_COMPILE_BASELINE=<dir> checks against another copy directory.
# Warns and skips without gcc/cc, pkg-config and json-c, like the
# other native gates (the tool times gcc, falling back to cc, like the
# shipped helper); C_COMPILE_REQUIRE_VERDICT=1 (CI) turns every skip
# into exit 2.
C_COMPILE_BASELINE ?= tools/c-compile-baseline
C_COMPILE_REFRESH ?=
C_COMPILE_REQUIRE_VERDICT ?=
# Same fail-closed switch for the three shipped-C compile modes: CI's
# lint job passes C_REQUIRE_VERDICT=1 (and `all` sets it), so a runner
# missing cc/gcc/pkg-config/json-c fails instead of skipping green.
C_REQUIRE_VERDICT ?=
c-compile-cost: warn-resembl ensure-uv tools/c-compile-baseline/src/rebrew/compiler/unshare_runner.c
	@set -eu; \
	if { command -v gcc >/dev/null 2>&1 || command -v cc >/dev/null 2>&1; } && command -v pkg-config >/dev/null 2>&1 \
	    && pkg-config --exists json-c; then \
	  unset UV_PYTHON_INSTALL_DIR; \
	  if [ -n "$(C_COMPILE_REFRESH)" ]; then \
	    env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
	      SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	      $(UV_RUN_TOOLS) python tools/c_compile_cost.py --refresh "$(or $(C_COMPILE_BASELINE),tools/c-compile-baseline)"; \
	  elif [ -n "$(C_COMPILE_BASELINE)" ]; then \
	    env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
	      SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	      $(UV_RUN_TOOLS) python tools/c_compile_cost.py --check "$(C_COMPILE_BASELINE)"; \
	  else \
	    echo "SKIPPED-c-compile-cost: no baseline and no refresh requested (set C_COMPILE_REFRESH=1)"; \
	    [ -z "$(C_COMPILE_REQUIRE_VERDICT)" ] || exit 2; \
	  fi; \
	else \
	  echo "SKIPPED-c-compile-cost: gcc/cc, pkg-config and json-c not available (see warn-unshare-build; CI installs them)"; \
	  [ -z "$(C_COMPILE_REQUIRE_VERDICT)" ] || exit 2; \
	fi

c-unoptimized-check:
	@set -eu; \
	if command -v cc >/dev/null 2>&1 && command -v pkg-config >/dev/null 2>&1 \
	    && pkg-config --exists json-c; then \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  find src -name '*.c' -print > "$$tmp/c.list"; \
	  set -- $$(LC_ALL=C sort "$$tmp/c.list"); \
	  [ "$$#" -gt 0 ]; \
	  for c_src in "$$@"; do \
	    echo "cc -O0 (unoptimized): $$c_src"; \
	    env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	      -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	      -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	      -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	      LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) BUILD_PATH_PREFIX_MAP=$(CURDIR)=. CCACHE_DISABLE=1 SCCACHE_DISABLE=1 \
	      cc -O0 -ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=. -fmacro-prefix-map=$(CURDIR)=. -fno-ident -Wall -Wextra -Wshadow -Wformat=2 -Wpedantic -Wdouble-promotion -Wstrict-prototypes -Wold-style-definition -Wnull-dereference -Wcast-align -Wstrict-overflow=5 -Wvla -Wwrite-strings -Wfloat-equal -Wredundant-decls -Wunused-macros -Wmissing-declarations -Wmissing-prototypes -Wimplicit-fallthrough -Wunreachable-code -Waggregate-return -Wpadded -Wpacked -Wnested-externs -Woverlength-strings -Wdate-time -Wconversion -Wsign-conversion -Wstrict-aliasing=2 -Wtautological-compare -Wtype-limits -Wsign-compare -Wfloat-conversion -Wmissing-field-initializers -Wswitch-enum -Wformat-nonliteral -Wformat-security -Wnonnull -Wsequence-point -Wduplicate-decl-specifier -Wempty-body -Wenum-compare -Winit-self -Wmissing-braces -Wuninitialized -Wreturn-local-addr -Wformat-overflow -Wformat-truncation -Wswitch -Wswitch-default -Wbad-function-cast -Wmain -Wpointer-arith -Wsizeof-pointer-memaccess -Wshift-negative-value -Wmissing-format-attribute -Warray-bounds -Wshift-overflow -Wfree-nonheap-object -Wmisleading-indentation -Woverride-init -Wunused-parameter -Wunused-variable -Wunused-function -Wunused-but-set-variable -Wunused-but-set-parameter -Walloca -Wstack-protector -Werror -U_FORTIFY_SOURCE -std=c11 -c \
	      "$$c_src" -o "$$tmp/$$(basename "$$c_src" .c).o" $$(pkg-config --cflags json-c); \
	  done; \
	else \
	  echo "SKIPPED-c-unoptimized: cc/pkg-config/json-c not available; unoptimized C check skipped (see warn-unshare-build; CI installs them)"; [ -z "$(C_REQUIRE_VERDICT)" ] || exit 2; \
	fi

# Compile every shipped C source in its shipped mode (-O2 with fortify,
# in compiler/unshare.py) and link+smoke the one shipped binary, so an
# error only the optimized build hits — a fortify abort, a link or
# hardening-flag failure, a compiler crash at -O2 — fails a gate instead
# of the first unshare-backend build that reaches it. The set is derived
# (`find src -name '*.c' | LC_ALL=C sort`) like c-unoptimized-check, so a
# new shipped .c enters this gate without a hand-kept list; only
# unshare_runner.c links and runs (the shipped binary, in a temp dir:
# this gate installs nothing and leaves any cached helper untouched),
# every other source compiles to an object in that temp dir.
# The linked smoke uses -s (same as compiler/unshare.py): drops the
# symbol table and DWARF, so a crash of this smoke has no file/line and
# a profile of the binary has no function names. That is deliberate for
# the shipped helper (smaller, reproducible cache); c-sanitizer-check
# keeps -g for diagnosis. Object compiles and c-compile-cost omit -s
# (link-only) and omit -g, matching this gate's non-link path.
# c-unoptimized-check compiles at -O0 without fortify and
# c-sanitizer-check links at -O1 with sanitizers, so neither compiles the
# shipped mode; the native unshare tests that would are skipped where
# namespaces are unavailable. Warns and skips without
# cc/pkg-config/json-c, like the other native gates; CI's lint job
# installs them, so the check is blocking there.
c-optimized-check:
	@set -eu; \
	if command -v cc >/dev/null 2>&1 && command -v pkg-config >/dev/null 2>&1 \
	    && pkg-config --exists json-c; then \
	  tmp=$$(mktemp -d); \
	  trap 'rm -rf "$$tmp"' EXIT; \
	  find src -name '*.c' -print > "$$tmp/c.list"; \
	  set -- $$(LC_ALL=C sort "$$tmp/c.list"); \
	  [ "$$#" -gt 0 ]; \
	  for c_src in "$$@"; do \
	    echo "cc -O2 (optimized, shipped flags): $$c_src"; \
	    if [ "$$c_src" = "src/rebrew/compiler/unshare_runner.c" ]; then \
	      env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	        -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	        -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	        -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	        LC_ALL=C TZ=UTC ZERO_AR_DATE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) BUILD_PATH_PREFIX_MAP=$(CURDIR)=. CCACHE_DISABLE=1 SCCACHE_DISABLE=1 \
	        cc -O2 -Wall -Wextra -Wshadow -Wformat=2 -Wpedantic -Wdouble-promotion -Wstrict-prototypes -Wold-style-definition -Wnull-dereference -Wcast-align -Wstrict-overflow=5 -Wvla -Wwrite-strings -Wfloat-equal -Wredundant-decls -Wunused-macros -Wmissing-declarations -Wmissing-prototypes -Wimplicit-fallthrough -Wunreachable-code -Waggregate-return -Wpadded -Wpacked -Wnested-externs -Woverlength-strings -Wconversion -Wsign-conversion -Wstrict-aliasing=2 -Wtautological-compare -Wtype-limits -Wsign-compare -Wfloat-conversion -Wmissing-field-initializers -Wswitch-enum -Wformat-nonliteral -Wformat-security -Wnonnull -Wsequence-point -Wduplicate-decl-specifier -Wempty-body -Wenum-compare -Winit-self -Wmissing-braces -Wuninitialized -Wreturn-local-addr -Wformat-overflow -Wformat-truncation -Wswitch -Wswitch-default -Wbad-function-cast -Wmain -Wpointer-arith -Wsizeof-pointer-memaccess -Wshift-negative-value -Wmissing-format-attribute -Warray-bounds -Wshift-overflow -Wfree-nonheap-object -Wmisleading-indentation -Woverride-init -Wunused-parameter -Wunused-variable -Wunused-function -Wunused-but-set-variable -Wunused-but-set-parameter -Walloca -Wstack-protector -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie \
	        -Wl,-z,relro,-z,now -Wl,-z,noexecstack -fcf-protection \
	        -ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=. -fmacro-prefix-map=$(CURDIR)=. \
	        -fno-ident -Wdate-time -Wl,--build-id=none -s -std=c11 \
	        "$$c_src" -o "$$tmp/runner" \
	        $$(pkg-config --cflags --libs json-c); \
	      out=$$("$$tmp/runner" 2>&1) && rc=0 || rc=$$?; \
	      printf '%s\n' "$$out"; \
	      [ "$$rc" -eq 125 ] || { echo "ERROR: helper usage run exited $$rc, want 125" >&2; exit 1; }; \
	      case "$$out" in *"usage: rebrew-unshare"*) ;; *) echo "ERROR: helper usage run did not print usage" >&2; exit 1 ;; esac; \
	    else \
	      env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	        -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	        -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	        -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	        LC_ALL=C TZ=UTC ZERO_AR_DATE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) BUILD_PATH_PREFIX_MAP=$(CURDIR)=. CCACHE_DISABLE=1 SCCACHE_DISABLE=1 \
	        cc -O2 -Wall -Wextra -Wshadow -Wformat=2 -Wpedantic -Wdouble-promotion -Wstrict-prototypes -Wold-style-definition -Wnull-dereference -Wcast-align -Wstrict-overflow=5 -Wvla -Wwrite-strings -Wfloat-equal -Wredundant-decls -Wunused-macros -Wmissing-declarations -Wmissing-prototypes -Wimplicit-fallthrough -Wunreachable-code -Waggregate-return -Wpadded -Wpacked -Wnested-externs -Woverlength-strings -Wconversion -Wsign-conversion -Wstrict-aliasing=2 -Wtautological-compare -Wtype-limits -Wsign-compare -Wfloat-conversion -Wmissing-field-initializers -Wswitch-enum -Wformat-nonliteral -Wformat-security -Wnonnull -Wsequence-point -Wduplicate-decl-specifier -Wempty-body -Wenum-compare -Winit-self -Wmissing-braces -Wuninitialized -Wreturn-local-addr -Wformat-overflow -Wformat-truncation -Wswitch -Wswitch-default -Wbad-function-cast -Wmain -Wpointer-arith -Wsizeof-pointer-memaccess -Wshift-negative-value -Wmissing-format-attribute -Warray-bounds -Wshift-overflow -Wfree-nonheap-object -Wmisleading-indentation -Woverride-init -Wunused-parameter -Wunused-variable -Wunused-function -Wunused-but-set-variable -Wunused-but-set-parameter -Walloca -Wstack-protector -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection \
	        -ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=. -fmacro-prefix-map=$(CURDIR)=. \
	        -fno-ident -Wdate-time -std=c11 -c \
	        "$$c_src" -o "$$tmp/$$(basename "$$c_src" .c).o" \
	        $$(pkg-config --cflags json-c); \
	    fi; \
	  done; \
	else \
	  echo "SKIPPED-c-optimized: cc/pkg-config/json-c not available; optimized C check skipped (see warn-unshare-build; CI installs them)"; [ -z "$(C_REQUIRE_VERDICT)" ] || exit 2; \
	fi

# Build every shipped C source with ASan/UBSan; link and smoke only the
# shipped namespace helper's argument handling, so a memory error in the
# one shipped C binary is a CI failure rather than a helper crash (a new
# shipped .c enters the compile set via the same `find` derivation as
# c-unoptimized-check, without a hand-kept list). gcc, not cc: a clang
# cc without the sanitizer runtime libraries (libclang_rt.asan) fails the
# link, while gcc ships its runtime with build-essential. The no-argument
# run must print usage and
# exit 125 (main's contract) with no sanitizer report; leak detection is
# off because the usage path exits without freeing and the shipped helper
# runs to exit(125) on its error paths by design. Warns and skips without
# gcc/pkg-config/json-c, like the other native gates; CI installs them.
# The flags mirror the shipped helper in compiler/unshare.py (fortify,
# stack protector, PIE, full RELRO, noexecstack, CET) plus the same
# reproducibility knobs (-fno-ident, -Wdate-time, --build-id=none), so the
# sanitizer run exercises the shipped hardening posture, not a -O1-only
# build next to it; -O1 stays because fortify needs optimization.
c-sanitizer-check:
	@set -eu; \
	if command -v gcc >/dev/null 2>&1 && command -v pkg-config >/dev/null 2>&1 \
	    && pkg-config --exists json-c; then \
	  tmp=$$(mktemp -d); \
	  trap 'rm -rf "$$tmp"' EXIT; \
	  find src -name '*.c' -print > "$$tmp/c.list"; \
	  set -- $$(LC_ALL=C sort "$$tmp/c.list"); \
	  [ "$$#" -gt 0 ]; \
	  for c_src in "$$@"; do \
	    echo "gcc -O1 (sanitizer): $$c_src"; \
	    if [ "$$c_src" = "src/rebrew/compiler/unshare_runner.c" ]; then \
	      env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	        -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	        -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	        -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	        LC_ALL=C TZ=UTC ZERO_AR_DATE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) BUILD_PATH_PREFIX_MAP=$(CURDIR)=. CCACHE_DISABLE=1 SCCACHE_DISABLE=1 \
	        gcc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -std=c11 -Wall -Wextra -Wshadow -Wformat=2 -Wpedantic -Wdouble-promotion -Wstrict-prototypes -Wold-style-definition -Wnull-dereference -Wcast-align -Wstrict-overflow=5 -Wvla -Wwrite-strings -Wfloat-equal -Wredundant-decls -Wunused-macros -Wmissing-declarations -Wmissing-prototypes -Wimplicit-fallthrough -Wunreachable-code -Waggregate-return -Wpadded -Wpacked -Wnested-externs -Woverlength-strings -Wconversion -Wsign-conversion -Wstrict-aliasing=2 -Wtautological-compare -Wtype-limits -Wsign-compare -Wfloat-conversion -Wmissing-field-initializers -Wswitch-enum -Wformat-nonliteral -Wformat-security -Wnonnull -Wsequence-point -Wduplicate-decl-specifier -Wempty-body -Wenum-compare -Winit-self -Wmissing-braces -Wuninitialized -Wreturn-local-addr -Wformat-overflow -Wformat-truncation -Wswitch -Wswitch-default -Wbad-function-cast -Wmain -Wpointer-arith -Wsizeof-pointer-memaccess -Wshift-negative-value -Wmissing-format-attribute -Warray-bounds -Wshift-overflow -Wfree-nonheap-object -Wmisleading-indentation -Woverride-init -Wunused-parameter -Wunused-variable -Wunused-function -Wunused-but-set-variable -Wunused-but-set-parameter -Walloca -Wstack-protector -Werror \
	        -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie \
	        -Wl,-z,relro,-z,now -Wl,-z,noexecstack -fcf-protection \
	        -fno-ident -Wdate-time -Wl,--build-id=none \
	        -ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=. -fmacro-prefix-map=$(CURDIR)=. \
	        "$$c_src" -o "$$tmp/runner" \
	        $$(pkg-config --cflags --libs json-c); \
	      out=$$(ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 "$$tmp/runner" 2>&1) \
	        && rc=0 || rc=$$?; \
	      printf '%s\n' "$$out"; \
	      case "$$out" in *Sanitizer*|*runtime\ error*) echo "ERROR: sanitizer report in helper usage run" >&2; exit 1 ;; esac; \
	      [ "$$rc" -eq 125 ] || { echo "ERROR: helper usage run exited $$rc, want 125" >&2; exit 1; }; \
	      case "$$out" in *"usage: rebrew-unshare"*) ;; *) echo "ERROR: helper usage run did not print usage" >&2; exit 1 ;; esac; \
	    else \
	      env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH \
	        -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH \
	        -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR \
	        -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME \
	        LC_ALL=C TZ=UTC ZERO_AR_DATE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) BUILD_PATH_PREFIX_MAP=$(CURDIR)=. CCACHE_DISABLE=1 SCCACHE_DISABLE=1 \
	        gcc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -std=c11 -Wall -Wextra -Wshadow -Wformat=2 -Wpedantic -Wdouble-promotion -Wstrict-prototypes -Wold-style-definition -Wnull-dereference -Wcast-align -Wstrict-overflow=5 -Wvla -Wwrite-strings -Wfloat-equal -Wredundant-decls -Wunused-macros -Wmissing-declarations -Wmissing-prototypes -Wimplicit-fallthrough -Wunreachable-code -Waggregate-return -Wpadded -Wpacked -Wnested-externs -Woverlength-strings -Wconversion -Wsign-conversion -Wstrict-aliasing=2 -Wtautological-compare -Wtype-limits -Wsign-compare -Wfloat-conversion -Wmissing-field-initializers -Wswitch-enum -Wformat-nonliteral -Wformat-security -Wnonnull -Wsequence-point -Wduplicate-decl-specifier -Wempty-body -Wenum-compare -Winit-self -Wmissing-braces -Wuninitialized -Wreturn-local-addr -Wformat-overflow -Wformat-truncation -Wswitch -Wswitch-default -Wbad-function-cast -Wmain -Wpointer-arith -Wsizeof-pointer-memaccess -Wshift-negative-value -Wmissing-format-attribute -Warray-bounds -Wshift-overflow -Wfree-nonheap-object -Wmisleading-indentation -Woverride-init -Wunused-parameter -Wunused-variable -Wunused-function -Wunused-but-set-variable -Wunused-but-set-parameter -Walloca -Wstack-protector -Werror \
	        -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection \
	        -fno-ident -Wdate-time \
	        -ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=. -fmacro-prefix-map=$(CURDIR)=. -c \
	        "$$c_src" -o "$$tmp/$$(basename "$$c_src" .c).o" \
	        $$(pkg-config --cflags json-c); \
	    fi; \
	  done; \
	else \
	  echo "SKIPPED-c-sanitizer: gcc/pkg-config/json-c not available; sanitizer check skipped (see warn-unshare-build; CI installs them)"; [ -z "$(C_REQUIRE_VERDICT)" ] || exit 2; \
	fi

# Run pre-commit checks on all files.  Match CI workflow env so Rich/typer
# ANSI cannot split option names when GITHUB_ACTIONS/FORCE_COLOR is set.
# The shipped-C compile gates (c-unoptimized/optimized/sanitizer) are not
# prerequisites here: `make all` owns them (the CI lint job runs each once),
# and `make pr-check` runs `all` before `check`, so every gate still runs.
# Keeping them out of `check` stops a `make all && make check` sequence —
# and the CI lint + pre-commit jobs on one push — from compiling the one
# shipped .c three times per mode for the same commit.
# clang-format-check / clang-tidy-check likewise run through the
# clang-config hook on a .clang-format/.clang-tidy edit (and through
# `make all` / the CI lint job otherwise), never as prerequisites here:
# a prerequisite would pay each gate twice on a config edit and judge
# the shipped C on every unrelated edit. The hook likewise runs the
# three compile modes on a shipped C/tool/baseline edit (each
# warns-and-skips without cc/gcc), so a -O2/-O1-only break fails
# locally; `check` itself still prerequisites none of them, so a
# `make all && make check` sequence pays each mode once.
check: warn-shellcheck warn-yamllint warn-biome warn-clang-format warn-clang-tidy warn-gcc warn-resembl ensure-uv
	@set -eu; \
	if [ "$${SKIP:-}" ]; then \
	  echo "SKIPPED-hooks: $$SKIP (from SKIP env; hooks skipped by pre-commit)"; \
	  echo "SKIPPED-check-hooks: $$SKIP (make check adds no gate for skipped hooks; the owning job or 'make all' runs them)"; \
	fi; \
	missing=""; \
	case ",$${SKIP:-}," in *",pytest,"*) ;; *) missing="pytest";; esac; \
	case ",$${SKIP:-}," in *",idempotency-check,"*) ;; *) \
	  if [ "$$missing" ]; then missing="$$missing,idempotency-check"; else missing="idempotency-check"; fi ;; \
	esac; \
	if [ "$$missing" ]; then \
	  echo "SKIPPED-pre-push: $$missing (pre-push hooks not run by 'make check'; run 'make test' to exercise pytest and 'make idempotency-check' to exercise idempotency-check)"; \
	fi; \
	echo "SKIPPED-c-checks: c-unoptimized-check,c-optimized-check,c-sanitizer-check (not run by 'make check'; the clang-config hook runs them on C/tool/baseline edits, and the lint job and 'make all' own them)"; \
	echo "SKIPPED-c-compile-cost: c-compile-cost verdict (not run by 'make check' itself; the clang-config hook runs it on C/tool/baseline edits, and the lint job and 'make all' own the required verdict)"; \
	if ! command -v shellcheck >/dev/null 2>&1; then \
	  echo "SKIPPED-shellcheck: not on PATH (shell hook skipped; CI installs it)"; \
	  echo "SKIPPED-shellcheck-rules: not on PATH (.shellcheckrc re-judgement skipped; CI installs it)"; \
	elif ! shellcheck --version >/dev/null 2>&1; then \
	  echo "SKIPPED-shellcheck: shellcheck launcher present but broken (shell hook skipped; CI installs it)"; \
	  echo "SKIPPED-shellcheck-rules: shellcheck launcher present but broken (.shellcheckrc re-judgement skipped; CI installs it)"; \
	fi; \
	if ! command -v sh >/dev/null 2>&1 && ! command -v bash >/dev/null 2>&1; then \
	  echo "SKIPPED-shell-syntax: no sh/bash on PATH (shell-syntax hook skipped; CI provides both)"; \
	fi; \
	if ! command -v yamllint >/dev/null 2>&1; then \
	  echo "SKIPPED-yaml: not on PATH (YAML hook skipped; CI installs it)"; \
	  echo "SKIPPED-yaml-config: not on PATH (yamllint-config hook skipped; CI installs it)"; \
	elif ! yamllint --version >/dev/null 2>&1; then \
	  echo "SKIPPED-yaml: yamllint launcher present but broken (YAML hook skipped; CI installs it)"; \
	  echo "SKIPPED-yaml-config: yamllint launcher present but broken (yamllint-config hook skipped; CI installs it)"; \
	fi; \
	if ! command -v biome >/dev/null 2>&1; then \
	  echo "SKIPPED-biome: not on PATH (dashboard-JS hook skipped; CI's pre-commit job installs it)"; \
	elif ! biome --version >/dev/null 2>&1; then \
	  echo "SKIPPED-biome: biome launcher present but broken (dashboard-JS hook skipped; CI's pre-commit job installs it)"; \
	fi; \
	case ",$${SKIP:-}," in *",clang-config,"*) ;; *) \
	if ! command -v clang-format >/dev/null 2>&1; then \
	  echo "SKIPPED-clang-format: not on PATH (C format check skipped; CI installs it)"; \
	elif ! clang-format --version >/dev/null 2>&1; then \
	  echo "SKIPPED-clang-format: clang-format launcher present but broken (C format check skipped; CI installs it)"; \
	fi; \
	if ! command -v clang-tidy >/dev/null 2>&1; then \
	  echo "SKIPPED-clang-tidy: not on PATH (C analysis check skipped; CI installs it)"; \
	elif ! clang-tidy --version >/dev/null 2>&1; then \
	  echo "SKIPPED-clang-tidy: clang-tidy launcher present but broken (C analysis check skipped; CI installs it)"; \
	fi ;; \
	esac; \
	if ! command -v unshare >/dev/null 2>&1; then \
	  echo "SKIPPED-unshare: unshare not on PATH (native namespace tests will skip in 'make test'; CI probes it)"; \
	elif ! unshare --user --map-root-user true >/dev/null 2>&1; then \
	  echo "SKIPPED-unshare: unshare --user --map-root-user failed (native namespace tests will skip in 'make test'; CI relaxes AppArmor and probes it)"; \
	fi; \
	case ",$${SKIP:-}," in *",ty,"*) ;; \
	*) \
	  if ! ty_probe=$$($(MAKE) --no-print-directory ensure-resembl ensure-extras 2>&1); then \
	    printf '%s\n' "$$ty_probe" | grep -v '^make\[[0-9]*\]: \*\*\*'; \
	    echo "SKIPPED-ty: sibling resembl / venv extras incomplete (see above; run 'make clone-resembl' + 'make setup', then re-run 'make check' to run ty; CI's pre-commit job skips ty the same way and its lint job runs it)"; \
	    if [ "$${SKIP:-}" ]; then SKIP="$$SKIP,ty"; else SKIP="ty"; fi; \
	    export SKIP; \
	  fi ;; \
	esac; \
	ruff_missing=""; \
	for hook in ruff-check ruff-format ruff-config; do \
	  case ",$${SKIP:-}," in *",$$hook,"*) ;; *) \
	    if [ "$$ruff_missing" ]; then ruff_missing="$$ruff_missing,$$hook"; else ruff_missing="$$hook"; fi ;; \
	  esac; \
	done; \
	if [ -n "$$ruff_missing" ] && ! uv_probe=$$(uv run --frozen --managed-python --python $(PYTHON_PIN) --no-sync --no-default-groups --group dev python tools/ruff_runnable.py 2>&1); then \
	  printf '%s\n' "$$uv_probe"; \
	  echo "SKIPPED-ruff-hooks: $$ruff_missing (ruff not runnable in this venv; run 'make setup', then re-run 'make check' to run ruff; CI's pre-commit job skips ruff the same way and its lint job runs 'make lint')"; \
	  echo "SKIPPED-check-hooks: $$ruff_missing (make check adds no gate for skipped hooks; 'make lint' runs them when the venv can run ruff)"; \
	  for hook in ruff-check ruff-format ruff-config; do \
	    case ",$${SKIP:-}," in *",$$hook,"*) ;; *) \
	      if [ "$${SKIP:-}" ]; then SKIP="$$SKIP,$$hook"; else SKIP="$$hook"; fi ;; \
	    esac; \
	  done; \
	  export SKIP; \
	fi; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 SKIP="$${SKIP:-}" \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev pre-commit run --all-files

# CLI help and schema contract (CI cli-contract job). Same ANSI guards as
# make test so a local TTY / GITHUB_ACTIONS export cannot break the greps.
# `-rs` names every skip reason and `--durations` plus the kept
# junit-clispec.xml record per-test times, as `make test` already does;
# without them a skipped clispec test reads as a full run in the log alone.
# Same pinned POSIX/ambient env as `make test` (see test_test_targets_pin_*):
# the help greps and the clispec bytes must not depend on the caller's
# locale, timezone, hash seed, or PYTHONPATH/GIT_* shadow.
# Wall clock: the three independent `rebrew … --help` probes each pay a
# full `uv run` startup; fan them out, then grep in fixed order so a
# missing flag still names the same command that failed.
cli-contract: warn-resembl ensure-uv
	mkdir -p build/coverage
	@set -eu; \
	export SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1; \
	unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH C_COMPILER_PATH GCC_COMPARE_DEBUG GCC_COMPARE_DEBUG_SECOND CFLAGS CPPFLAGS LDFLAGS CXXFLAGS CC CXX CPP AR LD NM RANLIB PKG_CONFIG_PATH PKG_CONFIG_LIBDIR PKG_CONFIG_SYSROOT_DIR TARGET_CC TARGET_CXX TARGET_AR HOST_CC HOST_CXX HOST_AR CMAKE_ARGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET CARGO_TARGET_DIR CARGO_INCREMENTAL CARGO_PROFILE_RELEASE_OPT_LEVEL CARGO_PROFILE_RELEASE_DEBUG CARGO_PROFILE_RELEASE_LTO CARGO_PROFILE_RELEASE_CODEGEN_UNITS CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS CARGO_PROFILE_RELEASE_PANIC CARGO_PROFILE_RELEASE_INCREMENTAL CARGO_PROFILE_RELEASE_RUSTFLAGS RUSTC RUSTDOC RUSTDOCFLAGS CARGO_HOME RUSTUP_HOME PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONOPTIMIZE GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_PREFIX GIT_CONFIG GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_GRAFT_FILE GIT_IMPLICIT_WORK_TREE GIT_NO_REPLACE_OBJECTS GIT_REPLACE_REF_BASE GIT_SHALLOW_FILE UV_BUILD_CONSTRAINT UV_CACHE_DIR UV_CONFIG_FILE UV_CONSTRAINT UV_DEFAULT_INDEX UV_EXCLUDE_NEWER UV_EXTRA_INDEX_URL UV_FIND_LINKS UV_FORK_STRATEGY UV_INDEX UV_INDEX_STRATEGY UV_INDEX_URL UV_LINK_MODE UV_MANAGED_PYTHON UV_NO_BINARY UV_NO_BINARY_PACKAGE UV_NO_BUILD UV_NO_BUILD_ISOLATION UV_NO_BUILD_PACKAGE UV_NO_CACHE UV_NO_MANAGED_PYTHON UV_NO_SOURCES UV_NO_SOURCES_PACKAGE UV_NO_VERIFY_HASHES UV_PRERELEASE UV_PROJECT UV_PYTHON UV_PYTHON_DOWNLOADS UV_REQUIRE_HASHES UV_RESOLUTION UV_SYSTEM_CERTS UV_WORKING_DIR UV_BREAK_SYSTEM_PACKAGES UV_COMPILE_BYTECODE UV_ENV_FILE UV_EXCLUDE UV_FROZEN UV_INSECURE_HOST UV_ISOLATED UV_KEYRING_PROVIDER UV_LOCKED UV_NO_DEV UV_NO_EDITABLE UV_NO_ENV_FILE UV_NO_GROUP UV_NO_INSTALL_LOCAL UV_NO_INSTALL_PROJECT UV_NO_INSTALL_WORKSPACE UV_NO_PROGRESS UV_NO_PROJECT UV_NO_SYNC UV_OFFLINE UV_OVERRIDE UV_PYTHON_INSTALL_DIR UV_SYSTEM_PYTHON UV_TORCH_BACKEND UV_VENV_CLEAR UV_VENV_SEED UV_DEV UV_NO_DEFAULT_GROUPS UV_PYTHON_PREFERENCE UV_VENV_RELOCATABLE UV_TOOL_DIR; \
	export UV_NO_CACHE=1; \
	tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	( \
	  set +e; \
	  NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 BUILD_PATH_PREFIX_MAP=$(CURDIR)=. \
	    uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups rebrew build round-trip --help \
	    >"$$tmpdir/round-trip.out" 2>"$$tmpdir/round-trip.err"; \
	  echo $$? >"$$tmpdir/round-trip.st"; \
	) & \
	( \
	  set +e; \
	  NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 BUILD_PATH_PREFIX_MAP=$(CURDIR)=. \
	    uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups rebrew verify --help \
	    >"$$tmpdir/verify.out" 2>"$$tmpdir/verify.err"; \
	  echo $$? >"$$tmpdir/verify.st"; \
	) & \
	( \
	  set +e; \
	  NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 BUILD_PATH_PREFIX_MAP=$(CURDIR)=. \
	    uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups rebrew prove --help \
	    >"$$tmpdir/prove.out" 2>"$$tmpdir/prove.err"; \
	  echo $$? >"$$tmpdir/prove.st"; \
	) & \
	wait; \
	st=$$(cat "$$tmpdir/round-trip.st"); \
	if [ "$$st" -ne 0 ]; then cat "$$tmpdir/round-trip.err" >&2; exit "$$st"; fi; \
	grep -- '--strict-catalog' "$$tmpdir/round-trip.out" >/dev/null; \
	st=$$(cat "$$tmpdir/verify.st"); \
	if [ "$$st" -ne 0 ]; then cat "$$tmpdir/verify.err" >&2; exit "$$st"; fi; \
	grep -- '--compare' "$$tmpdir/verify.out" >/dev/null; \
	st=$$(cat "$$tmpdir/prove.st"); \
	if [ "$$st" -ne 0 ]; then cat "$$tmpdir/prove.err" >&2; exit "$$st"; fi; \
	grep 'NEAR_MATCHING' "$$tmpdir/prove.out" >/dev/null; \
	NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 BUILD_PATH_PREFIX_MAP=$(CURDIR)=. \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev pytest -q -rs --tb=short --durations=20 --junitxml=build/coverage/junit-clispec.xml tests/test_clispec.py; \
	echo 'cli-contract OK'

# CI platforms job, spelled as a target so the local command matches the
# after-push one: serial (-p no:xdist) under PYTHONHASHSEED=0, the exact
# invocation ci.yml runs on macOS/Windows. The full suite collects the same
# file under xdist workers, which can hide a serial-only import or
# supervision failure until push. `-rs` names every skip reason (a bare
# count reads as a full run), and `--durations` plus the kept
# junit-platforms.xml record the per-test times instead of discarding them
# with the log, as `make test` already does for the full suite.
platforms: warn-resembl ensure-uv
	mkdir -p build/coverage
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 BUILD_PATH_PREFIX_MAP=$(CURDIR)=. NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev python -m pytest tests/test_platforms.py -v -rP -rs --tb=short --durations=20 --junitxml=build/coverage/junit-platforms.xml -p no:xdist

# Clean build artifacts, distribution packages, and local tool/test caches.
# .sdist-check is the scratch tree sdist-check builds the comparison wheel in;
# a failed run leaves it behind, so clean it like .venv-pkg.  .scratch/rebuild
# is build-repro's second source tree: its EXIT trap removes it on the failure,
# mismatch and happy paths alike, but a SIGKILL or a lost terminal skips the
# trap and leaves a full copy of the tree (and its dist/) behind.
# tools/objconv is the gitignored vendored binary `make build-objconv`
# compiles from the OBJCONV_SHA-pinned sibling checkout: leaving it behind
# made a pin bump followed by `make clean && make test` silently reuse the
# previous converter (the runtime prefers the vendored path) instead of
# skipping OMF parsing or rebuilding at the new pin.
clean:
	rm -rf dist build rebrew.egg-info src/rebrew.egg-info .sdist-check .venv-buildseed .coverage htmlcov .coverage.* .pytest_cache .ruff_cache .mypy_cache .scratch/rebrew-idem .scratch/rebrew-idem-write .scratch/rebuild .scratch/coverage-timings .venv-pkg .hypothesis tools/objconv
	rm -f e.txt err.txt err2.txt err3.txt err4.txt o.txt out.txt out2.txt out3.txt out4.txt stderr.txt
	find src tests tools -type d -name __pycache__ -prune -exec rm -rf {} +

# Build sdist + wheel under a pinned umask/locale/timezone. umask 022 is set
# on the first statement of every recipe shell here, not just ahead of the two
# `uv build` lines: a prefix only covers the command it is attached to, so
# dist/ itself and the block that writes dist/rebrew.buildinfo kept the
# caller's umask, and a builder under umask 002 shipped a 0664 manifest two
# lines above its own umask=022. setuptools still copies checkout modes for
# package files, so normalize_sdist.py rewrites both archives afterwards.
# Drop prior package artifacts so a bumped version cannot leave multiple
# wheels/sdists in dist/ (CI's package job expects exactly one of each), and
# drop build/ + egg-info first: setuptools packs every file left in build/lib
# into the wheel, so residue from an aborted or bare `uv build` would ship.
# After the build, remove setuptools' in-tree egg-info / build/ residue and
# record a buildinfo manifest (project version, toolchain, SOURCE_DATE_EPOCH,
# the sha256 of build-constraints.txt and of uv.lock, the sha256 of both
# artifacts, the source commit and the dirty flag) next to the artifacts so a
# rebuild can be attempted with the same environment knobs.
# uv.lock is recorded because the rest of the shipped set is derived from it
# (`make sbom` inventories it, `make smoke-wheel` installs from it), and the
# two artifact hashes because the manifest travels beside the files it
# describes: without them nothing binds the provenance to those exact bytes.
# They are computed after normalize_sdist.py, which is what produces them.
# An uncommitted change warns rather than fails: the artifacts are still
# valid, but they do not correspond to source-commit, and `make build-repro`
# compares against HEAD, so the next gate would fail on this tree.
# The recipe below refuses to record a version dist/ does not actually carry:
# a stale build cache would otherwise ship rebrew-<old>-*.whl beside a
# manifest naming the new one, and every dist/ consumer finds files by name.
# Toolchain lines record versions, never host paths (the manifest ships);
# BUILD_PATH_PREFIX_MAP alike: the build env carries $(CURDIR), the recorded
# line is the placeholder, so buildinfo does not leak the build-host path (it
# makes build-repro's manifest compare fail at any second path).
# The build backend is hash-verified against build-constraints.txt, whose
# setuptools version must equal the pyproject.toml [build-system] pin.
# setuptools= is parsed from pyproject.toml [build-system] (never hardcoded —
# a stale pin next to requires = ["setuptools==…"] would lie in the manifest).
# Two `uv build` calls, not the default one: bare `uv build` builds the wheel
# *from the sdist it just made*, so the shipped wheel and `make sdist-check`'s
# wheel share an input and a MANIFEST.in prune that dropped a runtime file
# removed it from both, leaving that gate green on a wheel missing the file it
# exists to catch.  Building the wheel from the source tree makes the
# two member lists independent, and sdist-check can fail again.
# The manifest is written to a sibling temp file and moved into place.  It is
# the file target `sdist-check` and `build-repro` depend on. Publish it only
# after a complete write so a failed build cannot leave a truncated manifest
# that Make considers up to date.  The values that shell out
# (`uv --version`, the managed interpreter) are captured in assignments rather
# than inside an `echo` argument, where a failing command substitution only
# blanks the line and the manifest ships a hole.
# The seed below populates uv's default cache with the hash-pinned
# build backend (same two-step install as the package job in ci.yml):
# without it `make build` on a cold cache fails offline with no
# interpreter/backend. It installs once into a throwaway venv that
# is removed right after; warm caches reinstall offline.
build: warn-uv-version
	@set -eu; umask 022 && mkdir -p dist; rm -f dist/*.whl dist/*.tar.gz dist/*.buildinfo dist/*.cdx.json; rm -rf build .venv-buildseed rebrew.egg-info src/rebrew.egg-info
	@umask 022; set -eu; \
	st=$$(sed -n 's/^requires = \["setuptools==\([0-9.][0-9.]*\)"\]/\1/p' pyproject.toml | head -n 1); \
	if [ -z "$$st" ] || ! grep -q "^setuptools==$$st " build-constraints.txt; then \
	  echo "ERROR: pyproject.toml [build-system] setuptools pin '$$st' missing or not in build-constraints.txt"; \
	  exit 1; \
	fi; \
	for v in CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH C_COMPILER_PATH GCC_COMPARE_DEBUG GCC_COMPARE_DEBUG_SECOND CFLAGS CPPFLAGS LDFLAGS CXXFLAGS CC CXX CPP AR LD NM RANLIB PKG_CONFIG_PATH PKG_CONFIG_LIBDIR PKG_CONFIG_SYSROOT_DIR TARGET_CC TARGET_CXX TARGET_AR HOST_CC HOST_CXX HOST_AR CMAKE_ARGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET CARGO_TARGET_DIR CARGO_INCREMENTAL CARGO_PROFILE_RELEASE_OPT_LEVEL CARGO_PROFILE_RELEASE_DEBUG CARGO_PROFILE_RELEASE_LTO CARGO_PROFILE_RELEASE_CODEGEN_UNITS CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS CARGO_PROFILE_RELEASE_PANIC CARGO_PROFILE_RELEASE_INCREMENTAL CARGO_PROFILE_RELEASE_RUSTFLAGS RUSTC RUSTDOC RUSTDOCFLAGS CARGO_HOME RUSTUP_HOME PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONOPTIMIZE GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_PREFIX GIT_CONFIG GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_GRAFT_FILE GIT_IMPLICIT_WORK_TREE GIT_NO_REPLACE_OBJECTS GIT_REPLACE_REF_BASE GIT_SHALLOW_FILE UV_BUILD_CONSTRAINT UV_CACHE_DIR UV_CONFIG_FILE UV_CONSTRAINT UV_DEFAULT_INDEX UV_EXCLUDE_NEWER UV_EXTRA_INDEX_URL UV_FIND_LINKS UV_FORK_STRATEGY UV_INDEX UV_INDEX_STRATEGY UV_INDEX_URL UV_LINK_MODE UV_MANAGED_PYTHON UV_NO_BINARY UV_NO_BINARY_PACKAGE UV_NO_BUILD UV_NO_BUILD_ISOLATION UV_NO_BUILD_PACKAGE UV_NO_CACHE UV_NO_MANAGED_PYTHON UV_NO_SOURCES UV_NO_SOURCES_PACKAGE UV_NO_VERIFY_HASHES UV_PRERELEASE UV_PROJECT UV_PYTHON UV_PYTHON_DOWNLOADS UV_REQUIRE_HASHES UV_RESOLUTION UV_SYSTEM_CERTS UV_WORKING_DIR UV_BREAK_SYSTEM_PACKAGES UV_COMPILE_BYTECODE UV_ENV_FILE UV_EXCLUDE UV_FROZEN UV_INSECURE_HOST UV_ISOLATED UV_KEYRING_PROVIDER UV_LOCKED UV_NO_DEV UV_NO_EDITABLE UV_NO_ENV_FILE UV_NO_GROUP UV_NO_INSTALL_LOCAL UV_NO_INSTALL_PROJECT UV_NO_INSTALL_WORKSPACE UV_NO_PROGRESS UV_NO_PROJECT UV_NO_SYNC UV_OFFLINE UV_OVERRIDE UV_PYTHON_INSTALL_DIR UV_SYSTEM_PYTHON UV_TORCH_BACKEND UV_VENV_CLEAR UV_VENV_SEED UV_DEV UV_NO_DEFAULT_GROUPS UV_PYTHON_PREFERENCE UV_VENV_RELOCATABLE UV_TOOL_DIR; do unset "$$v"; done; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		BUILD_PATH_PREFIX_MAP=$(CURDIR)=. SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		sh -c 'uv venv --managed-python --python $(PYTHON_PIN) --clear .venv-buildseed && uv pip install --python .venv-buildseed/bin/python --default-index https://pypi.org/simple --require-hashes -r build-constraints.txt && uv pip install --offline --reinstall --python .venv-buildseed/bin/python --default-index https://pypi.org/simple --require-hashes -r build-constraints.txt'; \
	rm -rf .venv-buildseed; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		BUILD_PATH_PREFIX_MAP=$(CURDIR)=. SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv build --sdist --managed-python --python $(PYTHON_PIN) --offline --no-sources --no-create-gitignore --out-dir dist --build-constraints build-constraints.txt --require-hashes
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		BUILD_PATH_PREFIX_MAP=$(CURDIR)=. SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv build --wheel --managed-python --python $(PYTHON_PIN) --offline --no-sources --no-create-gitignore --out-dir dist --build-constraints build-constraints.txt --require-hashes
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		BUILD_PATH_PREFIX_MAP=$(CURDIR)=. SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 $(UV_RUN_TOOLS) python tools/normalize_sdist.py dist/*.tar.gz dist/*.whl
	umask 022 && env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR BUILD_PATH_PREFIX_MAP=$(CURDIR)=. SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 $(UV_RUN_TOOLS) python tools/generate_sbom.py -o dist/rebrew.cdx.json
	@rm -rf build rebrew.egg-info src/rebrew.egg-info
	@umask 022; set -eu; \
	for v in CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH C_COMPILER_PATH GCC_COMPARE_DEBUG GCC_COMPARE_DEBUG_SECOND CFLAGS CPPFLAGS LDFLAGS CXXFLAGS CC CXX CPP AR LD NM RANLIB PKG_CONFIG_PATH PKG_CONFIG_LIBDIR PKG_CONFIG_SYSROOT_DIR TARGET_CC TARGET_CXX TARGET_AR HOST_CC HOST_CXX HOST_AR CMAKE_ARGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET CARGO_TARGET_DIR CARGO_INCREMENTAL CARGO_PROFILE_RELEASE_OPT_LEVEL CARGO_PROFILE_RELEASE_DEBUG CARGO_PROFILE_RELEASE_LTO CARGO_PROFILE_RELEASE_CODEGEN_UNITS CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS CARGO_PROFILE_RELEASE_PANIC CARGO_PROFILE_RELEASE_INCREMENTAL CARGO_PROFILE_RELEASE_RUSTFLAGS RUSTC RUSTDOC RUSTDOCFLAGS CARGO_HOME RUSTUP_HOME PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONOPTIMIZE GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_PREFIX GIT_CONFIG GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_GRAFT_FILE GIT_IMPLICIT_WORK_TREE GIT_NO_REPLACE_OBJECTS GIT_REPLACE_REF_BASE GIT_SHALLOW_FILE UV_BUILD_CONSTRAINT UV_CACHE_DIR UV_CONFIG_FILE UV_CONSTRAINT UV_DEFAULT_INDEX UV_EXCLUDE_NEWER UV_EXTRA_INDEX_URL UV_FIND_LINKS UV_FORK_STRATEGY UV_INDEX UV_INDEX_STRATEGY UV_INDEX_URL UV_LINK_MODE UV_MANAGED_PYTHON UV_NO_BINARY UV_NO_BINARY_PACKAGE UV_NO_BUILD UV_NO_BUILD_ISOLATION UV_NO_BUILD_PACKAGE UV_NO_CACHE UV_NO_MANAGED_PYTHON UV_NO_SOURCES UV_NO_SOURCES_PACKAGE UV_NO_VERIFY_HASHES UV_PRERELEASE UV_PROJECT UV_PYTHON UV_PYTHON_DOWNLOADS UV_REQUIRE_HASHES UV_RESOLUTION UV_SYSTEM_CERTS UV_WORKING_DIR UV_BREAK_SYSTEM_PACKAGES UV_COMPILE_BYTECODE UV_ENV_FILE UV_EXCLUDE UV_FROZEN UV_INSECURE_HOST UV_ISOLATED UV_KEYRING_PROVIDER UV_LOCKED UV_NO_DEV UV_NO_EDITABLE UV_NO_ENV_FILE UV_NO_GROUP UV_NO_INSTALL_LOCAL UV_NO_INSTALL_PROJECT UV_NO_INSTALL_WORKSPACE UV_NO_PROGRESS UV_NO_PROJECT UV_NO_SYNC UV_OFFLINE UV_OVERRIDE UV_PYTHON_INSTALL_DIR UV_SYSTEM_PYTHON UV_TORCH_BACKEND UV_VENV_CLEAR UV_VENV_SEED UV_DEV UV_NO_DEFAULT_GROUPS UV_PYTHON_PREFERENCE UV_VENV_RELOCATABLE UV_TOOL_DIR; do unset "$$v"; done; \
	st=$$(sed -n 's/^requires = \["setuptools==\([0-9.][0-9.]*\)"\]/\1/p' pyproject.toml | head -n 1); \
	[ -n "$$st" ] || { echo "ERROR: no setuptools pin in pyproject.toml [build-system] requires"; exit 1; }; \
	ver=$$(sed -n 's/^__version__ = "\([^"]*\)".*/\1/p' src/rebrew/__init__.py | head -n 1); \
	[ -n "$$ver" ] || { echo "ERROR: no __version__ in src/rebrew/__init__.py"; exit 1; }; \
	set -- dist/rebrew-$$ver-*.whl; \
	[ -f "$$1" ] || { echo "ERROR: no dist/rebrew-$$ver-*.whl in dist/ (found: $$(ls -1 dist))"; exit 1; }; \
	[ -f "dist/rebrew-$$ver.tar.gz" ] || { echo "ERROR: no dist/rebrew-$$ver.tar.gz in dist/ (found: $$(ls -1 dist))"; exit 1; }; \
	if command -v sha256sum >/dev/null 2>&1; then \
	  sha() { sha256sum "$$1" | cut -d' ' -f1; }; \
	elif command -v shasum >/dev/null 2>&1; then \
	  sha() { shasum -a 256 "$$1" | cut -d' ' -f1; }; \
	else \
	  echo "ERROR: no sha256sum or shasum on PATH (cannot record the build provenance)"; exit 1; \
	fi; \
	bsum=$$(sha build-constraints.txt); \
	lksum=$$(sha uv.lock); \
	wheelsum=$$(sha "$$1"); \
	sdistsum=$$(sha "dist/rebrew-$$ver.tar.gz"); \
	[ -f dist/rebrew.cdx.json ] || { echo "ERROR: no dist/rebrew.cdx.json in dist/ (found: $$(ls -1 dist))"; exit 1; }; \
	sbomsum=$$(sha dist/rebrew.cdx.json); \
	dirty=$$(if git rev-parse --git-dir >/dev/null 2>&1; then \
	  if [ -n "$$(git status --porcelain)" ]; then echo yes; else echo no; fi; \
	  else echo n/a; fi); \
	if [ "$$dirty" = yes ]; then \
	  echo "WARNING: uncommitted changes; dist/ does not match source-commit=$$(git rev-parse HEAD) and 'make build-repro' rebuilds from HEAD." >&2; \
	fi; \
	tmpinfo=dist/.rebrew.buildinfo.tmp; \
	trap 'rm -f "$$tmpinfo"' EXIT; \
	uv_ver=$$(uv --version); \
	py_ver=$$("$$(uv python find --managed-python --offline $(PYTHON_PIN))" --version); \
	zlib_ver=$$("$$(uv python find --managed-python --offline $(PYTHON_PIN))" -c 'import zlib; print(zlib.ZLIB_VERSION)'); \
	rust_ver=$$(rustc --version 2>/dev/null | head -n 1 || echo n/a); [ -n "$$rust_ver" ] || rust_ver=n/a; \
	cargo_ver=$$(cargo --version 2>/dev/null | head -n 1 || echo n/a); [ -n "$$cargo_ver" ] || cargo_ver=n/a; \
	rustup_ver=$$(rustup --version 2>/dev/null | head -n 1 || echo n/a); [ -n "$$rustup_ver" ] || rustup_ver=n/a; \
	maturin_ver=$$(maturin --version 2>/dev/null | head -n 1 || echo n/a); [ -n "$$maturin_ver" ] || maturin_ver=n/a; \
	{ \
	  echo "name=rebrew"; \
	  echo "version=$$ver"; \
	  echo "SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH)"; \
	  echo "umask=022"; \
	  echo "TZ=UTC"; \
	  echo "LC_ALL=C"; \
	  echo "PYTHONHASHSEED=0"; \
	  echo "PYTHONDONTWRITEBYTECODE=1"; \
	  echo "PYTHONNOUSERSITE=1"; \
	  echo "BUILD_PATH_PREFIX_MAP=<build-dir>=."; \
	  echo "RUSTFLAGS=--remap-path-prefix=<build-dir>=."; \
	  echo "UV_NO_CONFIG=1"; \
	  echo "ZERO_AR_DATE=1"; \
	  echo "ambient-env=neutralized (env -u PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONOPTIMIZE GIT_*)"; \
	  echo "uv=$$uv_ver"; \
	  echo "uv-version=$(UV_VERSION)"; \
	  echo "python=$$py_ver"; \
	  echo "python-version=$(PYTHON_PIN)"; \
	  echo "python-zlib=$$zlib_ver"; \
	  echo "python-managed=true"; \
	  echo "setuptools=$$st"; \
	  echo "rustc=$$rust_ver"; \
	  echo "rust-version=$(RUST_VERSION)"; \
	  echo "cargo=$$cargo_ver"; \
	  echo "rustup=$$rustup_ver"; \
	  echo "maturin=$$maturin_ver"; \
	  echo "maturin-version=$(MATURIN_VERSION)"; \
	  echo "build-constraints-sha256=$$bsum"; \
	  echo "uv-lock-sha256=$$lksum"; \
	  echo "wheel-sha256=$$wheelsum"; \
	  echo "sdist-sha256=$$sdistsum"; \
	  echo "sbom-sha256=$$sbomsum"; \
	  echo "source-commit=$$(git rev-parse HEAD 2>/dev/null || echo n/a)"; \
	  echo "source-dirty=$$dirty"; \
	} > "$$tmpinfo"; \
	mv -f "$$tmpinfo" dist/rebrew.buildinfo

# Prove the wheel, the sdist, the SBOM and dist/rebrew.buildinfo are
# byte-reproducible from a second source tree: a `git archive HEAD` copy under
# .scratch/, extracted with umask 077 (git stores only the executable bit, so
# every file mode differs) and built under a different timezone and locale.
# Both the path and the environment knobs are what the shipped files must not
# encode.
#
# The CycloneDX BOM is in the comparison because it ships: the package job
# uploads it beside the wheel and sdist, so a consumer that re-runs `make sbom`
# and diffs would otherwise be the first to find it had drifted.  It is derived
# from uv.lock and tools/licenses.py rather than from the archive bytes, so it
# needs no normalizer and no second knob set, but it did need the loop to name
# it.  `make sbom` runs in both trees here: the phony target regenerates the
# main tree's BOM with the same bytes `build` already recorded an
# `sbom-sha256` for (a later CI step rewrites those same bytes), so this
# leaves dist/ no less complete than it found it.
#
# This check compares against a `git archive HEAD` copy. Commit first, as
# CI does. A dirty checkout would compare two different source trees.
# `make build` warns about this, while `build-repro` refuses it.
#
# A build failure or a hash mismatch exits non-zero and ends the recipe, so a
# trailing `rm -rf` never runs and the extracted copy would outlive it; the
# EXIT trap covers the failure, the mismatch, and the happy path alike.
#
# The archive is written to a file and extracted, not piped: `set -e` in a
# POSIX shell only sees the last command of a pipeline, so `git archive | tar`
# reports success when git dies halfway, tar extracts the partial tree, and
# the hash diff then blames the build for a repository problem.  The scratch
# archive is a sibling of the tree, never inside it, so the second build never
# sees a file the first checkout does not have.
#
# dist/rebrew.buildinfo is in the comparison for the same reason, and it is the
# one shipped file whose bytes are not the source tree: it carries the toolchain
# versions, the environment knobs, and the artifact digests, all of them written
# by the `build` recipe itself.  A `build` edit that dropped a line from it (the
# TZ=UTC pin, the setuptools version, a digest) leaves both archive hashes equal
# and shipped a provenance record that no other gate here would notice.  Two
# lines are excluded from the diff: the copy is a `git archive` extraction with
# no .git of its own, so it records `n/a` where the checkout records the commit
# and the dirty flag, and every other line is expected to match exactly.  The
# verdict is the shell's own string comparison, so a host without cmp(1) still
# gets one. Like the diffoscope output below, the unified diff is diagnostic:
# `diff` exits 1 on "differences found", so its status is discarded and its
# absence reported separately rather than turned into the verdict.
#
# A mismatch names the differing members: two hashes say that the artifact
# drifted, not what in it, and the usual causes (a timestamp, an ordering, a
# path) are one diffoscope run from the cause.  diffoscope is optional and
# only consulted on the failure path, so the passing build keeps no new
# dependency.
#
# The CI package job runs this target; do not re-inline the recipe there.
build-repro: dist/rebrew.buildinfo
	@set -eu; \
	unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_PREFIX GIT_CONFIG GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_GRAFT_FILE GIT_IMPLICIT_WORK_TREE GIT_NO_REPLACE_OBJECTS GIT_REPLACE_REF_BASE GIT_SHALLOW_FILE; \
	repro="$(BUILD_REPRO_DIR)"; \
	if git rev-parse --git-dir >/dev/null 2>&1 && [ -n "$$(git status --porcelain)" ]; then \
	  echo "ERROR: build-repro rebuilds HEAD, so an uncommitted tree cannot be compared." >&2; \
	  echo "dist/ would carry your edits and $(BUILD_REPRO_DIR) the commit: the hash diff" >&2; \
	  echo "then reports a reproducibility failure that says nothing about the build." >&2; \
	  echo "Commit first (CI runs this on the pushed commit), or stash and re-run." >&2; \
	  git status --porcelain >&2; \
	  exit 1; \
	fi; \
	trap 'rm -rf -- "$$repro"; rm -f -- "$$archive"' EXIT; \
	archive="$$repro.tar"; \
	umask 077; \
	rm -rf "$$repro"; \
	rm -f "$$archive"; \
	mkdir -p "$$repro"; \
	git archive --worktree-attributes --format=tar --output="$$archive" HEAD; \
	tar --no-same-owner --no-same-permissions -x -C "$$repro" -f "$$archive"; \
	rm -f "$$archive"; \
	SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=Asia/Tokyo LC_ALL=C.UTF-8 PYTHONHASHSEED=0 \
		$(MAKE) -C "$$repro" build sbom; \
	$(MAKE) sbom; \
	if command -v sha256sum >/dev/null 2>&1; then \
	  sha() { sha256sum "$$1" | cut -d' ' -f1; }; \
	elif command -v shasum >/dev/null 2>&1; then \
	  sha() { shasum -a 256 "$$1" | cut -d' ' -f1; }; \
	else \
	  echo "ERROR: no sha256sum or shasum on PATH (cannot compare the two builds)" >&2; exit 1; \
	fi; \
	for ext in whl tar.gz cdx.json; do \
		first=$$(sha dist/*.$$ext); \
		second=$$(sha "$$repro"/dist/*.$$ext); \
		if [ "$$first" != "$$second" ]; then \
			echo "ERROR: .$$ext is not reproducible (dist/=$$first $(BUILD_REPRO_DIR)/dist/=$$second)" >&2; \
			if command -v diffoscope >/dev/null 2>&1; then \
			  for f in dist/*.$$ext; do \
			    diffoscope "$$f" "$(BUILD_REPRO_DIR)/$$f" >&2 || true; \
			  done; \
			else \
			  echo "hint: install diffoscope to name the differing members" >&2; \
			fi; \
			exit 1; \
		fi; \
		echo ".$$ext reproducible: $$first"; \
	done; \
	filter_manifest() { sed -e '/^source-commit=/d' -e '/^source-dirty=/d' "$$1"; }; \
	first=$$(filter_manifest dist/rebrew.buildinfo); \
	second=$$(filter_manifest "$$repro"/dist/rebrew.buildinfo); \
	if [ "$$first" != "$$second" ]; then \
		echo "ERROR: dist/rebrew.buildinfo is not reproducible" >&2; \
		filter_manifest dist/rebrew.buildinfo > "$$repro/buildinfo.first"; \
		filter_manifest "$$repro"/dist/rebrew.buildinfo > "$$repro/buildinfo.second"; \
		if command -v diff >/dev/null 2>&1; then \
		  diff -u "$$repro/buildinfo.first" "$$repro/buildinfo.second" >&2 || true; \
		else \
		  echo "hint: install diffutils to name the differing line" >&2; \
		fi; \
		exit 1; \
	fi; \
	echo ".buildinfo reproducible"

# Check the wheel, sdist, build-constraints.txt and uv.lock SHA-256 digests
# against dist/rebrew.buildinfo. Check SOURCE_DATE_EPOCH and require the
# setuptools line. Both CI packaging and `pr-check` run this gate.
#
# `require-dist` checks the existing artifacts. The release flow unpacks
# the CI artifacts into dist/ and verifies those exact files. Depending on
# the buildinfo file rule could trigger a build that replaces them.
#
# rec sets RECORDED in the current shell so a missing key stops the recipe
# and reports the key instead of exiting only a command-substitution shell.
# Keep this note outside the backslash-continued recipe, where a shell
# comment can swallow the remaining commands.
verify-dist: require-dist ensure-uv
	@set -eu; \
	for f in dist/*.whl; do set -- "$$@" "$$f"; done; \
	[ $$# -eq 1 ] && [ -f "$$1" ] || { echo "ERROR: expected exactly one wheel in dist/ (run 'make build')"; exit 1; }; \
	wheel=$$1; \
	set --; \
	for f in dist/*.tar.gz; do set -- "$$@" "$$f"; done; \
	[ $$# -eq 1 ] && [ -f "$$1" ] || { echo "ERROR: expected exactly one sdist in dist/ (run 'make build')"; exit 1; }; \
	sdist=$$1; \
	if command -v sha256sum >/dev/null 2>&1; then \
	  sha() { sha256sum "$$1" | cut -d' ' -f1; }; \
	elif command -v shasum >/dev/null 2>&1; then \
	  sha() { shasum -a 256 "$$1" | cut -d' ' -f1; }; \
	else \
	  echo "ERROR: no sha256sum or shasum on PATH (cannot check the build provenance)"; exit 1; \
	fi; \
	RECORDED=''; \
	rec() { \
	  RECORDED=$$(sed -n "s/^$$1=//p" dist/rebrew.buildinfo | head -n 1); \
	  [ -n "$$RECORDED" ] || { echo "ERROR: dist/rebrew.buildinfo has no $$1 line" >&2; exit 1; }; \
	}; \
	check() { \
	  [ "$$2" = "$$3" ] || { echo "ERROR: $$1: buildinfo records $$2, the file on disk is $$3" >&2; exit 1; }; \
	}; \
	rec wheel-sha256; check wheel-sha256 "$$RECORDED" "$$(sha "$$wheel")"; \
	rec sdist-sha256; check sdist-sha256 "$$RECORDED" "$$(sha "$$sdist")"; \
	rec sbom-sha256; \
	[ -f dist/rebrew.cdx.json ] || { echo "ERROR: sbom-sha256 recorded but dist/rebrew.cdx.json missing" >&2; exit 1; }; \
	check sbom-sha256 "$$RECORDED" "$$(sha dist/rebrew.cdx.json)"; \
	rec build-constraints-sha256; check build-constraints-sha256 "$$RECORDED" "$$(sha build-constraints.txt)"; \
	rec uv-lock-sha256; check uv-lock-sha256 "$$RECORDED" "$$(sha uv.lock)"; \
	rec SOURCE_DATE_EPOCH; check SOURCE_DATE_EPOCH "$$RECORDED" "$(SOURCE_DATE_EPOCH)"; \
	rec setuptools; \
	pyproject_pin=$$(sed -n 's/^requires = \["setuptools==\([0-9.][0-9.]*\)"\]/\1/p' pyproject.toml | head -n 1); \
	[ -n "$$pyproject_pin" ] || { echo "ERROR: no setuptools pin in pyproject.toml [build-system] requires" >&2; exit 1; }; \
	check setuptools "$$RECORDED" "$$pyproject_pin"; \
	rec python-version; check python-version "$$RECORDED" "$(PYTHON_PIN)"; \
	rec python-zlib; \
	zlib_recorded=$$RECORDED; \
	zlib_installed=$$("$(shell env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR uv python find --managed-python --offline $(PYTHON_PIN) 2>/dev/null)" -c 'import zlib; print(zlib.ZLIB_VERSION)' 2>/dev/null || echo n/a); \
	if [ "$$zlib_installed" = n/a ]; then echo "ERROR: python-zlib: pinned managed interpreter $(PYTHON_PIN) not found offline (uv python find --managed-python --offline), so its zlib cannot be checked against buildinfo records $$zlib_recorded; install it (make setup) and re-run" >&2; exit 1; fi; \
	[ "$$zlib_recorded" = "$$zlib_installed" ] || { echo "ERROR: python-zlib: buildinfo records $$zlib_recorded, installed interpreter reports $$zlib_installed" >&2; exit 1; }; \
	rec uv-version; check uv-version "$$RECORDED" "$(UV_VERSION)"; \
	rec rust-version; check rust-version "$$RECORDED" "$(RUST_VERSION)"; \
	rec maturin-version; check maturin-version "$$RECORDED" "$(MATURIN_VERSION)"; \
	rec rustup; \
	rustup_recorded_ver=$$(printf '%s' "$$RECORDED" | awk '{print $$2}'); \
	if [ -n "$$rustup_recorded_ver" ] && [ "$$rustup_recorded_ver" != n/a ] && [ "$$rustup_recorded_ver" != "$(RUSTUP_VERSION)" ]; then \
	  echo "ERROR: rustup: buildinfo records $$rustup_recorded_ver, pin RUSTUP_VERSION=$(RUSTUP_VERSION)" >&2; exit 1; \
	fi; \
	rec rustc; \
	rustc_recorded=$$(printf '%s' "$$RECORDED" | awk '{print $$2}'); \
	if [ -n "$$rustc_recorded" ] && [ "$$rustc_recorded" != n/a ] && [ "$$rustc_recorded" != "$(RUST_VERSION)" ]; then \
	  echo "ERROR: rustc: buildinfo records $$rustc_recorded, pin RUST_VERSION=$(RUST_VERSION)" >&2; exit 1; \
	fi; \
	rec cargo; \
	cargo_recorded=$$(printf '%s' "$$RECORDED" | awk '{print $$2}'); \
	if [ -n "$$cargo_recorded" ] && [ "$$cargo_recorded" != n/a ] && [ "$$cargo_recorded" != "$(RUST_VERSION)" ]; then \
	  echo "ERROR: cargo: buildinfo records $$cargo_recorded, pin RUST_VERSION=$(RUST_VERSION)" >&2; exit 1; \
	fi; \
	rec maturin; \
	maturin_recorded=$$(printf '%s' "$$RECORDED" | awk '{print $$2}'); \
	if [ -n "$$maturin_recorded" ] && [ "$$maturin_recorded" != n/a ] && [ "$$maturin_recorded" != "$(MATURIN_VERSION)" ]; then \
	  echo "ERROR: maturin: buildinfo records $$maturin_recorded, pin MATURIN_VERSION=$(MATURIN_VERSION)" >&2; exit 1; \
	fi; \
	rec python; \
	python_recorded=$$(printf '%s' "$$RECORDED" | awk '{print $$2}'); \
	if [ -n "$$python_recorded" ] && [ "$$python_recorded" != n/a ] && [ "$$python_recorded" != "$(PYTHON_PIN)" ]; then \
	  echo "ERROR: python: buildinfo records $$python_recorded, pin PYTHON_PIN=$(PYTHON_PIN)" >&2; exit 1; \
	fi; \
	rec uv; \
	installed_uv=$$(uv --version | cut -d' ' -f2); \
	recorded_uv_ver=$$(printf '%s' "$$RECORDED" | cut -d' ' -f2); \
	[ "$$recorded_uv_ver" = "$$installed_uv" ] || { echo "ERROR: uv: buildinfo records $$recorded_uv_ver, installed uv reports $$installed_uv" >&2; exit 1; }; \
	echo "dist provenance OK: $${wheel##*/}, $${sdist##*/} and the SBOM match dist/rebrew.buildinfo"

# CycloneDX 1.5 SBOM from the committed lock (no network).  Writes
# dist/rebrew.cdx.json so package CI / release consumers share one inventory.
# generate_sbom.py is stdlib-only: --no-project skips the project sync (and
# its ../resembl path dep), --offline keeps the no-network promise.  The BOM
# ships beside the wheel, so its mode is pinned with the rest of dist/ rather
# than left to the caller's umask (Path.write_text applies it).
sbom: warn-uv-version
	@umask 022 && mkdir -p dist
	@set -eu; umask 022 && env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR BUILD_PATH_PREFIX_MAP=$(CURDIR)=. SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 $(UV_RUN_TOOLS) python tools/generate_sbom.py -o dist/rebrew.cdx.json

# Prove the sdist carries every runtime file the wheel ships.  The wheel is
# smoke-installed; nothing else exercises the sdist, and its file list comes
# from MANIFEST.in plus the post-build rewrite in normalize_sdist.py rather
# than from package-data.  Build a wheel *from* the sdist through the same
# hash-pinned build constraints `make build` uses, then diff the two member
# lists.  The intermediate wheel lands in .sdist-check/.
#
# The prerequisite is the buildinfo *file*, not the phony `build` target:
# `build` opens by deleting dist/*.whl, dist/*.tar.gz, dist/*.buildinfo and
# dist/*.cdx.json, so a `make sdist-check` of its own (the CI package job runs
# it as a separate invocation, and so does anyone following the help text)
# would wipe the SBOM and buildinfo `make build` / `make sbom` had just
# produced. The file rule rebuilds if dist/rebrew.buildinfo is missing or
# an input file or directory is newer. It also orders the build before the
# archive check under `make -j`.
dist/rebrew.buildinfo: $(BUILD_INPUTS) $(BUILD_INPUT_DIRS)
	@$(MAKE) --no-print-directory build

# Existence check, not a rebuild, for the gates that inspect dist/ as found.
# `verify-dist` and `smoke-wheel` are the release flow's last line of defence
# (CONTRIBUTING.md: unpack the CI artifacts into an empty dist/, check them,
# publish those bytes), so neither may produce the bytes it checks.  A
# `dist/rebrew.buildinfo` prerequisite made both rebuild whenever a source file
# was newer than the manifest: `build` opens by deleting dist/*.whl and
# dist/*.tar.gz, so the downloaded artifacts were replaced by a local build and
# the check passed on the wrong wheel.  `sdist-check` and `build-repro` keep
# the file rule, because comparing the tree's build against itself is their job.
require-dist:
	@set -eu; \
	if [ ! -f dist/rebrew.buildinfo ]; then \
	  echo "ERROR: dist/rebrew.buildinfo missing: run 'make build' first, or unpack" >&2; \
	  echo "       the release artifacts (wheel, sdist, buildinfo) into dist/ before checking them." >&2; \
	  exit 1; \
	fi

# ensure-uv first: it is the cheap check, and the buildinfo rule below can
# trigger a full rebuild, so a missing uv should be named before that runs.
# (The buildinfo rule reaches ensure-uv through `build` only when it actually
# rebuilds; on an up-to-date dist/ the recipe below was the only uv caller.)
sdist-check: ensure-uv dist/rebrew.buildinfo
	@set -eu; \
	for f in dist/*.tar.gz; do set -- "$$@" "$$f"; done; \
	[ $$# -eq 1 ] && [ -f "$$1" ] || { echo "ERROR: expected exactly one sdist in dist/ (run 'make build')"; exit 1; }; \
	sdist=$$1; \
	set --; \
	for f in dist/*.whl; do set -- "$$@" "$$f"; done; \
	[ $$# -eq 1 ] && [ -f "$$1" ] || { echo "ERROR: expected exactly one wheel in dist/ (run 'make build')"; exit 1; }; \
	wheel=$$1; \
	rm -rf .sdist-check; mkdir .sdist-check; \
	trap 'rm -rf .sdist-check' EXIT; \
	umask 022 && env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR BUILD_PATH_PREFIX_MAP=$(CURDIR)=. SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	  uv build --wheel --managed-python --python $(PYTHON_PIN) --offline --no-sources --no-create-gitignore --out-dir .sdist-check --build-constraints build-constraints.txt \
	  --require-hashes "$$sdist"; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		BUILD_PATH_PREFIX_MAP=$(CURDIR)=. SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 $(UV_RUN_TOOLS) python tools/normalize_sdist.py .sdist-check/*.whl; \
		env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR BUILD_PATH_PREFIX_MAP=$(CURDIR)=. SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 $(UV_RUN_TOOLS) python tools/check_sdist_wheel.py "$$wheel" .sdist-check/*.whl

# Install the existing wheel into a throwaway venv. Check package assets
# including py.typed and each installed skill's SKILL.md, import rebrew,
# and run --help on every declared console script.
# Runtime deps come from the lock with --no-default-groups
# --no-install-project (no ../resembl needed); the wheel is then overlaid with
# --no-deps so a live PyPI resolve cannot drift past the audited lock.
# --frozen here, not the --locked the other installs use: re-resolving to prove
# the lock is current reads [tool.uv.sources] and needs the sibling checkout,
# and the point of this target is that it runs without one.
# The CI package job runs this target; do not re-inline the recipe here.
# `make clean` removes .venv-pkg.  `require-dist` rather than the buildinfo
# file rule: the wheel this installs must be the one in dist/, not one this
# run rebuilt (see require-dist).
#
# `uv venv $(UV_RUN_MANAGED) --python $(PYTHON_PIN)`, not a bare `uv venv`: the bare form takes
# whatever interpreter uv discovers first, so the artifact was smoke-installed
# on a different patch than the one `make build` recorded as `python=` in
# dist/rebrew.buildinfo, and a host with 3.15 ahead of the pin read the gate as
# coverage it does not give.  Same .python-version pin `build` and
# $(UV_RUN_TOOLS) already require, so this adds no prerequisite the build did
# not have. The venv creation runs under the same ambient-env scrub as the
# sync/install lines below: bare `uv venv` still read UV_PYTHON / UV_CACHE_DIR
# from the caller's shell, so an ambient uv config could create the smoke
# venv with a different interpreter than the pin names.
smoke-wheel: require-dist ensure-uv ensure-bash
	@set -eu; \
	for f in dist/*.whl; do set -- "$$@" "$$f"; done; \
	[ $$# -eq 1 ] && [ -f "$$1" ] || { echo "ERROR: expected exactly one wheel in dist/ (run 'make build')"; exit 1; }; \
	wheel=$$1; \
	if command -v sha256sum >/dev/null 2>&1; then \
	  sha() { sha256sum "$$1" | cut -d' ' -f1; }; \
	elif command -v shasum >/dev/null 2>&1; then \
	  sha() { shasum -a 256 "$$1" | cut -d' ' -f1; }; \
	else \
	  echo "ERROR: no sha256sum or shasum on PATH (cannot check the wheel against dist/rebrew.buildinfo)"; exit 1; \
	fi; \
	RECORDED=$$(sed -n "s/^wheel-sha256=//p" dist/rebrew.buildinfo | head -n 1); \
	[ -n "$$RECORDED" ] || { echo "ERROR: dist/rebrew.buildinfo has no wheel-sha256 line" >&2; exit 1; }; \
	[ "$$RECORDED" = "$$(sha "$$wheel")" ] || { echo "ERROR: wheel-sha256: buildinfo records $$RECORDED, the wheel on disk hashes to $$(sha "$$wheel")" >&2; exit 1; }; \
	rm -rf .venv-pkg; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	  uv venv --managed-python --offline --python $(PYTHON_PIN) .venv-pkg; \
	export UV_PROJECT_ENVIRONMENT=.venv-pkg; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 bash tools/ci_uv_sync.sh --frozen --no-dev --no-default-groups --no-install-project; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	  uv pip install --python .venv-pkg --no-deps --no-index "$$wheel"; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	  .venv-pkg/bin/python tools/smoke_wheel_install.py; \
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	  .venv-pkg/bin/rebrew --help >/dev/null

# Run all non-mutating verification gates (mirrors CI lint + test +
# cli-contract jobs: ruff, ruff format, C format and analysis checks, ty, uv audit,
# pytest under the
# COV_FLOOR gate (CI runs `make coverage` on Python 3.15.3), fixture
# freshness (fixtures + dispatch schema), idempotency sweep, CLI help greps, plus the
# import-cycle and import-layering hooks that the CI pre-commit job also
# runs).  For full hook parity (hygiene + skills validate) also run
# `make check` before a PR.
# `all` checks .agents/skills/ directly. CI covers test_skills_sync.py via make
# coverage, and the pre-commit pytest hook covers it only on push. `all` is
# the sole owner of the shipped-C compile modes (-O0 unoptimized, -O2 shipped,
# ASan/UBSan): CI's lint job runs each once and `test` builds the helper at
# runtime, so no other target repeats them (`check` intentionally omits them).
# CI's lint job requires a c-compile-cost verdict
# (C_COMPILE_REQUIRE_VERDICT=1); `all` is the local parity gate, so it
# requires one too instead of accepting the standalone target's skip.
all: C_COMPILE_REQUIRE_VERDICT := 1
all: C_REQUIRE_VERDICT := 1
all: ensure-local-gates warn-clang-format warn-clang-tidy warn-gcc warn-unshare-build warn-biome format-check biome-format-check clang-format-check clang-tidy-check c-unoptimized-check c-optimized-check c-sanitizer-check c-compile-cost lint types audit coverage gen-fixtures-check gen-dispatch-schema-check gen-skills-check cycles-check layering-check idempotency-check cli-contract

# `all`/`pr-check` claim full local CI verification, but clang-format,
# clang-tidy, gcc+pkg-config/json-c, cc+pkg-config/json-c and biome each
# warn-and-skip (exit 0) when absent, so a clean clone without them read
# green in `make all` and failed in CI's lint/pre-commit jobs after push.
# `all` is the parity gate (unlike `make check`/`test-one`, which keep
# warn-and-skip for a partial loop), so it fails naming every missing
# tool and its install; hooks that self-skip (`make check`) stay soft.
# A present clang-format/tidy at a non-CI version is the same silent
# non-parity with exit 0: warn-clang-format/warn-clang-tidy only warn on
# drift, so the parity gate fails on drift too (gcc drift stays warn-only:
# its check is a compile, and other majors only change sanitizer notes).
ensure-local-gates:
	@set -eu; \
	missing=""; \
	for tool in clang-format clang-tidy gcc biome shellcheck yamllint; do \
	  if ! command -v $$tool >/dev/null 2>&1 || ! $$tool --version >/dev/null 2>&1; then \
	    if [ "$$missing" ]; then missing="$$missing,$$tool"; else missing="$$tool"; fi; \
	  fi; \
	done; \
	if ! command -v cc >/dev/null 2>&1 || ! cc --version >/dev/null 2>&1; then \
	  if [ "$$missing" ]; then missing="$$missing,cc"; else missing="cc"; fi; \
	fi; \
	if ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exists json-c; then \
	  if [ "$$missing" ]; then missing="$$missing,pkg-config/json-c"; else missing="pkg-config/json-c"; fi; \
	fi; \
	if [ "$$missing" ]; then \
	  echo "ERROR: 'make all'/'make pr-check' need the CI gate tools ($$missing) on PATH; without them the C/biome/shell/YAML gates skip locally and fail in CI after push." >&2; \
	  echo "Install: apt install clang-format clang-tidy build-essential pkg-config libjson-c-dev / pacman -S clang gcc pkgconf json-c / dnf install clang-tools-extra gcc pkgconfig json-c-devel, and 'make biome' for biome; then re-run." >&2; \
	  echo "For a partial loop without the C gates use 'make lint' / 'make test-one T=<node>'." >&2; \
	  exit 1; \
	fi; \
	cf_out=$$(clang-format --version 2>/dev/null | head -n 1); \
	case "$$cf_out" in \
	  *"Ubuntu clang-format version 18."*) ;; \
	  *) echo "ERROR: clang-format '$$cf_out' differs from the CI clang-format-18 payload (tools/ci_apt_install.sh); 'make all'/'make pr-check' claim CI parity, so install CI's pin with 'bash tools/ci_apt_install.sh clang-format' on Ubuntu 24.04, or match that payload on PATH." >&2; exit 1 ;; \
	esac; \
	ct_out=$$(clang-tidy --version 2>/dev/null | sed -n 's/.*LLVM version //p' | head -n 1); \
	case "$$ct_out" in \
	  18.*) ;; \
	  *) echo "ERROR: clang-tidy $$ct_out differs from the CI clang-tidy-18 payload (tools/ci_apt_install.sh); 'make all'/'make pr-check' claim CI parity, so install CI's pin with 'bash tools/ci_apt_install.sh clang-tidy' on Ubuntu 24.04, or match that payload on PATH." >&2; exit 1 ;; \
	esac

# Mirror CI locally. `sdist-check` and `build-repro` depend on the
# dist/rebrew.buildinfo file rule. `smoke-wheel` installs the built wheel,
# then `build-repro` checks reproducibility and `verify-dist` checks dist/.
# Regenerate the SBOM last: `build` already writes it and records its digest,
# so a trailing `make sbom` rewrites the same bytes and leaves dist/ complete.
# `build-repro` archives HEAD, so it needs a clean tree; naming that up front
# (ensure-clean-tree first) fails in seconds instead of after the full suite.
# Uncommitted alternative: `make all` runs every non-package gate.
pr-check: ensure-clean-tree all check platforms build sdist-check smoke-wheel build-repro verify-dist sbom

ensure-clean-tree:
	@set -eu; \
	if git rev-parse --git-dir >/dev/null 2>&1 && [ -n "$$(git status --porcelain)" ]; then \
	  echo "ERROR: make pr-check needs a clean tree (build-repro rebuilds HEAD via git archive)." >&2; \
	  echo "Commit first (CI runs this on the pushed commit), or run 'make all' for every non-package gate on the uncommitted tree." >&2; \
	  git status --porcelain >&2; \
	  exit 1; \
	fi

# Regenerate checked-in binary fixtures (run after editing tools/gen_fixtures.py).
# Same ambient-env neutralization as `build`/`sbom`: these generators write
# checked-in bytes, so an ambient PYTHONPATH shadow or GIT_* redirect must
# not change what lands (and PYTHONDONTWRITEBYTECODE keeps .pyc residue out).
gen-fixtures: warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/gen_fixtures.py

# Fixture freshness: checked-in fixtures match the generator (CI test job).
# Same pinned env as gen-fixtures above: the generator runs under the same
# locale/timezone/hash seed it regenerates with, so a drift verdict cannot
# depend on the caller's shell.
gen-fixtures-check: warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/gen_fixtures.py --check

# Write the closed sets the code enforces as enums into the dispatch schema
# (tests/test_ops.py fails when the checked-in schema differs).
gen-dispatch-schema: warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/gen_dispatch_schema.py

# Fixture freshness: checked-in dispatch schema matches the generator
# (tests/test_ops.py also gates it in the full suite).
gen-dispatch-schema-check: warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/gen_dispatch_schema.py --check

# Regenerate rendered agent skills from src/rebrew/agent-skills/ (target bench).
# tools/render_skills.py substitutes deterministically and names failing files.
# The old `cp -r` + `sed -i` pipeline depended on GNU sed, find order, and every step succeeding.
gen-skills: warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/render_skills.py

# Verify rendered agent skills match packaged source (same as tests/test_skills_sync.py).
# `-rs` names every skip reason and `--durations` plus the kept
# junit-skills.xml record per-test times, as `make test` already does;
# without them a skipped skills test reads as a full run in the log alone.
gen-skills-check: warn-resembl ensure-uv
	mkdir -p build/coverage
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/render_skills.py --check
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 NO_COLOR=1 TERM=dumb _TYPER_FORCE_DISABLE_TERMINAL=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev pytest tests/test_skills_sync.py -v -rs --tb=short --durations=20 --junitxml=build/coverage/junit-skills.xml

# Re-sync the MSVC flag axes from decomp.me. This maintainer target reads
# a remote repository, so it needs
# network, and it is deliberately not in `make all` or any CI job.  Default
# FLAGS_REF is the `Commit:` stamp in the committed flag_data.py when that
# stamp is present (the checked-in file carries no stamp, so a bare run
# fails loud below rather than regenerating); pass FLAGS_REF=<ref>
# explicitly to sync (or to move to a newer upstream state).  The target
# never silently follows the remote's mutable default branch.
# Makefile-resolved
# SOURCE_DATE_EPOCH (commit time, else 0) stamps the generated `Synced:`
# date, so the run is reproducible without the caller remembering to export
# it (sync_decomp_flags.py refuses an unset epoch rather than falling back
# to the wall clock).
FLAGS_REF ?= $(shell sed -n 's/^Commit: \([0-9a-f]\{40\}\)$$/\1/p' src/rebrew/flag_data.py | head -n 1)
gen-flags: warn-resembl ensure-uv
	@if [ -z "$(FLAGS_REF)" ]; then \
	  echo "ERROR: no FLAGS_REF and no Commit: stamp in src/rebrew/flag_data.py;" >&2; \
	  echo "       pass FLAGS_REF=<40-hex decomp.me commit> explicitly." >&2; \
	  exit 1; \
	fi
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/sync_decomp_flags.py --ref $(FLAGS_REF)

# Upstream drift check for the checked-in flag axes, same maintainer-only
# posture as gen-flags: it clones decomp.me, so it costs network.  The
# comparison masks the `Synced:` date line, so running it on another day still
# reports "current" when only the clock moved.
gen-flags-check: warn-resembl ensure-uv
	@if [ -z "$(FLAGS_REF)" ]; then \
	  echo "ERROR: no FLAGS_REF and no Commit: stamp in src/rebrew/flag_data.py;" >&2; \
	  echo "       pass FLAGS_REF=<40-hex decomp.me commit> explicitly." >&2; \
	  exit 1; \
	fi
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
		uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/sync_decomp_flags.py --check --ref $(FLAGS_REF)

# Module-level import cycles (pre-commit import-cycles hook / CI pre-commit job).
# Same pinned env as gen-fixtures: these tools read/write checked-in trees, so
# ambient PYTHONPATH/GIT_* must not change verdicts or outputs.
cycles-check: warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/detect_cycles.py

# Import direction (pre-commit import-layering hook / CI pre-commit job).
layering-check: warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/check_layering.py

# Idempotency sweep: run fixture commands twice (CI test job).
idempotency-check: warn-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups python tools/check_idempotency.py --fixture-dir .scratch/rebrew-idem

# Type check (CI lint job). Same pinned env as gen-fixtures: ty reads
# ambient PYTHONPATH/GIT_* the same way the other tools do, so a hook-exported
# GIT_DIR or a shadow module must not change the verdict CI reports.
types: ensure-resembl ensure-extras ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	uv run --frozen --managed-python --python $(PYTHON_PIN) --no-default-groups --group dev ty check --error-on-warning

# Dependency advisory gate (CI lint job).  PYSEC-2026-2447 (diskcache
# unsafe-pickle) is ignored with --ignore-until-fixed, so a fixed diskcache
# release makes the advisory fire again.  The id must be PYSEC-2026-2447
# exactly: uv matches the ignore by id and takes no date suffix.
# ensure-resembl, not just ensure-uv: `uv audit` resolves the project
# workspace, and uv.lock carries resembl as a `../resembl` path
# dependency, so a checkout without the sibling dies inside uv with a raw
# "Distribution not found at: file:///.../resembl" naming neither the cause
# nor the fix.  `uv audit` has no --no-project escape (unlike the sbom
# recipe), so the sibling is a hard requirement of this gate; the preflight
# turns that into the named message and clone line.  CI always has the
# checkout (the uv-env action clones it), so only local runs hit this.
# Targets that never resolve the similarity group run sibling-free by
# construction: their recipes pass `--no-default-groups`, so uv never
# resolves the `../resembl` path dep (verified on a clean archive without
# the sibling: bare `uv run --frozen pytest`, bare `uv sync --frozen`, and
# `make test-one` all pass there; only full-lock resolution such as
# `uv audit` or `make setup` needs the sibling). Use `make setup` for
# the full gate (extras + similarity + m2c).
# Gates whose binary lives in the dev group (ruff, pre-commit, pytest)
# spell `--no-default-groups --group dev`, mirroring `test-one`: without
# it a clean clone with no `.venv` from `make setup` yet fails inside uv
# with "Failed to spawn: ruff/pytest" (or "No module named pytest"),
# naming neither the missing venv nor the fix. CI never sees it because
# its sync steps install the default groups first.
# Those carry the soft `warn-resembl` (SKIPPED-resembl) instead of the hard
# gate, exactly as missing nasm only warns in test-one.  The hard
# `ensure-resembl` stays on the targets that resolve the similarity group
# or the full lock (`setup`, `audit`, `types`, `test`, `coverage`,
# `release-check`); artifact targets (`build`, `sbom`, `sdist-check`,
# `smoke-wheel`, `verify-dist`) and `add-dep` run `--no-project`/
# `--no-sources` and need neither gate.
audit: ensure-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		UV_NO_CACHE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	uv audit --locked --ignore-until-fixed PYSEC-2026-2447

# Read-only preflight from CONTRIBUTING.md. tools/release_check.py explains
# failures: __version__ must exceed the last tag, dated [<version>] must
# contain an entry, [Unreleased] must be empty, and the tree must be clean.
# Empty [Unreleased] keeps every note in the release section. Run
# `make release-check` before tagging. Keep it manual because ordinary CI
# pushes retain the last released __version__.
release-check: ensure-resembl ensure-uv
	env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR \
		SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 \
	uv run --frozen --managed-python --python $(PYTHON_PIN) python tools/release_check.py
