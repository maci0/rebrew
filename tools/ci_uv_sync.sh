#!/usr/bin/env bash
# Run `uv sync "$@"` for CI, `make setup` and `make smoke-wheel`, retrying a failed attempt.
#
# uv reads a remote wheel's METADATA with a suffix range request, which GitHub's
# release storage answers 501 with an XHTML page; uv then streams the whole
# wheel. Now and then the bytes uv reads start with that page ("\n<?x", run
# 46510346097: "unexpected header (actual: 0x783f3c0a)") and the sync fails
# without a retry of its own. A retry cannot install wrong bytes: uv.lock
# records every artifact's hash, and --locked refuses a lock that has drifted
# from pyproject.toml, on every attempt.
#
# Every sync runs on the managed Python .python-version pins: without
# --managed-python/--python, `uv sync` takes the first interpreter it
# discovers (an activated venv, a parent checkout's .venv, or the system
# python), so the venv that builds python-flirt and runs shipped code
# drifts with the host while Makefile/CI `uv run` lines all pin 3.15.2.
# Passing the flags here keeps every caller (make setup, CI, smoke-wheel)
# on the one interpreter buildinfo records. This helper drops the ambient
# compiler/Python/git/UV_* knobs below (the Makefile's full env -u list), so
# every direct CI caller syncs hermetically without a caller-side scrub.
#
# The helper also owns the lock policy: every caller must pass exactly one
# of --locked (refuse a lock drifted from pyproject.toml) or --frozen (the
# smoke-wheel overlay, which installs the lock as-is without re-checking it
# on every retry). Without this gate a future caller passing neither would
# silently re-resolve from live PyPI on each attempt, bypassing review.
set -euo pipefail
# macOS Bash 3.2 inherits errexit in substitutions only in POSIX mode.
shopt -s inherit_errexit 2>/dev/null || set -o posix

LOCK_POLICY=0
for arg in "$@"; do
  case "${arg}" in
    --locked | --frozen) LOCK_POLICY=$((LOCK_POLICY + 1)) ;;
    *) ;;
  esac
done
if ((LOCK_POLICY != 1)); then
  echo "ERROR: ci_uv_sync.sh requires exactly one of --locked or --frozen (got ${LOCK_POLICY})" >&2
  echo "Pass --locked for a checked sync, or --frozen for the smoke-wheel overlay." >&2
  exit 1
fi

PYTHON_PIN="$(cat "$(dirname "$0")/../.python-version")"

# Never let rustup fetch a toolchain mid-sync: `uv sync` builds
# python-flirt from its sdist with cargo, and the rustup proxy otherwise
# auto-installs whatever rust-toolchain.toml names (a network fetch the
# lockfile does not cover) instead of failing fast when the pin from
# tools/ci_install_rust.sh / `make rust` is absent. Real cargo ignores
# the variable, so distro toolchains are unaffected. Pin the toolchain
# selection here too (read from rust-toolchain.toml, the single pin site
# tools/ci_install_rust.sh mirrors): an ambient RUSTUP_TOOLCHAIN outranks
# `rustup default` and rust-toolchain.toml, so without this an exported
# older channel silently builds the sdist while buildinfo records the pin.
export RUSTUP_AUTO_INSTALL=0
RUSTUP_TOOLCHAIN="$(sed -n 's/^channel = "\([^"]*\)".*/\1/p' "$(dirname "$0")/../rust-toolchain.toml" | head -n 1)"
export RUSTUP_TOOLCHAIN
if [[ -z "${RUSTUP_TOOLCHAIN}" ]]; then
  echo "ERROR: no channel in rust-toolchain.toml, so the Rust pin cannot be selected for uv sync" >&2
  exit 1
fi

# Drop the cargo knobs that change what the python-flirt sdist builds
# without reaching the uv cache key or buildinfo: RUSTFLAGS (extra rustc
# flags, e.g. --cfg), RUSTC_WRAPPER / RUSTC_WORKSPACE_WRAPPER (a different
# compiler shim), CARGO_BUILD_TARGET (a different target triple),
# CARGO_TARGET_DIR (a stale target tree), CARGO_INCREMENTAL (incremental
# object reuse keyed to a prior build), CARGO_PROFILE_RELEASE_*
# (per-profile opt-level/debug/lto overrides, a mode family: enumerated
# ``unset`` can miss a key, so the loop below drops the whole prefix),
# and RUSTC / RUSTDOC / CARGO_HOME / RUSTUP_HOME (a different compiler
# binary or a toolchain/registry tree outside the pin above). Callers'
# Makefile scrub already drops them, but CI steps invoke this helper
# directly, so the helper owns the cut like the RUSTUP_TOOLCHAIN pin
# above. RUSTUP_TOOLCHAIN is pinned, not dropped: it selects the
# recorded channel, so it stays.
unset CARGO_ENCODED_RUSTFLAGS
unset CARGO_PROFILE_RELEASE_OPT_LEVEL CARGO_PROFILE_RELEASE_DEBUG CARGO_PROFILE_RELEASE_LTO CARGO_PROFILE_RELEASE_CODEGEN_UNITS CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS CARGO_PROFILE_RELEASE_PANIC CARGO_PROFILE_RELEASE_INCREMENTAL CARGO_PROFILE_RELEASE_RUSTFLAGS
for _v in "${!CARGO_PROFILE_@}"; do unset "${_v}"; done
# Pin the wrappers empty and RUSTFLAGS to a constant remap, not dropped:
# unset would let $HOME/.cargo/config.toml ([build] rustflags /
# rustc-wrapper) back in through the CARGO_HOME fallback; set-but-empty
# (wrappers) / set-to-remap (RUSTFLAGS) outranks the config. Without the
# remap the sdist build embeds the absolute checkout path (same leak
# BUILD_PATH_PREFIX_MAP closes for C); mirror the Makefile export.
REBREW_ROOT=$(pwd)
export RUSTFLAGS="--remap-path-prefix=${REBREW_ROOT}=."
export RUSTC_WRAPPER=
export RUSTC_WORKSPACE_WRAPPER=
unset CARGO_BUILD_TARGET CARGO_TARGET_DIR CARGO_INCREMENTAL
unset RUSTC RUSTDOC CARGO_HOME RUSTUP_HOME

# Same ownership for the uv/Python/git/C families the Makefile scrubs
# everywhere else (tests/test_ci_pins.py holds the lists equal): CI
# invokes this helper directly, and the six workflow steps bare
# (without the Makefile scrub), so an ambient UV_INDEX_URL /
# UV_NO_SOURCES / UV_PYTHON / PYTHONPATH / GIT_DIR / CFLAGS / CPATH
# exported by a workflow step would repoint the index, shadow the
# source under sync, or change the python-flirt compile while the
# step still records only the pin — none of it reaching the uv cache
# key or dist/rebrew.buildinfo. Drop the full Makefile list (sans
# the Rust vars above) here so every caller — make setup, CI,
# smoke-wheel — inherits it, not only the Makefile-scrubbed ones.
# UV_PROJECT_ENVIRONMENT stays: smoke-wheel exports it deliberately
# for its overlay venv.
# UV_NO_CONFIG is pinned on, not dropped: uv discovers
# $XDG_CONFIG_HOME/uv/uv.toml even with UV_CONFIG_FILE unset, so
# unsetting it would re-enable that ambient config.
export UV_NO_CONFIG=1
unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH
unset GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH C_COMPILER_PATH
unset GCC_COMPARE_DEBUG GCC_COMPARE_DEBUG_SECOND CFLAGS CPPFLAGS
unset LDFLAGS CXXFLAGS CCACHE_DISABLE SCCACHE_DISABLE CC CXX CPP AR LD NM RANLIB PKG_CONFIG_PATH PKG_CONFIG_LIBDIR PKG_CONFIG_SYSROOT_DIR TARGET_CC TARGET_CXX TARGET_AR HOST_CC HOST_CXX HOST_AR CMAKE_ARGS
# Force compiler caches off after the scrub: dropping CCACHE_DISABLE alone
# lets a ccache/sccache wrapper on PATH serve hits while python-flirt's
# sdist builds under one uv cache key (same posture as tools/c_compile_cost.py
# and native_compiler_env).
export CCACHE_DISABLE=1 SCCACHE_DISABLE=1
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONOPTIMIZE
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY
unset GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_PREFIX GIT_CONFIG
unset GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_GRAFT_FILE
unset GIT_IMPLICIT_WORK_TREE GIT_NO_REPLACE_OBJECTS GIT_REPLACE_REF_BASE
unset GIT_SHALLOW_FILE
unset UV_BUILD_CONSTRAINT UV_CACHE_DIR UV_CONFIG_FILE UV_CONSTRAINT
unset UV_DEFAULT_INDEX UV_EXCLUDE_NEWER UV_EXTRA_INDEX_URL UV_FIND_LINKS
unset UV_FORK_STRATEGY UV_INDEX UV_INDEX_STRATEGY UV_INDEX_URL UV_LINK_MODE
unset UV_MANAGED_PYTHON UV_NO_BINARY UV_NO_BINARY_PACKAGE UV_NO_BUILD
unset UV_NO_BUILD_ISOLATION UV_NO_BUILD_PACKAGE UV_NO_CACHE
unset UV_NO_MANAGED_PYTHON UV_NO_SOURCES UV_NO_SOURCES_PACKAGE
unset UV_NO_VERIFY_HASHES UV_PRERELEASE UV_PROJECT UV_PYTHON
unset UV_PYTHON_DOWNLOADS UV_REQUIRE_HASHES UV_RESOLUTION UV_SYSTEM_CERTS
unset UV_WORKING_DIR UV_BREAK_SYSTEM_PACKAGES UV_COMPILE_BYTECODE
unset UV_ENV_FILE UV_EXCLUDE UV_FROZEN UV_INSECURE_HOST UV_ISOLATED
unset UV_KEYRING_PROVIDER UV_LOCKED UV_NO_DEV UV_NO_EDITABLE UV_NO_ENV_FILE
unset UV_NO_GROUP UV_NO_INSTALL_LOCAL UV_NO_INSTALL_PROJECT
unset UV_NO_INSTALL_WORKSPACE UV_NO_PROGRESS UV_NO_PROJECT UV_NO_SYNC UV_OFFLINE
unset UV_OVERRIDE UV_PYTHON_INSTALL_DIR UV_SYSTEM_PYTHON UV_TORCH_BACKEND
unset UV_VENV_CLEAR UV_VENV_SEED UV_DEV UV_NO_DEFAULT_GROUPS
unset UV_PYTHON_PREFERENCE UV_VENV_RELOCATABLE

# Pin the reproducible-build environment like every Makefile artifact
# recipe (`make setup` passes it caller-side; direct CI steps do not):
# the python-flirt sdist build below compiles with cargo/cc under this
# env, so an ambient TZ/locale/hash seed (or an inherited
# SOURCE_DATE_EPOCH from a package step) changed its objects under one
# uv cache key while buildinfo recorded the pins only for `make build`.
# SOURCE_DATE_EPOCH is pinned to the commit time (the Makefile's
# fallback) rather than inherited, so a stale export cannot stamp the
# sync differently from the artifacts `make build` normalizes. A tree
# with no .git (git-archive extract) falls back to the tree stamp on
# pyproject.toml, like the Makefile, not epoch 0: the sdist build then
# stamps the same epoch `make build` normalizes with, instead of 1980
# under the same uv cache key.
# tests/test_ci_pins.py holds this equal to the Makefile setup line.
export TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
# ZERO_AR_DATE=1: Darwin ar stamps member mtimes from the clock otherwise;
# GNU ar already honors SOURCE_DATE_EPOCH below, and the pin is a no-op there.
# The python-flirt sdist build shells out to ar during the maturin link, so
# leave this beside the other clock pins rather than only on the C gates.
export ZERO_AR_DATE=1
SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct 2>/dev/null || stat -c %Y pyproject.toml 2>/dev/null || stat -f %m pyproject.toml 2>/dev/null || echo 0)"
case "${SOURCE_DATE_EPOCH}" in
  ''|*[!0-9]*) SOURCE_DATE_EPOCH=0 ;;
  *) ;;
esac
export SOURCE_DATE_EPOCH
export BUILD_PATH_PREFIX_MAP="${REBREW_ROOT}=."

# Same policy as tools/ci_apt_install.sh and tools/ci_clone_resembl.sh, which
# state the same two values; tests/test_ci_pins.py holds them equal.
MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

for ((attempt = 1; attempt <= MAX_ATTEMPTS; attempt++)); do
  if uv sync --managed-python --python "${PYTHON_PIN}" "$@"; then
    # Name the attempt count: bare exit 0 left a retried sync reading as
    # a clean first try, so a growing retry rate stayed invisible.
    echo "uv sync succeeded (attempt ${attempt}/${MAX_ATTEMPTS})" >&2
    exit 0
  fi
  if ((attempt == MAX_ATTEMPTS)); then
    echo "uv sync failed after ${attempt} attempts" >&2
    exit 1
  fi
  echo "uv sync failed (attempt ${attempt}/${MAX_ATTEMPTS}); retrying" >&2
  sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
done
