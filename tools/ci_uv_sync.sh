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
# on the one interpreter buildinfo records. Callers' own UV_* scrub keeps
# ambient UV_PYTHON from overriding the pin.
#
# The helper also owns the lock policy: every caller must pass exactly one
# of --locked (refuse a lock drifted from pyproject.toml) or --frozen (the
# smoke-wheel overlay, which installs the lock as-is without re-checking it
# on every retry). Without this gate a future caller passing neither would
# silently re-resolve from live PyPI on each attempt, bypassing review.
set -euo pipefail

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
# object reuse keyed to a prior build), and RUSTC / RUSTDOC / CARGO_HOME /
# RUSTUP_HOME (a different compiler binary or a toolchain/registry tree
# outside the pin above). Callers' Makefile scrub already drops them, but
# CI steps invoke this helper directly, so the helper owns the cut like
# the RUSTUP_TOOLCHAIN pin above. RUSTUP_TOOLCHAIN is pinned, not dropped:
# it selects the recorded channel, so it stays.
unset RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
unset CARGO_BUILD_TARGET CARGO_TARGET_DIR CARGO_INCREMENTAL
unset RUSTC RUSTDOC CARGO_HOME RUSTUP_HOME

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
