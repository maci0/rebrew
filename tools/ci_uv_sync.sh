#!/usr/bin/env bash
# Run `uv sync "$@"` for CI, retrying a failed attempt.
#
# GitHub's release storage now and then answers a hash-pinned wheel's release
# URL with a success status and an XML body where the zip should be (run
# 46510346097: "unexpected header (actual: 0x783f3c0a)"). uv retries a 5xx or a
# dropped connection, but not a success answer with the wrong bytes. A retry
# cannot install wrong bytes: uv.lock records every artifact's hash, and
# --locked refuses a lock that has drifted from pyproject.toml, on every attempt.
set -euo pipefail

# Same policy as tools/ci_apt_install.sh and tools/ci_clone_resembl.sh, which
# state the same two values; tests/test_ci_pins.py holds them equal.
MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

for ((attempt = 1; attempt <= MAX_ATTEMPTS; attempt++)); do
  if uv sync "$@"; then
    exit 0
  fi
  if ((attempt == MAX_ATTEMPTS)); then
    echo "uv sync failed after ${attempt} attempts" >&2
    exit 1
  fi
  echo "uv sync failed (attempt ${attempt}/${MAX_ATTEMPTS}); retrying" >&2
  sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
done
