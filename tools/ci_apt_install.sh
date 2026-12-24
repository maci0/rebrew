#!/usr/bin/env bash
# Install missing CI host tools and native capabilities without an apt round trip
# when all are available. Retry transient mirror errors as in tools/ci_clone_resembl.sh.
# Packages: nasm (assembly tests), patch (vendoring), build-essential (python-flirt),
# pkg-config and libjson-c-dev (native runner tests), shellcheck,
# yamllint, clang-format and clang-tidy (pre-commit / make check; lint job for both), jq (nightly drift checks, coverage-timings lookup), gh (coverage-timings lookup),
# cmake and ninja-build (generated-toolchain tests), binutils (objdump COFF-parse test), openssl (ops TLS tests).
#
# Usage: bash tools/ci_apt_install.sh <package>...
# Exit 1 if update/install exhausts MAX_ATTEMPTS or a required capability stays unavailable.
# Bare names resolve through APT_PINS (noble, ubuntu-24.04) so a mirror update
# cannot silently move the host toolchain; `pkg=version` overrides the pin.
# Several pins are metapackages whose payload floats under a fixed version
# (`build-essential`, `clang`, `clang-format`, `clang-tidy`,
# `pkg-config`, `cmake`, `binutils`, `jq`, `libjson-c-dev`): their
# APT_PINS_EXTRA rows expand to the payload packages at exact versions and
# APT_PINS_VERIFIED names the payload dpkg-query must confirm, so the named
# tool -- cc/gcc/clang, cmake-data, the clang-18 payloads -- cannot drift
# between runs while the pin row reads unchanged.
set -euo pipefail
shopt -s inherit_errexit
declare -A APT_PINS=(
  [nasm]=2.16.01-1build1 [patch]=2.7.6-7build3 [build-essential]=12.10ubuntu1
  [pkg-config]=1.8.1-2build1 [libjson-c-dev]=0.17-1build1
  [clang]=1:18.0-59~exp2 [clang-format]=1:18.0-59~exp2 [clang-tidy]=1:18.0-59~exp2
  [shellcheck]=0.9.0-1 [yamllint]=1.33.0-1 [jq]=1.7.1-3ubuntu0.24.04.4 [gh]=2.45.0-1ubuntu0.3
  [ant]=1.10.14-1 [cmake]=3.28.3-1build7 [binutils]=2.42-4ubuntu2.12
  [openssl]=3.0.13-0ubuntu3.18 [ninja-build]=1.11.1-2
)
# Metapackage pins: the named package at its APT_PINS pin plus these exact
# payload versions, one install of the same request. build-essential pulls
# gcc/g++ (themselves metapackages over gcc-13/g++-13) and libc6-dev for the
# python-flirt and unshare builds; clang/clang-format/clang-tidy are
# metapackages over the clang-*-18 payloads; pkg-config is a wrapper over
# pkgconf; cmake needs its version-locked cmake-data; binutils pulls its
# arch payload; jq and libjson-c-dev pull same-version libraries.
# Bump payload and metapackage together.
declare -A APT_PINS_EXTRA=(
  [build-essential]="gcc-13=13.3.0-6ubuntu2~24.04.2 g++-13=13.3.0-6ubuntu2~24.04.2 libc6-dev=2.39-0ubuntu8.14"
  [clang]="clang-18=1:18.1.3-1ubuntu1"
  [clang-format]="clang-format-18=1:18.1.3-1ubuntu1"
  [clang-tidy]="clang-tidy-18=1:18.1.3-1ubuntu1"
  [pkg-config]="pkgconf=1.8.1-2build1"
  [cmake]="cmake-data=3.28.3-1build7"
  [binutils]="binutils-x86-64-linux-gnu=2.42-4ubuntu2.12"
  [jq]="libjq1=1.7.1-3ubuntu0.24.04.4"
  [libjson-c-dev]="libjson-c5=0.17-1build1"
)
declare -A APT_PINS_VERIFIED=(
  [build-essential]="gcc-13"
  [clang]="clang-18"
  [clang-format]="clang-format-18"
  [clang-tidy]="clang-tidy-18"
  [pkg-config]="pkgconf"
  [cmake]="cmake-data"
  [binutils]="binutils-x86-64-linux-gnu"
  [jq]="libjq1"
  [libjson-c-dev]="libjson-c5"
)
pinned() {
  local n="${1%%=*}"
  if [[ "${1}" == *=* ]]; then printf '%s' "${1}";
  elif [[ -n "${APT_PINS[${n}]:-}" ]]; then printf '%s=%s' "${n}" "${APT_PINS[${n}]}";
  else
    echo "no APT_PINS entry for ${n}; refusing a floating apt install (add a noble pin)" >&2
    return 1
  fi
}
# Install specs for one request: the named package at its pin, plus any
# APT_PINS_EXTRA payload pins. An explicit `pkg=version` request installs
# only itself (the caller's override is the whole request).
pinned_specs() {
  local n="${1%%=*}"
  # shellcheck disable=SC2310  # caller handles the failure (refuses floating).
  pinned "${1}" || return 1
  if [[ "${1}" == *=* ]]; then return 0; fi
  if [[ -n "${APT_PINS_EXTRA[${n}]:-}" ]]; then
    # shellcheck disable=SC2086  # word-splitting is the expansion.
    printf ' %s' ${APT_PINS_EXTRA[${n}]}
  fi
}

MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

if [[ $# -eq 0 ]]; then
  echo "usage: $(basename "$0") <package>..." >&2
  exit 2
fi

# Preflight apt-get like Makefile ensure-uv / ensure-nasm. Retrying a missing tool
# wastes backoff and misreports a mirror failure: "apt-get update failed after 3 attempts".
if ! command -v apt-get >/dev/null 2>&1; then
  echo "ERROR: apt-get not on PATH, so $* cannot be installed" >&2
  echo "This helper is for Debian/Ubuntu runners (CI pins ubuntu-24.04)." >&2
  exit 1
fi

# Report missing sudo directly for non-root users before invoking `sudo -n`.
if [[ "${EUID}" -ne 0 ]] && ! command -v sudo >/dev/null 2>&1; then
  echo "ERROR: not root and no sudo on PATH, so apt-get cannot be run as root" >&2
  echo "Run this as root, or on a runner whose user has passwordless sudo." >&2
  exit 1
fi

# GitHub runners are non-root; local containers may be root. With no CI TTY,
# `sudo -n` fails immediately when a password prompt would hang until timeout.
run_root() {
  if [[ "${EUID}" -eq 0 ]]; then
    "$@"
  else
    sudo -n "$@"
  fi
}

# Bound one apt attempt so a stalled mirror hangs minutes, not until the job
# timeout; retry() caps attempts, this caps each attempt's wait. `timeout`
# ships with coreutils on every Debian/Ubuntu runner this helper targets;
# where it is absent (minimal test stubs) the call runs unbounded rather
# than failing on the wrapper itself.
run_bounded() {
  local seconds="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    # `timeout` execs a program, not this script's run_root function, so
    # resolve the root wrapper here and bound the resolved argv.
    if [[ "${EUID}" -eq 0 ]]; then
      timeout "${seconds}" "$@"
    else
      timeout "${seconds}" sudo -n "$@"
    fi
  elif [[ "${EUID}" -eq 0 ]]; then
    "$@"
  else
    sudo -n "$@"
  fi
}

# Retry a command, sleeping longer after each failure. Echoes a final error
# naming the operation so a flaky mirror is not reported as a build break.
retry() {
  local what="$1"
  shift
  local attempt
  for attempt in $(seq 1 "${MAX_ATTEMPTS}"); do
    if "$@"; then
      return 0
    fi
    if [[ "${attempt}" -eq "${MAX_ATTEMPTS}" ]]; then
      echo "${what} failed after ${attempt} attempts" >&2
      return 1
    fi
    sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
  done
}

# Development packages provide build capabilities rather than a namesake executable.
package_available() {
  case "$1" in
    binutils) command -v objdump >/dev/null 2>&1 && command -v nm >/dev/null 2>&1 && command -v strip >/dev/null 2>&1 ;;
    build-essential) command -v cc >/dev/null 2>&1 && command -v make >/dev/null 2>&1 ;;
    libjson-c-dev) command -v pkg-config >/dev/null 2>&1 && pkg-config --exists json-c ;;
    ninja-build) command -v ninja >/dev/null 2>&1 ;;
    *) command -v "$1" >/dev/null 2>&1 ;;
  esac
}

# A preinstalled binary satisfies the request only at the pinned version:
# the runner image floats, so presence alone let jq 1.7.1-3ubuntu0.24.04.2
# pass where APT_PINS required .3. Fail closed when dpkg-query is absent or
# has no row for the package: an unreported version is not the pin, and apt
# either installs it or fails the step naming the package.
version_matches_pin() {
  local pkg="$1" spec="$2" want have verify
  # shellcheck disable=SC2310 # caller handles failure (returns 1 on unpinned).
  want="$(pinned "${spec}")" || return 1
  command -v dpkg-query >/dev/null 2>&1 || return 1
  have="$(dpkg-query -W -f='${Version}' "${pkg}" 2>/dev/null)" || return 1
  [[ "${want}" == "${pkg}=${have}" ]] || return 1
  # A metapackage request is only at its pin when its payload is too:
  # clang at 1:18.0-59~exp2 floats clang-18 without moving, so the
  # payload row decides. Bare requests
  # verify against APT_PINS_EXTRA; an explicit `pkg=version` has no extra.
  if [[ "${spec}" != *=* ]] && [[ -n "${APT_PINS_VERIFIED[${pkg}]:-}" ]]; then
    verify="${APT_PINS_VERIFIED[${pkg}]}"
    have="$(dpkg-query -W -f='${Version}' "${verify}" 2>/dev/null)" || return 1
    [[ " ${APT_PINS_EXTRA[${pkg}]} " == *" ${verify}=${have} "* ]] || return 1
  fi
}

# Validate every request pins before trusting the available fast path: a
# bare name with no APT_PINS row must fail even when a binary happens to be
# on PATH (an unpinned presence is not accepted), and the error names the
# floating request before apt runs.
for spec in "$@"; do
  # shellcheck disable=SC2310  # refusal must exit, not fall through to apt.
  pinned "${spec}" >/dev/null || exit 1
done

missing=()
for spec in "$@"; do
  pkg="${spec%%=*}"
  # This predicate intentionally returns false for an unavailable capability.
  # shellcheck disable=SC2310 # predicate returns false for unavailable capability.
  if ! package_available "${pkg}" || ! version_matches_pin "${pkg}" "${spec}"; then
    # shellcheck disable=SC2207,SC2086,SC2312  # pinned_specs word-splits into specs.
    read -ra specs <<<"$(pinned_specs "${spec}")"
    missing+=("${specs[@]}")
  fi
done
if [[ ${#missing[@]} -eq 0 ]]; then
  echo "already available: $*"
  exit 0
fi

# The pinned CI packages come from Ubuntu. An unrelated runner feed can
# otherwise fail the entire refresh before any requested package is resolved.
apt_sources=()
if [[ "${GITHUB_ACTIONS:-}" == true && -r /etc/apt/sources.list.d/ubuntu.sources ]]; then
  apt_sources=(-o Dir::Etc::sourcelist=/etc/apt/sources.list.d/ubuntu.sources -o Dir::Etc::sourceparts=-)
fi

# Log the configured Ubuntu archive URI and suites from legacy sources.list
# or deb822. URI alone cannot distinguish noble from noble-updates; the
# suite set is what apt resolves against. Installed versions logged below.
snapshot="$(
  awk '
    /^deb / && /ubuntu\.com/ { print $2, $3; exit }
    $1 == "URIs:" && /ubuntu\.com/ {
      uri = $2
      getline
      if ($1 == "Suites:") { print uri, $2; exit }
      print uri; exit
    }
  ' /etc/apt/sources.list /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true
)"
if [[ -n "${snapshot}" ]]; then
  # The Release Date stamps the lists apt resolves against, so two runs
  # installing the same pins from different list dates name their drift
  # instead of reading as the same snapshot.
  release_date="$(awk '/^Date:/ {print substr($0, 7); exit}' /var/lib/apt/lists/*_Release 2>/dev/null || true)"
  echo "apt snapshot: ${snapshot} release-date=${release_date:-unknown} (floating; package versions may drift between runs)"
fi
# A job that installs in several steps refreshes the lists once per step,
# while the pinned versions it resolves do not move mid-job: lists younger
# than an hour are still the lists the last install in this job used, so
# reuse them. Lists at or past that age, or a runner whose lists cannot be
# checked, refresh as before. The marker names its own reuse: pinning is
# by exact version at install, so a refresh cannot move a pin.
apt_lists_fresh=0
if [[ -d /var/lib/apt/lists ]]; then
  newest="$(find /var/lib/apt/lists -maxdepth 1 -name '*.lz4' -mmin -60 -print -quit 2>/dev/null || true)"
  if [[ -n "${newest}" ]]; then
    apt_lists_fresh=1
  fi
fi
if ((apt_lists_fresh)); then
  echo "apt lists fresh (<60 min): reusing without update"
else
  # Bounded so a stalled mirror hangs minutes, not until the job timeout:
  # retry() caps attempts, this caps each attempt's wait.
  retry "apt-get update" run_bounded 300 apt-get update -qq "${apt_sources[@]}"
fi
# A runner can ship newer tools than our pins. Apt needs explicit consent to
# install an older version with -y. Every requested package has an exact pin.
retry "apt-get install ${missing[*]}" run_bounded 600 env DEBIAN_FRONTEND=noninteractive LC_ALL=C \
  apt-get install -y --no-install-recommends --allow-downgrades "${apt_sources[@]}" "${missing[@]}"

# Record installed versions with dpkg-query to distinguish rebuilds. Fail if apt
# installed a package dpkg cannot report: every shipped tool needs a record.
# Verify each installed row against its pin before success is reported:
# apt-get success alone let a pin whose payload metapackage silently
# resolved a different version read as pinned.
bare=("${missing[@]%%=*}")
for spec in "${missing[@]}"; do
  # shellcheck disable=SC2310 # failure is the refusal this loop exists for.
  if ! version_matches_pin "${spec%%=*}" "${spec}"; then
    echo "installed ${spec%%=*} at a version differing from its pin (${spec}); refusing to report success" >&2
    exit 1
  fi
done
# shellcheck disable=SC2016,SC2310 # dpkg-query format is literal; failure exits via || handler.
if command -v dpkg-query >/dev/null 2>&1; then
  run_root dpkg-query -W -f='${Package}=${Version}\n' "${bare[@]}" || {
    echo "installed but dpkg-query cannot report versions for: ${bare[*]}" >&2
    exit 1
  }
fi

for pkg in "${bare[@]}"; do
  # Payload packages (gcc-13 for build-essential) provide no namesake
  # executable; the requested package was checked above.
  case " ${*:--} " in *" ${pkg} "*) ;; *) continue ;; esac
  # This predicate intentionally returns false for an unavailable capability.
  # shellcheck disable=SC2310 # predicate returns false for unavailable capability.
  if ! package_available "${pkg}"; then
    echo "apt-get reported success but ${pkg} is still unavailable" >&2
    exit 1
  fi
done
echo "installed: ${missing[*]}"
