#!/usr/bin/env bash
# Clone the sibling resembl path-dep for CI (and local mirrors of that layout).
#
# [tool.uv.sources] resolves ../resembl, outside GITHUB_WORKSPACE where
# actions/checkout cannot write. Retry like apt-get install so a first
# transient GitHub/codeload error cannot fail the job.
#
# Require RESEMBL_REF and RESEMBL_SHA (uv-env inputs). Fail unless the tag
# resolves to RESEMBL_SHA so retargeting cannot change the path dependency.
# Workflows expose secrets.GITHUB_TOKEN to this step only. If GH_TOKEN or
# GITHUB_TOKEN is set, use an Authorization header for authenticated GitHub
# rate limits. Write it to temporary GIT_CONFIG_GLOBAL under umask 077 to
# keep the token out of the remote URL, argv (ps/audit logs), and readable
# temporary files. Capture then unset both variables before any git child
# (including local reuse / primary-sibling rev-parse probes).
# Disable hooks, fsmonitor, ext:: remotes, and LFS smudge so checkout cannot
# run programs from the unverified tree. Clone in sibling staging, check SHA,
# then replace dest. Any failure preserves the existing checkout.
set -euo pipefail
# macOS Bash 3.2 inherits errexit in substitutions only in POSIX mode.
shopt -s inherit_errexit 2>/dev/null || set -o posix

ref="${RESEMBL_REF:?RESEMBL_REF is required (e.g. v3.0.0)}"
want_sha="${RESEMBL_SHA:?RESEMBL_SHA is required (the commit RESEMBL_REF must resolve to)}"
dest="${1:-../resembl}"

# Drop credentials before spawning any child, including the checkout probes.
unset token
token="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
unset GH_TOKEN GITHUB_TOKEN

# Keep both retry values in sync with tools/ci_apt_install.sh so a single
# transient codeload failure cannot fail the job.
MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

# Require a destination named resembl before attempting replacement.
# This checks the path spelling, not the contents of an existing directory.
if [[ "$(basename "${dest}")" != "resembl" ]]; then
  echo "refusing dest whose basename is not 'resembl': ${dest}" >&2
  exit 1
fi
case "${dest}" in
  / | "" | . | ..)
    echo "refusing dangerous dest: ${dest}" >&2
    exit 1
    ;;
  *)
    ;;
esac

# Retrying a missing git wastes backoff and misreports a clone failure.
if ! command -v git >/dev/null 2>&1; then
  echo "ERROR: git not on PATH, so ${RESEMBL_REF} cannot be cloned into ${dest}" >&2
  echo "Run 'make setup' after installing git, or clone the sibling checkout by hand." >&2
  exit 1
fi

# Recheck reuse under the lock before a peer can replace the checkout.
dest_parent="$(dirname -- "${dest}")"
unwritable_parent() {
  echo "ERROR: the staging and lock parent ${dest_parent} is not writable." >&2
  echo "pyproject.toml [tool.uv.sources] resolves ../resembl only, so a locked sync needs a link or checkout at ${dest}." >&2
  echo "Make ${dest_parent} writable and re-run, or move this checkout beside a writable resembl sibling." >&2
  echo "Reuse note: 'make setup RESEMBL_DIR=<path>' still links that path to ${dest}, so it needs the same writable parent." >&2
  exit 1
}
if ! mkdir -p -- "${dest_parent}" 2>/dev/null || [[ ! -w "${dest_parent}" ]]; then
  unwritable_parent
fi
lock_file="${dest_parent}/.resembl.install.lock"
lock_dir=""
release_resembl_lock() {
  if [[ -n "${lock_dir}" ]]; then
    rmdir -- "${lock_dir}"
  fi
}
if command -v flock >/dev/null 2>&1; then
  if ! { exec 9>>"${lock_file}"; } 2>/dev/null; then
    unwritable_parent
  fi
  flock 9
else
  # Stock macOS and Git Bash lack flock. Wait for the atomic directory lock.
  for ((waited = 0; waited < 120; waited++)); do
    if mkdir -- "${lock_file}.d" 2>/dev/null; then
      lock_dir="${lock_file}.d"
      break
    fi
    sleep 1
  done
  if [[ -z "${lock_dir}" ]]; then
    echo "ERROR: cannot acquire resembl install lock ${lock_file}.d" >&2
    exit 1
  fi
  trap release_resembl_lock EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
fi

# Never block the job on an interactive credential prompt (no TTY in CI).
export GIT_TERMINAL_PROMPT=0
# git-lfs smudge runs during clone, before the SHA check below. Export
# before the local probes too so every git child in this script shares
# the same LFS posture.
export GIT_LFS_SKIP_SMUDGE=1

# -c outranks repo config and the clone template.  core.hooksPath=/dev/null
# is not a directory, so git runs no hooks. Apply to every git child
# below (reuse probes and the network clone), not only the clone loop.
git_safe=(
  -c core.fsmonitor=
  -c core.hooksPath=/dev/null
  -c protocol.ext.allow=never
  -c core.sshCommand=ssh
  -c gpg.program=gpg
  -c filter.lfs.smudge=
  -c filter.lfs.process=
  -c filter.lfs.required=false
)

# Already installed at the CI pin: skip the network clone. Version alone is
# no pin (a moved tag can print the same ref); require HEAD == RESEMBL_SHA,
# matching the post-clone check below and the REUSED-* posture of the
# biome/bun/vnu helpers. An unreadable or non-git dest falls through to a
# fresh clone rather than reading as a warm hit.
if [[ -e "${dest}" || -L "${dest}" ]]; then
  if git "${git_safe[@]}" -C "${dest}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    have_sha="$(git "${git_safe[@]}" -C "${dest}" rev-parse HEAD 2>/dev/null || true)"
    if [[ "${have_sha}" == "${want_sha}" ]]; then
      echo "REUSED-resembl: ${ref} at ${want_sha} already at ${dest}; clone skipped"
      exit 0
    fi
  fi
fi

# Linked worktrees default ../resembl beside the worktree, not the primary
# clone. When dest is empty but the primary checkout's sibling already holds
# the CI pin, link it (same REUSED-* shape as the install helpers) instead of
# cloning a second copy — that is what `make doctor` / ensure-resembl already
# suggest via RESEMBL_DIR, and what the documented `make clone-resembl` step
# must do when followed literally.
if [[ ! -e "${dest}" && ! -L "${dest}" ]]; then
  common="$(git "${git_safe[@]}" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
  if [[ -z "${common}" ]]; then
    common="$(git "${git_safe[@]}" rev-parse --git-common-dir 2>/dev/null || true)"
    if [[ -n "${common}" && "${common}" != /* ]]; then
      # CDPATH='' (not CDPATH=): shellcheck SC1007 under enable=all.
      common="$(CDPATH='' cd -- "${common}" && pwd)"
    fi
  fi
  main=""
  case "${common}" in
    */.git) main="${common%/.git}" ;;
    *) main="" ;;
  esac
  if [[ -n "${main}" ]]; then
    candidate="$(CDPATH='' cd -- "${main}/.." && pwd)/resembl"
    # Split dirname/basename out of the cd subshell: nested $(...) inside
    # $(cd && pwd) trips shellcheck SC2312 under enable=all.
    dest_dir="$(dirname -- "${dest}")"
    dest_base="$(basename -- "${dest}")"
    dest_abs="$(CDPATH='' cd -- "${dest_dir}" && pwd)/${dest_base}"
    if [[ "${candidate}" != "${dest_abs}" && -e "${candidate}/pyproject.toml" ]]; then
      head_sha="$(git "${git_safe[@]}" -C "${candidate}" rev-parse HEAD 2>/dev/null || true)"
      if [[ "${head_sha}" == "${want_sha}" ]]; then
        if ln -s "${candidate}" "${dest}"; then
          echo "REUSED-resembl: ${ref} at ${want_sha} linked ${candidate} -> ${dest} (primary-checkout sibling; skipped second clone)"
          exit 0
        fi
        echo "WARNING: could not link primary-checkout sibling ${candidate} to ${dest}; cloning a second copy." >&2
      fi
    fi
  fi
fi

# Clone into a sibling so exhausted retries preserve dest and an accepted
# checkout can be renamed into place. mktemp -d, not a predictable
# ".resembl.clone.$$": the PID is guessable, so another local user could
# pre-plant a symlink there and the clone would land outside the sibling.
# The clone target is a child of the private staging dir: retry cleanup
# empties the child, never the staging dir itself, so the 0700 directory
# mktemp created (and its unpredictability) survive every attempt.
# A linked git worktree whose parent dir is not writable (common under
# agent worktree managers) fails mktemp with a bare "Permission denied";
# name the layout and the RESEMBL_DIR reuse path instead.
if ! staging_root="$(mktemp -d -- "$(dirname -- "${dest}")/.resembl.clone.XXXXXX" 2>/dev/null)"; then
  unwritable_parent
fi
staging="${staging_root}/checkout"

git_config_tmp=""
# Set around the dest publish below: a kill between ``rm -rf dest`` and
# ``mv staging dest`` must not also wipe staging_root, or neither the
# previous checkout nor the new clone survives.
_publish_displaced=0
cleanup() {
  if [[ -n "${git_config_tmp}" && -f "${git_config_tmp}" ]]; then
    rm -f -- "${git_config_tmp}"
  fi
  # Only into an absent dest: mv into a half-removed one nests the clone.
  if [[ "${_publish_displaced}" -eq 1 && -n "${staging:-}" && -e "${staging}" && ! -e "${dest}" ]]; then
    mv -- "${staging}" "${dest}" 2>/dev/null || true
  fi
  release_resembl_lock
  rm -rf -- "${staging_root}"
}
trap cleanup EXIT

if [[ -n "${token}" ]]; then
  # basic = base64("x-access-token:<token>"); tr strips the 76-col wrap base64
  # may add on some platforms (no -w0 on macOS/BSD).
  basic="$(printf 'x-access-token:%s' "${token}" | base64 | tr -d '\n')"
  # umask before mktemp.  A chmod afterwards would leave a window where the
  # new file is 0644 and a reader can open it.
  old_umask="$(umask)"
  umask 077
  git_config_tmp="$(mktemp)"
  umask "${old_umask}"
  chmod 600 "${git_config_tmp}"
  # GIT_CONFIG_GLOBAL points git at this file; argv stays free of the token.
  printf '%s\n' \
    '[http "https://github.com/"]' \
    "	extraheader = AUTHORIZATION: basic ${basic}" \
    >"${git_config_tmp}"
  export GIT_CONFIG_GLOBAL="${git_config_tmp}"
  unset basic
fi
unset token

for ((attempt = 1; attempt <= MAX_ATTEMPTS; attempt++)); do
  rm -rf -- "${staging}"
  if git "${git_safe[@]}" clone --depth 1 --branch "${ref}" -- \
      https://github.com/maci0/resembl.git "${staging}"; then
    got_sha="$(git "${git_safe[@]}" -C "${staging}" rev-parse HEAD)"
    if [[ "${got_sha}" != "${want_sha}" ]]; then
      echo "resembl ${ref} resolves to ${got_sha}, expected ${want_sha}" >&2
      exit 1
    fi
    _publish_displaced=1
    # Go writes its module cache read-only (resembl keeps one in .scratch/).
    chmod -R u+w -- "${dest}" 2>/dev/null || true
    rm -rf -- "${dest}"
    mv -- "${staging}" "${dest}"
    _publish_displaced=0
    # Name the cold install like REUSED-resembl above: a silent success
    # reads as a warm no-op while every job re-clones.
    echo "CLONED-resembl: ${ref} at ${got_sha} installed at ${dest}"
    exit 0
  fi
  rm -rf -- "${staging}"
  if [[ "${attempt}" -eq "${MAX_ATTEMPTS}" ]]; then
    echo "git clone resembl (${ref} -> ${dest}) failed after ${attempt} attempts" >&2
    exit 1
  fi
  sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
done
