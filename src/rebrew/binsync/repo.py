"""repo.py: the BinSync git repository behind a state directory.

BinSync keeps one branch per user, ``binsync/<user>``, created from the
``binsync/__root__`` commit, and reads a user's state from that branch's
``metadata.toml``.  rebrew is one such user:

* :func:`resolve_user` picks the one identity rebrew writes as: the
  ``metadata.toml`` ``user`` and the branch suffix are always the same name.
* :func:`checkout_user_branch` puts the working tree on rebrew's own branch
  before an export writes into it, so a push never lands on another user's
  branch.
* :func:`peer_refs` and :func:`peer_snapshot` expose every other user's branch
  as a read-only directory for import.

Every git call goes through :func:`rebrew.binsync.git.run_git`.
"""

from __future__ import annotations

import logging
import threading
from contextlib import contextmanager
from dataclasses import dataclass
lazy import hashlib
lazy import os
lazy import subprocess
lazy from collections.abc import Generator
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.binsync.git import GIT_NETWORK_TIMEOUT, one_line, run_git, validate_remote
lazy from rebrew.config import ProjectConfig
lazy from rebrew.utils import file_lock, remove_tree

log = logging.getLogger(__name__)


#: Per-state-dir thread locks paired with the sidecar ``flock`` for checkout,
#: export writes/commits, and worktree mutations. On Windows ``msvcrt.locking``
#: raises after a short retry instead of waiting for another thread of this
#: process, so :func:`file_lock`'s contract requires a companion thread lock
#: (same pairing as BinSync sync baselines and wineprefix init). Keyed by
#: resolved state dir so unrelated projects still pull in parallel. Reentrant:
#: :func:`export.export_state` holds the lock across checkout plus writes and
#: still calls :func:`checkout_user_branch`. Refcounted: the entry is
#: discarded when the last holder releases, so a long-lived process
#: touching many state dirs does not pin one lock per dir forever.
@dataclass(slots=True)
class _RepoGitLock:
    lock: threading.RLock
    count: int = 0


_REPO_GIT_THREAD_LOCKS: dict[str, _RepoGitLock] = {}
_REPO_GIT_THREAD_LOCKS_GUARD = threading.Lock()
_REPO_GIT_HELD = threading.local()


def _repo_git_thread_lock(state_dir: Path) -> threading.RLock:
    """Claim the in-process lock pairing with *state_dir*'s git flock.

    Each claim increments the entry refcount; the matching release is
    :func:`_release_repo_git_thread_lock`. The entry is discarded only at
    refcount zero, when no thread holds or waits on it: a waiter claimed
    before blocking, so its entry (and lock) outlives the holder's exit.
    """
    key = str(state_dir.resolve())
    with _REPO_GIT_THREAD_LOCKS_GUARD:
        entry = _REPO_GIT_THREAD_LOCKS.get(key)
        if entry is None:
            entry = _RepoGitLock(threading.RLock())
            _REPO_GIT_THREAD_LOCKS[key] = entry
        entry.count += 1
        return entry.lock


def _release_repo_git_thread_lock(state_dir: Path) -> None:
    """Release one claim from :func:`_repo_git_thread_lock`."""
    key = str(state_dir.resolve())
    with _REPO_GIT_THREAD_LOCKS_GUARD:
        entry = _REPO_GIT_THREAD_LOCKS.get(key)
        if entry is None:
            return
        entry.count -= 1
        if entry.count == 0:
            del _REPO_GIT_THREAD_LOCKS[key]


def _repo_git_lock_path(state_dir: Path) -> Path:
    """Sidecar flock path for *state_dir* git mutations (inside ``.git`` when present).

    Lives under ``.git`` so the lock never appears in the BinSync working tree
    as an untracked file on export. Falls back beside the state dir only when
    ``.git`` is missing or is a linked-worktree file.
    """
    git_meta = state_dir / ".git"
    if git_meta.is_dir():
        return git_meta / "rebrew-git.lock"
    return state_dir / ".rebrew-git.lock"


@contextmanager
def repo_git_locked(state_dir: Path) -> Generator[None]:
    """Hold thread + cross-process locks for checkout, export, and worktree mutations on *state_dir*.

    Export must keep this across checkout, artifact writes, and ``git commit``:
    releasing after checkout alone let a concurrent export or
    :func:`peer_snapshot` interleave mid-write and tear the working tree.
    Same-thread reentry on this state directory shares the outer sidecar lock.
    """
    lock = _repo_git_thread_lock(state_dir)
    try:
        held: dict[threading.RLock, int] | None = getattr(_REPO_GIT_HELD, "locks", None)
        if held is None:
            held = {}
            _REPO_GIT_HELD.locks = held
        pid = os.getpid()
        with lock:
            if held.get(lock) == pid:
                # A second file descriptor would block on this thread's own flock.
                yield
                return
            with file_lock(_repo_git_lock_path(state_dir)):
                held[lock] = pid
                try:
                    yield
                finally:
                    del held[lock]
    finally:
        _release_repo_git_thread_lock(state_dir)


#: The BinSync root branch (upstream resolves the state root from it).
ROOT_BRANCH = "binsync/__root__"

#: Prefix of every BinSync user branch.
BRANCH_PREFIX = "binsync/"

#: Repo-local git config key ``rebrew binsync init`` records the user under.
USER_CONFIG_KEY = "rebrew.user"

#: User name when neither ``--user``, the config, nor the state repo names one.
DEFAULT_USER = "rebrew"


def user_branch(user: str) -> str:
    """The BinSync branch that holds *user*'s state."""
    return f"{BRANCH_PREFIX}{user}"


def _probe_dir(state_dir: Path) -> Path:
    """The nearest existing directory at or above *state_dir* (git needs a cwd)."""
    for candidate in (state_dir, *state_dir.parents):
        if candidate.is_dir():
            return candidate
    return Path.cwd()


def validate_user(user: str, state_dir: Path) -> str:
    """Return *user* when ``binsync/<user>`` is a branch BinSync can use, else raise.

    BinSync rejects an empty name, a trailing ``/`` and ``__root__``, and
    names users by the last ``/`` component of the branch, so a ``/`` inside
    the name would split one user into two.  The rest is git's own branch-name
    rule (``git check-ref-format --branch``): no spaces, ``..``, ``~``, ``^``,
    ``:``, ``?``, ``*``, ``[``, ``\\``, control characters, or a ``.lock``
    suffix.

    Raises:
        ValueError: the name cannot be a BinSync user branch.

    """
    if not user or "/" in user or "__root__" in user:
        raise ValueError(
            f"invalid BinSync user {user!r}: it must be non-empty, contain no '/', "
            "and not name __root__; pass --user or set targets.<name>.binsync_user"
        )
    check = run_git(_probe_dir(state_dir), "check-ref-format", "--branch", user_branch(user))
    if check.returncode != 0:
        raise ValueError(
            f"invalid BinSync user {user!r}: {user_branch(user)!r} is not a valid git branch "
            "name; pass --user or set targets.<name>.binsync_user to a name without spaces"
        )
    return user


def is_binsync_repo(state_dir: Path) -> bool:
    """True when *state_dir* is a git repo with a ``binsync/__root__`` branch."""
    if not (state_dir / ".git").exists():
        return False
    probe = run_git(state_dir, "rev-parse", "--verify", "--quiet", f"refs/heads/{ROOT_BRANCH}")
    return probe.returncode == 0


def recorded_user(state_dir: Path) -> str:
    """The user ``rebrew binsync init`` recorded in the state repo, or ``""``."""
    if not (state_dir / ".git").exists():
        return ""
    result = run_git(state_dir, "config", "--local", "--get", USER_CONFIG_KEY)
    return result.stdout.strip() if result.returncode == 0 else ""


USER_HELP = (
    "BinSync user rebrew writes as (default: targets.<name>.binsync_user, "
    "the user 'rebrew binsync init' recorded, else rebrew)"
)


def resolve_user(cfg: Any, state_dir: Path, explicit: str | None = None) -> str:
    """The validated BinSync user rebrew writes as.

    Precedence: *explicit* (``--user``), ``targets.<name>.binsync_user``, the
    user ``rebrew binsync init`` recorded in the state repo, then
    :data:`DEFAULT_USER`.  ``git config user.name`` is never used: it is a
    person's display name, usually with spaces, and BinSync derives the
    branch from the same string.  A name that cannot be a BinSync user
    branch propagates as an error from validation.
    """
    configured = str(getattr(cfg, "binsync_user", "") or "")
    user = explicit or configured or recorded_user(state_dir) or DEFAULT_USER
    return validate_user(user, state_dir)


def current_branch(state_dir: Path) -> str:
    """The checked-out branch name, or ``""`` when detached or unborn."""
    result = run_git(state_dir, "symbolic-ref", "--quiet", "--short", "HEAD")
    return result.stdout.strip() if result.returncode == 0 else ""


def checkout_user_branch(state_dir: Path, user: str) -> None:
    """Check out ``binsync/<user>``, creating it from the root branch if absent.

    A working tree on another branch with uncommitted changes is refused: the
    checkout would carry that user's edits onto rebrew's branch. Serialized
    with :func:`peer_snapshot` and export writes via :func:`repo_git_locked`
    so a concurrent pull cannot remove a worktree or switch the main tree
    while an export holds the lock (checkout through commit). Safe to call
    while already holding :func:`repo_git_locked`.

    Raises:
        ValueError: the tree is dirty on another branch, or git failed.

    """
    own = user_branch(user)
    with repo_git_locked(state_dir):
        current = current_branch(state_dir)
        if current == own:
            return
        status = run_git(state_dir, "status", "--porcelain", "--untracked-files=no")
        if status.returncode != 0:
            raise ValueError(f"git status failed in {state_dir}: {one_line(status.stderr)}")
        if status.stdout.strip():
            raise ValueError(
                f"{state_dir} has uncommitted changes on {current or 'a detached HEAD'}; commit "
                f"or discard them before rebrew switches to {own}"
            )
        exists = run_git(
            state_dir, "rev-parse", "--verify", "--quiet", "--end-of-options", f"refs/heads/{own}"
        )
        # ``--end-of-options`` keeps a dash-led branch name (validated above,
        # refused here again at the sink) from parsing as a switch flag.
        # ``git switch`` takes the new-branch name as ``-c``'s value, so the
        # create form guards the start point, not the name.
        args = (
            ("switch", "-q", "--end-of-options", own)
            if exists.returncode == 0
            else ("switch", "-q", "-c", own, "--end-of-options", ROOT_BRANCH)
        )
        switched = run_git(state_dir, *args)
        if switched.returncode != 0:
            raise ValueError(
                f"git checkout {own} failed: {one_line(switched.stderr or switched.stdout)}"
            )


def peer_refs(state_dir: Path, user: str, remote: str = "origin") -> dict[str, str]:
    """``{peer_user: ref}`` for every BinSync user branch other than *user*.

    Like BinSync's own ref selection, a remote-tracking ``<remote>/binsync/<u>``
    wins over the local branch of the same user, so a fetched peer is read at
    its fetched tip.

    Raises:
        ValueError: git cannot list the refs.

    """
    remote = validate_remote(remote)
    listing = run_git(
        state_dir,
        "for-each-ref",
        "--format=%(refname)",
        f"refs/heads/{BRANCH_PREFIX}",
        f"refs/remotes/{remote}/{BRANCH_PREFIX}",
    )
    if listing.returncode != 0:
        raise ValueError(f"git for-each-ref failed: {one_line(listing.stderr)}")
    refs: dict[str, str] = {}
    for ref in listing.stdout.split():
        name = ref.rsplit("/", 1)[1]
        if name in {"__root__", user}:
            continue
        if name not in refs or ref.startswith("refs/remotes/"):
            refs[name] = ref
    return dict(sorted(refs.items()))


def fetch_peers(state_dir: Path, remote: str) -> subprocess.CompletedProcess[str] | None:
    """Fetch every ``binsync/*`` branch of *remote* into its tracking refs.

    Returns ``None`` when the repo has no such remote (a local-only state
    repo), else git's result.  Only tracking refs move: no local branch,
    index or working tree changes.  An unsafe *remote* never reaches
    ``git fetch``: validation rejects it first.
    """
    remote = validate_remote(remote)
    remotes = run_git(state_dir, "remote")
    if remote not in remotes.stdout.split():
        return None
    refspec = f"+refs/heads/{BRANCH_PREFIX}*:refs/remotes/{remote}/{BRANCH_PREFIX}*"
    return run_git(
        state_dir, "fetch", "--prune", "--", remote, refspec, timeout=GIT_NETWORK_TIMEOUT
    )


def _peer_dir(cfg: ProjectConfig, state_dir: Path, peer: str) -> Path:
    """Stable project-local directory a peer's branch is checked out into.

    Stable per (state dir, peer) so the sync baseline keyed by that path is
    the per-peer baseline. *peer* joins as one path component only: a ref
    suffix carrying ``/``, ``..`` or an absolute path would point the
    ``worktree add``/``rmtree`` pair at a directory outside the peers
    root, so it is refused here, at the sink, whatever its source.
    """
    if not peer or peer in {".", ".."} or "/" in peer or "\\" in peer or "\x00" in peer:
        raise ValueError(f"invalid BinSync peer name: {peer!r}")
    key = hashlib.sha256(
        str(state_dir.resolve()).encode("utf-8", errors="surrogateescape")
    ).hexdigest()[:16]
    root = Path(getattr(cfg, "root", None) or Path(cfg.reversed_dir).parent)
    peers_root = root / ".rebrew" / "sync" / "peers" / key
    path = peers_root / peer
    if path.parent != peers_root:
        raise ValueError(f"invalid BinSync peer name: {peer!r}")
    return path


def _remove_worktree(state_dir: Path, path: Path) -> None:
    """Drop a peer worktree and its registration; a missing one is fine."""
    run_git(state_dir, "worktree", "remove", "--force", str(path))
    if path.exists():
        # Worktrees hold git pack files (read-only 0444); a bare rmtree
        # strands them on Windows, where DeleteFile honors the bit.
        remove_tree(path)
    run_git(state_dir, "worktree", "prune")


@contextmanager
def peer_snapshot(cfg: ProjectConfig, state_dir: Path, peer: str, ref: str) -> Generator[Path]:
    """Check out *ref* detached into the peer's directory for the duration.

    The state dir's own branch, index and working tree are untouched.
    Holds the per-repo git lock for the whole snapshot so a concurrent pull
    or export cannot ``worktree remove`` the same path (or switch the main
    tree) while the caller is reading it.

    Raises:
        ValueError: git cannot create the worktree.

    """
    path = _peer_dir(cfg, state_dir, peer)
    path.parent.mkdir(parents=True, exist_ok=True)
    with repo_git_locked(state_dir):
        _remove_worktree(state_dir, path)
        added = run_git(
            state_dir, "worktree", "add", "--detach", "--force", str(path), "--end-of-options", ref
        )
        if added.returncode != 0:
            raise ValueError(
                f"git worktree add {ref} failed: {one_line(added.stderr or added.stdout)}"
            )
        try:
            yield path
        finally:
            _remove_worktree(state_dir, path)
