"""Git invocations for BinSync state directories.

Build argv with :func:`git_argv` to override selected repo-local execution
settings. :func:`run_git` runs the command in a dedicated process group and
ends the group on timeout. The serializer shares these helpers with the
CLI commands.
"""

from __future__ import annotations

import logging
lazy import os
lazy import subprocess
lazy from pathlib import Path

lazy from rebrew.utils import run_process_group

log = logging.getLogger(__name__)

#: Seconds any single git invocation may run.
_GIT_TIMEOUT = 30

#: Remote transfers get a longer timeout than local Git probes. A timed-out
#: transfer may have reached the remote before the client received its result.
GIT_NETWORK_TIMEOUT = 600

#: Repo-local git settings that execute a program. Command-line ``-c`` outranks
#: ``.git/config``. The transport/credential environment variables below outrank
#: or bypass those pins (``GIT_SSH_COMMAND`` over ``core.sshCommand``,
#: ``GIT_EXTERNAL_DIFF``/``GIT_PAGER`` over their config keys), so
#: :func:`_git_env` strips them from every git child instead of inheriting
#: whatever the calling process exported: a wrapper script or CI job that
#: exports ``GIT_SSH_COMMAND=evil`` must not turn a state-directory push into
#: arbitrary command execution.
_GIT_ENV_STRIPPED: tuple[str, ...] = (
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_SSH_VARIANT",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_PROXY_COMMAND",
)


def _git_env() -> dict[str, str]:
    """The environment for a git child: the caller's, minus command-executing keys."""
    return {key: value for key, value in os.environ.items() if key not in _GIT_ENV_STRIPPED}


_GIT_EXEC_OVERRIDES: tuple[str, ...] = (
    "core.fsmonitor=",
    f"core.hooksPath={os.devnull}",
    "protocol.ext.allow=never",
    "core.sshCommand=ssh",
    "gpg.program=gpg",
)

#: Commit identity every rebrew BinSync commit carries, pinned on the argv so a
#: commit never inherits the operator's global ``user.name``/``user.email``:
#: that name and address would ride into a state repo the analyst pushes to
#: peers (``rebrew binsync push``) or shares as a tree, which is personal data
#: the export has no need to disclose.  ``-c`` outranks repo-local and global
#: config alike, so a state dir ``binsync init`` created before this pin, or one
#: received from a peer, commits as rebrew too.
_COMMIT_IDENTITY_OVERRIDES: tuple[str, ...] = (
    "user.name=rebrew",
    "user.email=rebrew@binsync.local",
)

#: Repo-local config keys a received state directory may set.  A ``-c`` pin cannot
#: cover a driver name the sender chooses (``filter.<name>.clean``,
#: ``merge.<name>.driver``), nor ``credential.helper``, ``remote.<name>.uploadpack``,
#: ``core.gitProxy`` and the like, so a state directory setting anything else is refused.
_LOCAL_KEYS: frozenset[str] = frozenset(
    {
        "core.repositoryformatversion",
        "core.filemode",
        "core.bare",
        "core.logallrefupdates",
        "core.ignorecase",
        "core.precomposeunicode",
        "core.symlinks",
        "core.autocrlf",
        "core.eol",
        "core.quotepath",
        "extensions.objectformat",
        "user.name",
        "user.email",
        "rebrew.user",
        # Neutralized by the :data:`_GIT_EXEC_OVERRIDES` pins on every call.
        *(item.partition("=")[0].lower() for item in _GIT_EXEC_OVERRIDES),
    }
)
#: ``(section, key)`` of the named-subsection keys allowed: ``remote.<name>.url``.
_LOCAL_SUBSECTION_KEYS: frozenset[tuple[str, str]] = frozenset(
    {
        ("remote", "url"),
        ("remote", "pushurl"),
        ("remote", "fetch"),
        ("branch", "remote"),
        ("branch", "merge"),
    }
)
#: Commands run before a state directory is a repository, or that only read or set config.
_NO_REPO_COMMANDS = frozenset({"--version", "init", "config", "check-ref-format"})


def _program_settings(directory: Path) -> str:
    """The first repo-local setting of *directory* that can make git run a program; ``""`` when none.

    A config key outside :data:`_LOCAL_KEYS` and :data:`_LOCAL_SUBSECTION_KEYS`, or a
    non-empty ``info/attributes`` (which selects filter and merge drivers from inside
    ``.git``).  Listing config and resolving a path run no program.
    """
    listed = _plain_git(directory, "config", "--local", "--list", "--name-only")
    if listed.returncode != 0:
        return ""  # no repository, or no local config
    for name in listed.stdout.split():
        section, _, rest = name.lower().partition(".")
        subsection, _, key = rest.rpartition(".")
        if name.lower() in _LOCAL_KEYS or (subsection and (section, key) in _LOCAL_SUBSECTION_KEYS):
            continue
        return f"its git config sets {name}"
    path = _plain_git(directory, "rev-parse", "--git-path", "info/attributes").stdout.strip()
    attributes = directory / path if path else None
    if attributes is not None and attributes.is_file() and attributes.read_bytes().strip():
        return "its info/attributes is not empty"
    return ""


def _plain_git(directory: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """A local git query with the :func:`git_argv` pins, never raising."""
    try:
        return run_process_group(
            git_argv(directory, *args),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=_GIT_TIMEOUT,
            env=_git_env(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess([], 1, "", str(exc))


def one_line(text: str) -> str:
    """Collapse *text* to one sanitized line for an error message."""
    return " ".join(text.split())


def git_argv(directory: Path, *args: str) -> list[str]:
    """``git -C directory`` argv that ignores repo-local execution config.

    A BinSync state directory is a git repo the analyst may have received as a
    tree, not via ``git clone``. ``core.fsmonitor``, ``.git/hooks``,
    ``core.sshCommand``, ``gpg.program``, and an ``ext::`` remote run on
    add, commit, checkout, and pull.
    """
    cmd = ["git"]
    for item in _GIT_EXEC_OVERRIDES:
        cmd.extend(("-c", item))
    # ``commit`` only: reading an existing commit's author (``log``) must keep
    # reporting who actually made it, and a pin on every call would rewrite
    # that history in the output.
    if args and args[0] == "commit":
        for item in _COMMIT_IDENTITY_OVERRIDES:
            cmd.extend(("-c", item))
    cmd.extend(("-C", str(directory)))
    cmd.extend(args)
    return cmd


def validate_remote(remote: str) -> str:
    """Return *remote* when it is safe to pass to ``git fetch``/``git push``.

    A leading ``-`` makes git parse the value as an option rather than a
    remote: ``--upload-pack=<cmd>`` (fetch) and ``--receive-pack=<cmd>``
    (push) run an arbitrary command.  A ``<scheme>::`` remote (``ext::``,
    ``fd::``) is git's command-execution transport (``ext::sh -c …`` runs
    the command).  Spaces and control characters enable option smuggling
    and NUL truncation.  ``..`` enables refspec/path confusion.  A leading
    ``+`` is a force-push refspec prefix.  A leading/trailing space would
    let a wrapper split the value into an option.  ``--remote`` is operator
    input (a wrapper script can also supply it), so the argv is built with a
    ``--`` separator as a backstop, but rejecting the shape here means a
    mistyped option is a clear error instead of git's "strange pathname"
    diagnostic.

    Raises:
        ValueError: the name is empty, starts with ``-`` or ``+``, contains
            spaces or control characters, contains ``..``, or uses a
            command transport.
    """
    if not remote or not remote.strip():
        raise ValueError("invalid git remote: it must be non-empty")
    if remote.startswith("-"):
        raise ValueError(
            f"invalid git remote {remote!r}: a remote must not start with '-'; "
            "pass a configured remote name or a URL"
        )
    if remote.startswith("+"):
        raise ValueError(
            f"invalid git remote {remote!r}: a remote must not start with '+'; "
            "a leading '+' is a force-update refspec"
        )
    if remote != remote.strip():
        raise ValueError(f"invalid git remote {remote!r}: no leading or trailing whitespace")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in remote):
        raise ValueError(f"invalid git remote {remote!r}: control characters are not allowed")
    if " " in remote or "\t" in remote:
        raise ValueError(f"invalid git remote {remote!r}: spaces are not allowed")
    if ".." in remote:
        raise ValueError(f"invalid git remote {remote!r}: '..' is not allowed")
    # ``ext::`` / ``fd::`` and any other ``<transport>::`` command transport.
    # The check runs after the space check so ``ext::sh -c …`` is caught
    # as a transport even when it also contains spaces.
    if "::" in remote:
        raise ValueError(
            f"invalid git remote {remote!r}: a '<transport>::' remote would run a command"
        )
    return remote


def run_git(
    directory: Path, *args: str, timeout: float = _GIT_TIMEOUT
) -> subprocess.CompletedProcess[str]:
    """Run ``git -C directory <args>`` without raising on a non-zero exit.

    Group-killed: a ``push``/``pull`` over ssh spawns an ``ssh`` child, and a
    plain ``subprocess.run`` timeout SIGKILLs only ``git`` itself, so the ssh
    transport (and the remote session it holds) outlives the call.  A failure
    to spawn, run, or finish comes back as a nonzero ``CompletedProcess``.

    ``timeout`` defaults to :data:`_GIT_TIMEOUT`, sized for a local probe; a
    remote transfer must pass :data:`GIT_NETWORK_TIMEOUT`.

    ``surrogateescape``, like every other hash of process and path text here:
    a state-dir file name or config value is not required to be valid UTF-8,
    and the platform default decode either mojibakes it or raises
    ``UnicodeDecodeError`` — a ``ValueError``, so it escaped the handler
    below and killed the command.
    """
    argv = git_argv(directory, *args)
    if args and args[0] not in _NO_REPO_COMMANDS:
        refused = _program_settings(directory)
        if refused:
            return subprocess.CompletedProcess(
                argv,
                1,
                "",
                f"refusing the state directory {directory}: {refused}, which can make git run "
                "a program; remove it",
            )
    try:
        return run_process_group(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=timeout,
            env=_git_env(),
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(argv, 127, "", "git not found")
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("git invocation failed", exc_info=True)
        return subprocess.CompletedProcess(argv, 1, "", str(exc))
