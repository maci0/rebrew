"""Tests for rebrew.binsync.init: the BinSync git envelope.

Runs real ``git`` (skipped when git is absent).  The command writes the
``binsync/__root__`` root commit and the ``binsync/<user>`` branch upstream
BinSync's Client resolves.
"""

from __future__ import annotations

import os
import select
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from cli_json import cli_payload, undocumented_members
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.binsync.git import git_argv, run_git, validate_remote
from rebrew.binsync.repo import fetch_peers
from rebrew.utils import md5_file

runner = CliRunner()

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

_BINARY = b"MZ\x90\x00" + bytes(range(64))

#: Seconds a killed process may take to disappear from the process table.
#: Generous: the bounded poll still fails a wedged child, while a runner under
#: heavy parallel load (full suite plus other jobs) may need more than a few
#: seconds to reap the group.
_EXIT_POLL_SECONDS = 30.0


def _wait_for_exit(pid: int, starttime: str | None = None) -> bool:
    """True once *pid* no longer names the started process.

    Polls instead of sampling once: a killed process can sit in the table for
    a moment before the group kill finishes with it, and a loaded machine
    widens that window. A zombie counts as gone (the kernel released every
    resource the group-kill controls), and a different start time means the
    pid was reused after it was reaped.
    """
    deadline = time.monotonic() + _EXIT_POLL_SECONDS
    proc_stat = Path(f"/proc/{pid}/stat")
    while time.monotonic() < deadline:
        try:
            text = proc_stat.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            try:
                os.kill(pid, 0)
            except OSError:
                return True
            time.sleep(0.05)
            continue
        except OSError:
            return True
        fields = text.rsplit(")", 1)[-1].split()
        if fields and fields[0] == "Z":
            return True
        if starttime is not None and len(fields) > 19 and fields[19] != starttime:
            return True
        time.sleep(0.05)
    return False


def _git(state: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(state), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _make_project(tmp_path: Path, *, write_binary: bool = True) -> Path:
    (tmp_path / "rebrew-project.toml").write_text(
        "[project]\nname = 'probe'\ndefault_target = 'A'\n"
        "[compiler]\nprofile = 'msvc-6.0'\ncommand = 'CL.EXE'\n"
        "[targets.A]\nbinary = 'a.exe'\nreversed_dir = 'src/a'\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "a").mkdir(parents=True)
    if write_binary:
        (tmp_path / "a.exe").write_bytes(_BINARY)
    return tmp_path


def _invoke(state: Path, *extra: str) -> Any:
    return runner.invoke(app, ["binsync", "init", str(state), *extra], catch_exceptions=False)


class TestInit:
    def test_creates_root_and_user_branches(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        monkeypatch.chdir(tmp_path)

        result = _invoke(state, "--user", "tester", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        digest = md5_file(tmp_path / "a.exe")
        assert payload == {
            "state_dir": str(state.resolve()),
            "target": "A",
            "user": "tester",
            "binary_hash": digest,
            "root_branch": "binsync/__root__",
            "user_branch": "binsync/tester",
            "dry_run": False,
        }
        assert _git(state, "show", "binsync/__root__:binary_hash").stdout == digest
        assert _git(state, "show", "binsync/__root__:.gitignore").stdout == ".git/*\n"
        branches = _git(state, "branch", "--list", "--format=%(refname:short)").stdout.split()
        assert "binsync/__root__" in branches
        assert undocumented_members(payload, "binsync init") == []
        assert "binsync/tester" in branches
        assert _git(state, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == "binsync/tester"
        # Writable: BinSync's own commits rewrite the state files on this tree.
        assert (state / "binary_hash").stat().st_mode & 0o200
        assert _git(state, "config", "--local", "rebrew.user").stdout.strip() == "tester"

    def test_running_twice_converges(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        monkeypatch.chdir(tmp_path)
        first = _invoke(state, "--user", "tester", "--json")
        assert first.exit_code == 0, first.output
        refs = _git(state, "show-ref").stdout
        second = _invoke(state, "--user", "tester", "--json")
        assert second.exit_code == 0, second.output
        assert second.output == first.output
        assert _git(state, "show-ref").stdout == refs
        assert _git(state, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == "binsync/tester"

    @pytest.fixture(scope="class")
    @classmethod
    def init_template(cls, tmp_path_factory: pytest.TempPathFactory) -> Path:
        root = tmp_path_factory.mktemp("binsync_init_tpl")
        _make_project(root)
        with pytest.MonkeyPatch.context() as mp:
            mp.chdir(root)
            assert _invoke(root / "state", "--user", "tester").exit_code == 0
        return root

    def _copy_initialized(
        self, template: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> Path:
        shutil.copytree(template, tmp_path, dirs_exist_ok=True)
        monkeypatch.chdir(tmp_path)
        return tmp_path / "state"

    def test_rerun_recovers_missing_user_branch(
        self, init_template: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A crash after the root commit leaves no user branch; a rerun adds it."""
        state = self._copy_initialized(init_template, tmp_path, monkeypatch)
        _git(state, "checkout", "-q", "binsync/__root__")
        _git(state, "branch", "-q", "-D", "binsync/tester")

        result = _invoke(state, "--user", "tester")
        assert result.exit_code == 0, result.output
        assert _git(state, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == "binsync/tester"
        assert (
            _git(state, "rev-parse", "binsync/tester").stdout
            == _git(state, "rev-parse", "binsync/__root__").stdout
        )

    def test_second_user_branches_from_root(
        self, init_template: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state = self._copy_initialized(init_template, tmp_path, monkeypatch)
        root = _git(state, "rev-parse", "binsync/__root__").stdout

        result = _invoke(state, "--user", "alice")
        assert result.exit_code == 0, result.output
        assert _git(state, "rev-parse", "binsync/__root__").stdout == root
        assert _git(state, "rev-parse", "binsync/alice").stdout == root
        assert _git(state, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == "binsync/alice"

    def test_rerun_with_other_binary_errors(
        self, init_template: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state = self._copy_initialized(init_template, tmp_path, monkeypatch)
        (tmp_path / "a.exe").write_bytes(_BINARY + b"\x00")

        result = _invoke(state, "--user", "tester", "--json")
        assert result.exit_code != 0
        assert "binary_hash does not match" in result.output

    def test_missing_binary_errors(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path, write_binary=False)
        state = tmp_path / "state"
        monkeypatch.chdir(tmp_path)
        result = _invoke(state, "--user", "tester", "--json")
        assert result.exit_code != 0
        assert "target binary not found" in result.output

    def test_dry_run_leaves_no_git(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        monkeypatch.chdir(tmp_path)
        result = _invoke(state, "--user", "tester", "--dry-run", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["dry_run"] is True
        assert payload["user_branch"] == "binsync/tester"
        assert not (state / ".git").exists()

    def test_preexisting_files_stay_untracked(self, tmp_path: Path, monkeypatch) -> None:
        """The root commit adds only .gitignore and binary_hash, never -A."""
        _make_project(tmp_path)
        state = tmp_path / "state"
        (state / "functions").mkdir(parents=True)
        (state / "functions" / "foo.toml").write_text("x = 1\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)

        result = _invoke(state, "--user", "tester", "--json")
        assert result.exit_code == 0, result.output
        status = _git(state, "status", "--porcelain", "--untracked-files=all").stdout.splitlines()
        foo = [line for line in status if "functions/foo.toml" in line]
        assert foo and foo[0].startswith("??")
        tree = _git(state, "show", "--pretty=format:", "--name-only", "binsync/__root__").stdout
        assert "functions/foo.toml" not in tree
        assert ".gitignore" in tree
        assert "binary_hash" in tree

    @pytest.mark.parametrize("dry_run", [False, True])
    def test_a_repository_with_commits_is_refused_unchanged(
        self, tmp_path: Path, monkeypatch, dry_run: bool
    ) -> None:
        """The orphan root commit kept the repository's index: its files went to the BinSync remote."""
        _make_project(tmp_path)
        _git(tmp_path, "init", "-q")
        _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@e", "add", "-A")
        _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-q", "-m", "work")
        (tmp_path / ".gitignore").write_text("build/\n", encoding="utf-8")
        before = (_git(tmp_path, "rev-parse", "HEAD").stdout, _git(tmp_path, "branch").stdout)
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, "--user", "tester", *(["--dry-run"] if dry_run else []))

        assert result.exit_code != 0
        assert "already a git repository" in result.output
        assert (
            _git(tmp_path, "rev-parse", "HEAD").stdout,
            _git(tmp_path, "branch").stdout,
        ) == before
        assert (tmp_path / ".gitignore").read_text(encoding="utf-8") == "build/\n"
        assert not (tmp_path / "binary_hash").exists()

    def test_a_repository_with_staged_files_is_refused(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        state.mkdir()
        _git(state, "init", "-q")
        (state / "notes.c").write_text("int notes;\n", encoding="utf-8")
        _git(state, "add", "notes.c")
        monkeypatch.chdir(tmp_path)

        result = _invoke(state, "--user", "tester")

        assert result.exit_code != 0
        assert "already a git repository" in result.output
        assert _git(state, "branch", "--list").stdout == ""

    def test_an_existing_gitignore_is_not_replaced(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        state.mkdir()
        (state / ".gitignore").write_text("secret.key\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)

        result = _invoke(state, "--user", "tester")

        assert result.exit_code != 0
        assert ".gitignore" in result.output
        assert (state / ".gitignore").read_text(encoding="utf-8") == "secret.key\n"
        assert not (state / ".git").exists()

    def test_a_rerun_completes_an_init_interrupted_before_the_root_commit(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """The root files written and staged, no commit yet: what init itself leaves is not foreign."""
        _make_project(tmp_path)
        state = tmp_path / "state"
        state.mkdir()
        _git(state, "init", "-q")
        (state / ".gitignore").write_text(".git/*\n", encoding="utf-8")
        (state / "binary_hash").write_text(md5_file(tmp_path / "a.exe"), encoding="utf-8")
        _git(state, "add", "--", ".gitignore", "binary_hash")
        monkeypatch.chdir(tmp_path)

        result = _invoke(state, "--user", "tester")

        assert result.exit_code == 0, result.output
        tree = _git(state, "show", "--pretty=format:", "--name-only", "binsync/__root__")
        assert sorted(tree.stdout.split()) == [".gitignore", "binary_hash"]

    def test_a_fresh_state_directory_inside_a_repository_is_initialized(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """The documented flow, ``.binsync`` in the project, gets its own repository."""
        _make_project(tmp_path)
        _git(tmp_path, "init", "-q")
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path / ".binsync", "--user", "tester")

        assert result.exit_code == 0, result.output
        tree = _git(
            tmp_path / ".binsync", "show", "--pretty=format:", "--name-only", "binsync/__root__"
        )
        assert sorted(tree.stdout.split()) == [".gitignore", "binary_hash"]


class TestInitUser:
    """One validated BinSync user names both ``metadata.toml`` and the branch."""

    def test_user_with_spaces_is_refused_before_any_git(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        monkeypatch.chdir(tmp_path)
        result = _invoke(state, "--user", "Marcel W. Wysocki", "--json")
        assert result.exit_code == 2, result.output
        assert "invalid BinSync user 'Marcel W. Wysocki'" in cli_payload(result)["error"]
        assert not (state / ".git").exists()

    @pytest.mark.parametrize("user", ["a/b", "__root__", "x..y", "bad~name"])
    def test_names_binsync_cannot_branch_are_refused(
        self, tmp_path: Path, monkeypatch, user: str
    ) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = _invoke(tmp_path / "state", "--user", user, "--json")
        assert result.exit_code == 2, result.output
        assert "invalid BinSync user" in cli_payload(result)["error"]

    def test_default_ignores_git_user_name(self, tmp_path: Path, monkeypatch) -> None:
        """A person's ``git config user.name`` has spaces; the default is ``rebrew``."""
        _make_project(tmp_path)
        gitconfig = tmp_path / "gitconfig"
        gitconfig.write_text("[user]\n\tname = Marcel W. Wysocki\n", encoding="utf-8")
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(gitconfig))
        state = tmp_path / "state"
        state.mkdir()
        monkeypatch.chdir(tmp_path)
        result = _invoke(state, "--json")
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["user_branch"] == "binsync/rebrew"
        assert _git(state, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == "binsync/rebrew"

    def test_configured_user_is_the_default(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        cfg = tmp_path / "rebrew-project.toml"
        cfg.write_text(
            cfg.read_text(encoding="utf-8") + "binsync_user = 'decomp'\n", encoding="utf-8"
        )
        state = tmp_path / "state"
        monkeypatch.chdir(tmp_path)
        result = _invoke(state, "--json")
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["user"] == "decomp"


class TestGitExecOverrides:
    def test_argv_pins_repo_local_exec_config(self) -> None:
        argv = git_argv(Path("/tmp/state"), "pull", "--ff-only")
        assert argv[0] == "git"
        assert "core.fsmonitor=" in argv
        assert "core.hooksPath=/dev/null" in argv
        assert "protocol.ext.allow=never" in argv
        assert "core.sshCommand=ssh" in argv
        assert "gpg.program=gpg" in argv
        assert argv[-3:] == [str(Path("/tmp/state")), "pull", "--ff-only"]

    @pytest.mark.parametrize(
        ("variable", "url"),
        [
            ("GIT_SSH_COMMAND", "ssh://example.invalid/x"),
            ("GIT_SSH", "ssh://example.invalid/x"),
            ("GIT_PROXY_COMMAND", "git://example.invalid/x"),
        ],
    )
    def test_operator_transport_runs_and_the_tree_ssh_command_does_not(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variable: str, url: str
    ) -> None:
        state = tmp_path / "state"
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        marker = tmp_path / "ran"
        scripts = {}
        for name in ("operator", "tree"):
            scripts[name] = tmp_path / name
            scripts[name].write_text(f"#!/bin/sh\necho {name} >> {marker}\nexit 1\n")
            scripts[name].chmod(0o755)
        subprocess.run(
            ["git", "-C", str(state), "config", "core.sshCommand", str(scripts["tree"])],
            check=True,
        )
        # The other transport variables must not shadow the one under test:
        # an ambient ``GIT_SSH_COMMAND`` (deploy key on this host) outranks
        # ``GIT_SSH`` in git's own precedence and in ``_git_env`` alike, so
        # the ``GIT_SSH`` case silently tested the ambient command instead.
        for name in ("GIT_SSH", "GIT_SSH_COMMAND", "GIT_PROXY_COMMAND"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv(variable, str(scripts["operator"]))
        result = run_git(state, "ls-remote", url)
        assert result.returncode != 0
        assert set(marker.read_text().split()) == {"operator"}

    def test_operator_askpass_reaches_git(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.binsync.git as binsync_git

        for name in ("GIT_ASKPASS", "SSH_ASKPASS"):
            monkeypatch.setenv(name, f"/operator/{name}")
        seen: list[dict[str, str]] = []

        def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            seen.append(kwargs["env"])
            return subprocess.CompletedProcess(argv, 0, "", "")

        monkeypatch.setattr(binsync_git, "run_process_group", run)
        run_git(tmp_path, "--version")
        (env,) = seen
        assert env["GIT_ASKPASS"] == "/operator/GIT_ASKPASS"
        assert env["SSH_ASKPASS"] == "/operator/SSH_ASKPASS"

    def test_run_git_does_not_run_fsmonitor_or_hooks(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        state.mkdir()
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        marker = tmp_path / "pwned"
        script = tmp_path / "pwn.sh"
        script.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
        script.chmod(0o755)
        subprocess.run(
            ["git", "-C", str(state), "config", "core.fsmonitor", str(script)], check=True
        )
        subprocess.run(["git", "-C", str(state), "config", "user.email", "t@example"], check=True)
        subprocess.run(["git", "-C", str(state), "config", "user.name", "t"], check=True)
        hook = state / ".git" / "hooks" / "pre-commit"
        hook.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
        hook.chmod(0o755)
        (state / "f").write_text("x\n", encoding="utf-8")

        add = run_git(state, "add", "--", "f")
        assert add.returncode == 0, add.stderr
        commit = run_git(state, "commit", "-q", "-m", "m")
        assert commit.returncode == 0, commit.stderr
        assert not marker.exists()

    def test_commit_never_inherits_the_operator_identity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A state dir a peer sent (or one built before the pin) carries no
        repo-local identity; the commit must not fall back to the operator's
        global ``user.name``/``user.email``, which ``binsync push`` then
        publishes to every peer."""
        state = tmp_path / "state"
        state.mkdir()
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        gitconfig = tmp_path / "gitconfig"
        gitconfig.write_text(
            "[user]\n\tname = Jane Doe\n\temail = jane.doe@real.example\n", encoding="utf-8"
        )
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(gitconfig))
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
        (state / "f").write_text("x\n", encoding="utf-8")

        assert run_git(state, "add", "--", "f").returncode == 0
        assert run_git(state, "commit", "-q", "-m", "m").returncode == 0
        author = run_git(state, "log", "-1", "--format=%an <%ae> | %ce")
        assert author.stdout.strip() == "rebrew <rebrew@binsync.local> | rebrew@binsync.local"
        assert "jane.doe" not in author.stdout


class TestRunGitDecoding:
    """run_git decodes with an explicit utf-8/surrogateescape, not the
    platform default: a state-dir name or config value is not required to be
    valid UTF-8, and a locale-default decode either mojibakes it or raises a
    UnicodeDecodeError the caller cannot catch."""

    def test_non_utf8_output_survives_as_surrogates(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        state.mkdir()
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        raw = b"caf\xe9"
        # Bytes argv: a str argument would reach git UTF-8 encoded, and the
        # point is a value that is not valid UTF-8 in the first place.
        subprocess.run(
            [b"git", b"-C", os.fsencode(state), b"config", b"user.name", raw], check=True
        )

        result = run_git(state, "config", "user.name")
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip().encode("utf-8", "surrogateescape") == raw


class TestRunGitGuardFailsClosed:
    """A guard listing that never ran must refuse, not pass: the git-config
    scan in ``run_git`` exists to distrust a received state directory, so a
    wedged git (timeout kill, spawn failure) reporting an empty key list
    must not read as "no program settings"."""

    def test_failed_config_listing_refuses_the_command(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.binsync.git as git_mod

        state = tmp_path / "state"
        state.mkdir()
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        subprocess.run(
            ["git", "-C", str(state), "config", "core.fsmonitor", "/bin/evil"], check=True
        )

        def boom(argv, **kwargs):  # type: ignore[no-untyped-def]
            raise OSError("git wedged")

        monkeypatch.setattr(git_mod, "run_process_group", boom)
        result = run_git(state, "add", "--", "f")
        assert result.returncode == 1
        assert "could not be listed" in result.stderr

    def test_clean_listing_still_refuses_program_settings(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        state.mkdir()
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        subprocess.run(
            ["git", "-C", str(state), "config", "credential.helper", "/bin/evil"], check=True
        )
        result = run_git(state, "add", "--", "f")
        assert result.returncode == 1
        assert "credential.helper" in result.stderr

    def test_failed_rev_parse_refuses_the_command(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.binsync.git as git_mod

        state = tmp_path / "state"
        state.mkdir()
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        real = git_mod.run_process_group

        def flaky(argv, **kwargs):  # type: ignore[no-untyped-def]
            if "rev-parse" in argv:
                raise OSError("git wedged")
            return real(argv, **kwargs)

        monkeypatch.setattr(git_mod, "run_process_group", flaky)
        result = run_git(state, "add", "--", "f")
        assert result.returncode == 1
        assert "info/attributes" in result.stderr


class TestRunGitProcessGroup:
    """run_git kills the whole process group: an ``ssh`` transport spawned by
    a push/pull would otherwise outlive the timed-out call."""

    def test_group_killed_on_timeout(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.binsync.git as git_mod

        seen: dict[str, Any] = {}

        def _run(argv, **kwargs):  # type: ignore[no-untyped-def]
            # The guard probes (config listing, rev-parse) answer cleanly
            # for this non-repository tmp dir; only the push itself times
            # out, which is the transport this test exercises.
            if argv[13:14] == ["config"]:
                return subprocess.CompletedProcess(argv, 1, "", "")
            if argv[13:14] == ["rev-parse"]:
                return subprocess.CompletedProcess(argv, 0, "info/attributes\n", "")
            seen["argv"] = argv
            seen["kwargs"] = kwargs
            raise subprocess.TimeoutExpired(cmd=argv, timeout=kwargs["timeout"])

        monkeypatch.setattr(git_mod, "run_process_group", _run)
        result = run_git(tmp_path, "push", "origin", "binsync/user")
        assert seen["argv"] == git_argv(tmp_path, "push", "origin", "binsync/user")
        assert seen["kwargs"]["timeout"] == 30
        # A timeout comes back as a nonzero result, never an exception, and
        # says so: 1 with the TimeoutExpired text, not a silent failure code.
        assert result.returncode == 1
        assert "timed out" in result.stderr

    def test_real_timeout_does_not_leave_the_child(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The end-to-end shape: a git that forks a long-lived grandchild has
        both gone by the time run_git returns."""
        pid_file = tmp_path / "grandchild.pid"
        start_file = tmp_path / "grandchild.start"
        fake = tmp_path / "bin"
        fake.mkdir()
        script = fake / "git"
        script.write_text(
            "#!/bin/sh\nsleep 30 &\necho $! > "
            + str(pid_file)
            + "\nawk '{print $22}' /proc/$!/stat > "
            + str(start_file)
            + "\nprintf 'ready\\n'\nwait\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        monkeypatch.setenv("PATH", f"{fake}{os.pathsep}{os.environ['PATH']}")

        state = tmp_path / "state"
        state.mkdir()
        communicate = subprocess.Popen.communicate
        budget = 2
        expired = False

        def expire_after_ready(
            process: subprocess.Popen[str], stdin: str | None = None, timeout: float | None = None
        ) -> tuple[str, str]:
            nonlocal expired
            if timeout == budget:
                assert process.stdout is not None
                readable, _, _ = select.select([process.stdout], [], [], _EXIT_POLL_SECONDS)
                assert readable and start_file.is_file(), "git grandchild did not start"
                timeout = 0
                expired = True
            return communicate(process, stdin, timeout=timeout)

        # Exercise the real subprocess timeout and group kill once the child exists.
        with monkeypatch.context() as patch:
            patch.setattr(subprocess.Popen, "communicate", expire_after_ready)
            result = run_git(state, "--version", timeout=budget)
        assert expired
        assert result.returncode == 1
        assert "timed out" in result.stderr
        grandchild = int(pid_file.read_text(encoding="utf-8").strip())
        starttime = (
            start_file.read_text(encoding="utf-8").strip() or None if start_file.exists() else None
        )
        assert _wait_for_exit(grandchild, starttime)


class TestValidateRemote:
    """A ``--remote`` value starting with ``-`` is a git option, not a remote.

    ``git fetch --upload-pack=<cmd>`` and ``git push --receive-pack=<cmd>``
    run the command; ``--remote`` reaches the argv only after validation and a
    ``--`` separator, so the shape is refused before any git process runs.
    """

    @pytest.mark.parametrize(
        "remote",
        ["--upload-pack=touch pwned", "--receive-pack=touch pwned", "-oProxyCommand=x", "", "  "],
    )
    def test_option_shaped_remote_is_refused(self, remote: str) -> None:
        with pytest.raises(ValueError, match="invalid git remote"):
            validate_remote(remote)

    def test_newline_remote_is_refused(self) -> None:
        with pytest.raises(ValueError, match="invalid git remote"):
            validate_remote("origin\n--receive-pack=touch pwned")

    @pytest.mark.parametrize(
        "remote",
        ["origin", "upstream-2", "https://example.invalid/repo.git", "/srv/state.git"],
    )
    def test_plain_remotes_pass(self, remote: str) -> None:
        assert validate_remote(remote) == remote

    def test_fetch_peers_refuses_before_running_git(self, tmp_path: Path) -> None:
        """The CLI-adjacent entry point raises, so no upload-pack executes."""
        state = tmp_path / "state"
        state.mkdir()
        marker = tmp_path / "pwned"
        with pytest.raises(ValueError, match="invalid git remote"):
            fetch_peers(state, f"--upload-pack=touch {marker}")
        assert not marker.exists()

    def test_fetch_peers_separates_remote_from_options(self, tmp_path: Path) -> None:
        """End to end: a normal configured remote still fetches."""
        state = tmp_path / "state"
        bare = tmp_path / "bare"
        subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
        subprocess.run(["git", "init", "-q", str(state)], check=True)
        for key, value in (("user.email", "a@a.a"), ("user.name", "a")):
            subprocess.run(["git", "-C", str(state), "config", key, value], check=True)
        (state / "f").write_text("x\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(state), "add", "f"], check=True)
        subprocess.run(["git", "-C", str(state), "commit", "-qm", "init"], check=True)
        subprocess.run(["git", "-C", str(state), "branch", "-M", "main"], check=True)
        subprocess.run(["git", "-C", str(state), "remote", "add", "origin", str(bare)], check=True)
        result = fetch_peers(state, "origin")
        assert result is not None
        assert result.returncode == 0, result.stderr
        with pytest.raises(ValueError, match="invalid git remote"):
            fetch_peers(state, "--upload-pack=touch pwned")


class TestValidateUser:
    """``validate_user``/``resolve_user`` pick the BinSync branch rebrew
    writes as: accepting ``a/b`` or ``__root__`` would split one user into
    two branches or overwrite the root, and a typo'd name that git would
    reject must fail here, before any branch is created, not mid-push."""

    def test_valid_user_passes_through(self, tmp_path: Path) -> None:
        from rebrew.binsync.repo import validate_user

        assert validate_user("alice", tmp_path) == "alice"
        assert validate_user("rebrew-2", tmp_path) == "rebrew-2"

    @pytest.mark.parametrize("bad", ["", "a/b", "__root__", "a__root__b", "/lead", "trail/"])
    def test_structurally_impossible_users_refused(self, tmp_path: Path, bad: str) -> None:
        from rebrew.binsync.repo import validate_user

        with pytest.raises(ValueError, match="invalid BinSync user"):
            validate_user(bad, tmp_path)

    @pytest.mark.parametrize(
        "bad", ["bad name", "a..b", "x.lock", "a:b", "a~b", "a^b", "a?b", "a*b", "a[b"]
    )
    def test_git_illegal_branch_users_refused(self, tmp_path: Path, bad: str) -> None:
        from rebrew.binsync.repo import validate_user

        with pytest.raises(ValueError, match="is not a valid git branch name"):
            validate_user(bad, tmp_path)

    def test_resolve_user_precedence_and_validation(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.binsync.repo import DEFAULT_USER, resolve_user

        cfg = SimpleNamespace(binsync_user="")
        assert resolve_user(cfg, tmp_path) == DEFAULT_USER
        assert resolve_user(cfg, tmp_path, explicit="bob") == "bob"
        configured = SimpleNamespace(binsync_user="carol")
        assert resolve_user(configured, tmp_path) == "carol"
        # Explicit wins over configured; an invalid explicit name must
        # refuse even when a valid configured name exists.
        assert resolve_user(configured, tmp_path, explicit="bob") == "bob"
        with pytest.raises(ValueError, match="invalid BinSync user"):
            resolve_user(configured, tmp_path, explicit="a/b")
