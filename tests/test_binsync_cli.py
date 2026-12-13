"""Tests for the ``rebrew binsync`` umbrella.

Runs real ``git`` (skipped when git is absent).  Reuses the project fixture
style from ``tests/test_binsync_init.py``.
"""

from __future__ import annotations

import shutil
import subprocess
from contextlib import contextmanager
from typing import Any
lazy from collections.abc import Callable, Generator
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from source_util import SourceFixture, write_source
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.utils import redact_log_personal_data

runner = CliRunner()

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

pytest.importorskip("declib")

_BINARY = b"MZ\x90\x00" + bytes(range(64))
_FOO = SourceFixture(
    "/* ADDRESS: A 0x401000 */\n\n\nint foo(void) { return 1; }\n",
    {"A.0x401000": {"kind": "FUNCTION", "size": 11}},
)


def _git(state: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(state), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _make_project(tmp_path: Path) -> Path:
    (tmp_path / "rebrew-project.toml").write_text(
        "[project]\nname = 'probe'\ndefault_target = 'A'\n"
        "[compiler]\nprofile = 'msvc-6.0'\ncommand = 'CL.EXE'\n"
        "[targets.A]\nbinary = 'a.exe'\nreversed_dir = 'src/a'\n",
        encoding="utf-8",
    )
    src = tmp_path / "src" / "a"
    src.mkdir(parents=True)
    (tmp_path / "a.exe").write_bytes(_BINARY)
    write_source(src / "foo.c", _FOO, encoding="utf-8")
    import json as _json

    (src / "function_structure.json").write_text(
        _json.dumps([{"va": 0x401000, "size": 11, "name": "foo"}]), encoding="utf-8"
    )
    return tmp_path


def _invoke(tmp_path: Path, monkeypatch: Any, *args: str) -> Any:
    monkeypatch.chdir(tmp_path)
    return runner.invoke(app, ["binsync", *args], catch_exceptions=False)


def test_repo_git_lock_reuses_same_thread_sidecar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.binsync import repo

    first = tmp_path / "first"
    first.mkdir()
    second = tmp_path / "second"
    second.mkdir()
    held: set[Path] = set()
    real_file_lock = repo.file_lock

    @contextmanager
    def guard_second_descriptor(path: Path) -> Generator[None]:
        path = path.resolve()
        assert path not in held, "nested flock on a new descriptor would deadlock"
        with real_file_lock(path):
            held.add(path)
            try:
                yield
            finally:
                held.remove(path)

    monkeypatch.setattr(repo, "file_lock", guard_second_descriptor)

    def fail_inside_nested_lock() -> None:
        with repo.repo_git_locked(first), repo.repo_git_locked(second / ".." / first.name):
            assert len(held) == 1
            with repo.repo_git_locked(second):
                assert len(held) == 2
            raise RuntimeError("body failed")

    with pytest.raises(RuntimeError, match="body failed"):
        fail_inside_nested_lock()
    assert not held
    with repo.repo_git_locked(first):
        assert len(held) == 1
    assert not held


class TestBinsyncUmbrella:
    def _init(self, state: Path, tmp_path: Path, monkeypatch: Any) -> None:
        result = _invoke(tmp_path, monkeypatch, "init", str(state), "--user", "tester", "--json")
        assert result.exit_code == 0, result.output

    def test_init_then_push_commits(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        self._init(state, tmp_path, monkeypatch)

        result = _invoke(tmp_path, monkeypatch, "push", str(state), "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        # Fixture ships one function; ``>= 1`` also passes a push that
        # double-counted or invented extra rows.
        assert payload["functions"] == 1
        assert (state / "functions").is_dir()
        log = _git(state, "log", "--oneline").stdout.splitlines()
        assert len(log) == 2  # root commit + push commit

    def test_push_then_pull_round_trips(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        self._init(state, tmp_path, monkeypatch)
        assert _invoke(tmp_path, monkeypatch, "push", str(state), "--json").exit_code == 0

        result = _invoke(tmp_path, monkeypatch, "pull", str(state), "--no-git", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["conflicts"] == 0

    def test_summary_reports_and_writes_nothing(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        self._init(state, tmp_path, monkeypatch)
        assert _invoke(tmp_path, monkeypatch, "push", str(state), "--json").exit_code == 0

        monkeypatch.chdir(tmp_path)
        before = _git(state, "status", "--porcelain").stdout
        result = runner.invoke(app, ["binsync", "summary", str(state), "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert "push" in payload and "pull" in payload
        assert payload["push"]["functions"] == 1
        after = _git(state, "status", "--porcelain").stdout
        assert before == after

    def test_git_push_lands_branches_on_remote(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        bare = tmp_path / "remote.git"
        subprocess.run(
            ["git", "init", "--bare", str(bare)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self._init(state, tmp_path, monkeypatch)
        assert _git(state, "remote", "add", "origin", str(bare)).returncode == 0

        result = _invoke(tmp_path, monkeypatch, "push", str(state), "--git-push", "--json")
        assert result.exit_code == 0, result.output
        refs = _git(bare, "for-each-ref", "--format=%(refname)").stdout
        assert "refs/heads/binsync/__root__" in refs
        assert "refs/heads/binsync/tester" in refs

    def test_flat_commands_dispatch_through_umbrella(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        self._init(state, tmp_path, monkeypatch)
        assert _invoke(tmp_path, monkeypatch, "push", str(state), "--json").exit_code == 0

        diff = _invoke(tmp_path, monkeypatch, "diff", str(state), "--json")
        assert diff.exit_code == 0, diff.output

        monkeypatch.chdir(tmp_path)
        overlay_help = runner.invoke(app, ["binsync", "overlay", str(state), "--help"])
        assert overlay_help.exit_code == 0
        assert "Overlay" in overlay_help.output

    def test_push_json_carries_export_counts(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        self._init(state, tmp_path, monkeypatch)

        result = _invoke(tmp_path, monkeypatch, "push", str(state), "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        for key in ("functions", "globals", "structs", "enums", "typedefs", "comments"):
            assert key in payload

    def test_push_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        self._init(state, tmp_path, monkeypatch)

        result = _invoke(tmp_path, monkeypatch, "push", str(state), "--dry-run", "--json")
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["dry_run"] is True
        assert not (state / "functions").exists()

    def test_git_requires_state_repo(self, tmp_path: Path, monkeypatch) -> None:
        """A non-repo state dir must be rejected, never handed to ``git -C``.

        ``git -C`` walks up to the nearest ancestor repo, so an unguarded
        pull/push would act on the surrounding project instead.
        """
        _make_project(tmp_path)
        # The project root IS a git repo; the state dir is not.
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
        state = tmp_path / "state"
        state.mkdir()

        for args in (("pull", str(state)), ("push", str(state), "--git-push")):
            result = _invoke(tmp_path, monkeypatch, *args, "--json")
            assert result.exit_code != 0, result.output
            assert "not a git repository" in result.output
        # And the ancestor repo gained no commits or branches from the attempt.
        log = _git(tmp_path, "rev-list", "--all", "--count")
        assert log.stdout.strip() in ("0", "")


def _set_function(state: Path, va: int, **fields: str) -> None:
    """Edit one function artifact in the working tree (name and/or prototype)."""
    from rebrew.binsync import serial

    path = state / "functions" / f"{va:08x}.toml"
    func = serial.load_artifact(path, "function")
    if "name" in fields:
        func.name = fields["name"]
        func.header.name = fields["name"]
    if "prototype" in fields:
        func.header.type = fields["prototype"]
    serial.dump_artifact(path, func)


def _commit_as_peer(state: Path, peer: str, edit: Callable[[Path], None]) -> str:
    """Commit rebrew's exported state as BinSync user *peer*, after *edit*.

    Mirrors BinSync's Client: check out ``binsync/<peer>`` (from the root the
    first time), dump the user's whole state there (``metadata.toml`` names
    the peer), and commit, leaving the working tree on that branch.
    """
    from rebrew.binsync import serial

    exported = {
        path.relative_to(state): path.read_bytes()
        for path in state.rglob("*.toml")
        if ".git" not in path.relative_to(state).parts and path.name != "manifest.toml"
    }
    branch = f"binsync/{peer}"
    exists = _git(state, "rev-parse", "--verify", "--quiet", branch).returncode == 0
    args = (branch,) if exists else ("-b", branch, "binsync/__root__")
    assert _git(state, "checkout", "-q", *args).returncode == 0
    if not exists:
        for relative, body in exported.items():
            (state / relative).parent.mkdir(parents=True, exist_ok=True)
            (state / relative).write_bytes(body)
        serial.write_metadata(state, user=peer)
    edit(state)
    assert _git(state, "add", "-A").returncode == 0
    commit = _git(state, "-c", "user.name=g", "-c", "user.email=g@x", "commit", "-qm", "edit")
    assert commit.returncode == 0, commit.stderr
    return _git(state, "rev-parse", branch).stdout.strip()


def _rename_foo(state: Path) -> None:
    _set_function(state, 0x401000, name="_bar")


class TestUserBranches:
    """rebrew writes only binsync/<its user>; other users' branches are read."""

    def _pushed(self, tmp_path: Path, monkeypatch: Any) -> Path:
        _make_project(tmp_path)
        state = tmp_path / "state"
        init_result = _invoke(tmp_path, monkeypatch, "init", str(state), "--user", "tester")
        assert init_result.exit_code == 0, init_result.output
        assert _invoke(tmp_path, monkeypatch, "push", str(state), "--json").exit_code == 0
        return state

    def test_metadata_user_matches_branch(self, tmp_path: Path, monkeypatch) -> None:
        state = self._pushed(tmp_path, monkeypatch)
        assert _git(state, "show", "binsync/tester:metadata.toml").stdout.startswith(
            'user = "tester"'
        )

    def test_the_machine_git_config_reaches_no_test(self, tmp_path: Path, monkeypatch) -> None:
        """A machine that signs every commit through a program (here one that always
        fails) must not decide whether the suite's push commits: tests run git on no
        global or system config."""
        home = tmp_path / "home"
        home.mkdir()
        (home / ".gitconfig").write_text(
            '[commit]\n\tgpgsign = true\n[gpg]\n\tformat = ssh\n[gpg "ssh"]\n\tprogram = false\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        state = self._pushed(tmp_path, monkeypatch)
        assert _git(state, "show", "binsync/tester:metadata.toml").stdout.startswith(
            'user = "tester"'
        )

    @pytest.mark.parametrize("command", [("push",), ("export", "--git")])
    def test_a_failed_state_commit_fails_the_command(
        self, tmp_path: Path, monkeypatch: Any, command: tuple[str, ...]
    ) -> None:
        _make_project(tmp_path)
        state = tmp_path / "state"
        init_result = _invoke(tmp_path, monkeypatch, "init", str(state), "--user", "tester")
        assert init_result.exit_code == 0, init_result.output
        # Every commit is signed through a program that always fails.
        signing = tmp_path / "signing.gitconfig"
        signing.write_text(
            '[commit]\n\tgpgsign = true\n[gpg]\n\tformat = ssh\n[gpg "ssh"]\n\tprogram = false\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(signing))
        monkeypatch.setenv("LC_ALL", "C")  # git's stderr untranslated

        result = _invoke(tmp_path, monkeypatch, *command, str(state), "--json")

        assert result.exit_code == 2, result.output
        message = cli_payload(result)["error"]
        assert message.startswith(
            redact_log_personal_data(f"git commit of {state} ('rebrew binsync export: A @ ")
        )
        assert "fatal:" in message  # git's stderr; its wording differs across git versions
        assert _git(state, "log", "--oneline").stdout.count("\n") == 1  # only the root commit

    def test_push_never_writes_another_users_branch(self, tmp_path: Path, monkeypatch) -> None:
        state = self._pushed(tmp_path, monkeypatch)
        peer_head = _commit_as_peer(state, "ghidra", _rename_foo)
        (tmp_path / "src" / "a" / "foo.c").write_text(_FOO + "// local edit\n", encoding="utf-8")

        result = _invoke(tmp_path, monkeypatch, "push", str(state), "--json")
        assert result.exit_code == 0, result.output
        assert _git(state, "rev-parse", "binsync/ghidra").stdout.strip() == peer_head
        assert _git(state, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == "binsync/tester"
        assert 'user = "tester"' in (state / "metadata.toml").read_text(encoding="utf-8")

    def test_push_refuses_dirty_tree_on_another_branch(self, tmp_path: Path, monkeypatch) -> None:
        state = self._pushed(tmp_path, monkeypatch)
        _commit_as_peer(state, "ghidra", _rename_foo)
        (state / "metadata.toml").write_text('user = "ghidra"\nversion = "x"\n', encoding="utf-8")

        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, ["binsync", "push", str(state), "--json"])
        assert result.exit_code != 0
        assert "uncommitted changes on binsync/ghidra" in str(result.exception)

    def test_pull_applies_peer_branch_once(self, tmp_path: Path, monkeypatch) -> None:
        state = self._pushed(tmp_path, monkeypatch)
        peer_head = _commit_as_peer(state, "ghidra", _rename_foo)
        _git(state, "checkout", "-q", "binsync/tester")

        first = _invoke(tmp_path, monkeypatch, "pull", str(state), "--json")
        assert first.exit_code == 0, first.output
        payload = cli_payload(first)
        assert payload["peers"] == ["ghidra"]
        assert payload["applied_names"] == 1
        assert "int bar(void)" in (tmp_path / "src" / "a" / "bar.c").read_text(encoding="utf-8")

        second = _invoke(tmp_path, monkeypatch, "pull", str(state), "--json")
        assert second.exit_code == 0, second.output
        again = cli_payload(second)
        applied = {k: v for k, v in again.items() if k.startswith("applied_") and v}
        assert applied == {}
        assert _git(state, "rev-parse", "binsync/ghidra").stdout.strip() == peer_head
        assert _git(state, "status", "--porcelain").stdout == ""


_INIT = "typedef void *LPVOID;\nint __cdecl Init(LPVOID param)\n{\n    return 0;\n}\n"


class TestPrototypePull:
    """A pulled prototype changes the source only when the types differ."""

    def _pushed(self, tmp_path: Path, monkeypatch: Any) -> tuple[Path, Path]:
        _make_project(tmp_path)
        source = tmp_path / "src" / "a" / "foo.c"
        write_source(
            source,
            _INIT.replace("int __cdecl Init", "/* ADDRESS: A 0x401000 */\nint __cdecl Init"),
            metadata_fields={"A.0x401000": {"size": 11}},
            metadata_dir=tmp_path,
        )
        monkeypatch.chdir(tmp_path)
        migrated = runner.invoke(app, ["source", "register"], catch_exceptions=False)
        assert migrated.exit_code == 0, migrated.output
        state = tmp_path / "state"
        assert _invoke(tmp_path, monkeypatch, "init", str(state), "--user", "tester").exit_code == 0
        pushed = _invoke(tmp_path, monkeypatch, "push", str(state), "--json")
        assert pushed.exit_code == 0, pushed.output
        func = (state / "functions" / "00401000.toml").read_text(encoding="utf-8")
        assert 'type = "int __cdecl Init(LPVOID param)"' in func
        return state, source

    def _pull(self, tmp_path: Path, monkeypatch: Any, state: Path) -> dict[str, Any]:
        result = _invoke(tmp_path, monkeypatch, "pull", str(state), "--json")
        assert result.exit_code == 0, result.output
        return dict(cli_payload(result))

    def test_equivalent_spelling_leaves_source_alone(self, tmp_path: Path, monkeypatch) -> None:
        state, source = self._pushed(tmp_path, monkeypatch)
        before = source.read_text(encoding="utf-8")
        _commit_as_peer(
            state,
            "ghidra",
            lambda s: _set_function(s, 0x401000, prototype="int __cdecl Init(void * ctx)"),
        )
        assert self._pull(tmp_path, monkeypatch, state)["applied_prototypes"] == 0
        assert source.read_text(encoding="utf-8") == before
        again = self._pull(tmp_path, monkeypatch, state)
        assert again["applied_prototypes"] == 0
        assert again["health"]["pending"]["pull"] == 0

    def test_ghidra_placeholder_types_are_not_applied(self, tmp_path: Path, monkeypatch) -> None:
        state, source = self._pushed(tmp_path, monkeypatch)
        before = source.read_text(encoding="utf-8")
        _commit_as_peer(
            state,
            "ghidra",
            lambda s: _set_function(s, 0x401000, prototype="undefined4 Init(undefined4 param_1)"),
        )
        assert self._pull(tmp_path, monkeypatch, state)["applied_prototypes"] == 0
        assert source.read_text(encoding="utf-8") == before

    def test_type_change_keeps_layout(self, tmp_path: Path, monkeypatch) -> None:
        state, source = self._pushed(tmp_path, monkeypatch)
        _commit_as_peer(
            state,
            "ghidra",
            lambda s: _set_function(s, 0x401000, prototype="int __cdecl Init(char * param)"),
        )
        assert self._pull(tmp_path, monkeypatch, state)["applied_prototypes"] == 1
        assert source.read_text(encoding="utf-8") == _INIT.replace(
            "int __cdecl Init", "/* ADDRESS: A 0x401000 */\nint __cdecl Init"
        ).replace("LPVOID param", "char * param")
        again = self._pull(tmp_path, monkeypatch, state)
        assert again["applied_prototypes"] == 0


class TestMissingDeclib:
    """Without the binsync extra every sync command exits 2 before writing."""

    @pytest.mark.parametrize(
        "argv",
        [
            ("binsync", "push"),
            ("binsync", "pull"),
            ("binsync", "summary"),
            ("binsync", "export"),
            ("binsync", "import"),
            ("binsync", "diff"),
            ("sync", "push", "--state-dir"),
            ("sync", "pull", "--state-dir"),
        ],
    )
    def test_exits_2_with_install_hint(
        self, tmp_path: Path, monkeypatch: Any, argv: tuple[str, ...]
    ) -> None:
        import sys

        _make_project(tmp_path)
        state = tmp_path / "state"
        state.mkdir()
        monkeypatch.setitem(sys.modules, "declib", None)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, [*argv, str(state), "--json"])
        assert result.exit_code == 2, result.output
        assert "declib is required" in cli_payload(result)["error"]
        assert list(state.iterdir()) == []


def _set_global(state: Path, va: int, name: str) -> None:
    """Rename one global in the working tree's ``global_vars.toml``."""
    from rebrew.binsync import serial

    path = state / "global_vars.toml"
    gvars = serial.load_many(path, "global_variable")
    for gvar in gvars:
        if gvar.addr == va:
            gvar.name = name
    serial.dump_many(path, "global_variable", gvars)


_GLOBALS = SourceFixture(
    "/* ADDRESS: A 0x403000 */\nint g_count;\n/* ADDRESS: A 0x403004 */\nint g_other;\n/* ADDRESS: A 0x401000 */\n\nint foo(void) { return g_count + g_other; }\n",
    {
        "A.0x403000": {"kind": "GLOBAL"},
        "A.0x403004": {"kind": "GLOBAL"},
        "A.0x401000": {"kind": "FUNCTION", "size": 11},
    },
)


class TestGlobalPull:
    """A pulled global rename goes through the source rename; unchanged rows stay put."""

    def _pushed(self, tmp_path: Path, monkeypatch: Any) -> Path:
        _make_project(tmp_path)
        write_source(tmp_path / "src" / "a" / "foo.c", _GLOBALS, encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        for argv in (
            ["source", "register"],
            ["data", "set", "--link-symbol", "0x403000=_g_count"],
            ["data", "set", "--type", "0x403000=int", "--type", "0x403004=int"],
        ):
            done = runner.invoke(app, argv, catch_exceptions=False)
            assert done.exit_code == 0, done.output
        state = tmp_path / "state"
        assert _invoke(tmp_path, monkeypatch, "init", str(state), "--user", "tester").exit_code == 0
        pushed = _invoke(tmp_path, monkeypatch, "push", str(state), "--json")
        assert pushed.exit_code == 0, pushed.output
        return state

    def test_rename_rewrites_source_and_link_symbol_once(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.metadata.data import get_data_entry

        state = self._pushed(tmp_path, monkeypatch)
        other_before = get_data_entry(tmp_path, 0x403004, "A")
        _commit_as_peer(state, "ghidra", lambda s: _set_global(s, 0x403000, "g_total"))

        first = _invoke(tmp_path, monkeypatch, "pull", str(state), "--json")
        assert first.exit_code == 0, first.output
        assert cli_payload(first)["applied_globals"] == 1
        source = (tmp_path / "src" / "a" / "foo.c").read_text(encoding="utf-8")
        assert "int g_total;" in source
        assert "return g_total + g_other;" in source
        row = get_data_entry(tmp_path, 0x403000, "A")
        assert row["name"] == "g_total"
        assert row["link_symbol"] == "_g_total"
        assert get_data_entry(tmp_path, 0x403004, "A") == other_before

        store = (tmp_path / "rebrew-data.toml").read_bytes()
        second = _invoke(tmp_path, monkeypatch, "pull", str(state), "--json")
        assert second.exit_code == 0, second.output
        assert cli_payload(second)["applied_globals"] == 0
        assert (tmp_path / "rebrew-data.toml").read_bytes() == store


def _rename_member(state: Path, struct: str, offset: int, name: str) -> None:
    """Rename the member at *offset* of one struct artifact in the working tree."""
    from rebrew.binsync import serial

    path = state / "structs" / f"{struct}.toml"
    artifact = serial.load_artifact(path, "struct")
    artifact.members[offset].name = name
    serial.dump_artifact(path, artifact)


_TOWN_H = "typedef struct TOWN_REC {\n    int a04;\n    int pop;\n} TOWN_REC;\n"
_TOWN_C = SourceFixture(
    '#include "town.h"\n/* ADDRESS: A 0x401000 */\n\nint foo(TOWN_REC *t)\n{\n    return t->a04 + t->pop;\n}\n',
    {"A.0x401000": {"kind": "FUNCTION", "size": 11}},
)


class TestStructMemberPull:
    """A pulled member rename renames the member and every access, once."""

    def _pushed(self, tmp_path: Path, monkeypatch: Any) -> Path:
        _make_project(tmp_path)
        src = tmp_path / "src" / "a"
        write_source(src / "town.h", _TOWN_H, encoding="utf-8")
        write_source(src / "foo.c", _TOWN_C, encoding="utf-8")
        state = tmp_path / "state"
        assert _invoke(tmp_path, monkeypatch, "init", str(state), "--user", "tester").exit_code == 0
        pushed = _invoke(tmp_path, monkeypatch, "push", str(state), "--json")
        assert pushed.exit_code == 0, pushed.output
        assert (state / "structs" / "TOWN_REC.toml").is_file()
        return state

    def test_member_rename_rewrites_definition_and_accesses(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        state = self._pushed(tmp_path, monkeypatch)
        _commit_as_peer(state, "ghidra", lambda s: _rename_member(s, "TOWN_REC", 0, "census"))

        first = _invoke(tmp_path, monkeypatch, "pull", str(state), "--json")
        assert first.exit_code == 0, first.output
        assert cli_payload(first)["applied_structs"] == 1
        src = tmp_path / "src" / "a"
        assert (src / "town.h").read_text(encoding="utf-8") == _TOWN_H.replace("a04", "census")
        assert "return t->census + t->pop;" in (src / "foo.c").read_text(encoding="utf-8")
        assert not (src / "binsync_types.h").exists()

        second = _invoke(tmp_path, monkeypatch, "pull", str(state), "--json")
        assert second.exit_code == 0, second.output
        assert cli_payload(second)["applied_structs"] == 0

    def test_peer_struct_carrying_a_function_lands_as_a_comment(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A new peer struct whose member type closes the body cannot add code."""
        from rebrew.binsync import serial
        from rebrew.c_syntax.parser import mask_comments_and_literals

        state = self._pushed(tmp_path, monkeypatch)

        def _plant(s: Path) -> None:
            artifact = serial.load_artifact(s / "structs" / "TOWN_REC.toml", "struct")
            artifact.name = "Foo"
            artifact.members[
                0
            ].type = (
                "int pad; } Foo_t; int injected_helper(void) { return 7; } typedef struct { int"
            )
            serial.dump_artifact(s / "structs" / "Foo.toml", artifact)

        _commit_as_peer(state, "ghidra", _plant)
        result = _invoke(tmp_path, monkeypatch, "pull", str(state), "--json")
        assert result.exit_code == 0, result.output
        header = (tmp_path / "src" / "a" / "binsync_types.h").read_text(encoding="utf-8")
        assert "UNPARSED from BinSync" in header
        assert "injected_helper" not in mask_comments_and_literals(header)

    def test_refused_member_rename_is_reported(self, tmp_path: Path, monkeypatch) -> None:
        state = self._pushed(tmp_path, monkeypatch)
        _commit_as_peer(state, "ghidra", lambda s: _rename_member(s, "TOWN_REC", 0, "while"))

        result = _invoke(tmp_path, monkeypatch, "pull", str(state), "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_structs"] == 0
        assert payload["skipped_details"][0]["type"] == "TOWN_REC"
        assert "not a valid C identifier" in payload["skipped_details"][0]["reason"]
        assert (tmp_path / "src" / "a" / "town.h").read_text(encoding="utf-8") == _TOWN_H
