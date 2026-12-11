"""Tests for tools/sync_decomp_flags.py — flag formatting, combo counting, sync inputs."""

import subprocess
from typing import Any

import pytest

from rebrew.flags import Checkbox, FlagSet
from tools import sync_decomp_flags as sdf


class LanguageFlagSet:
    """Stand-in matching the decomp.me LanguageFlagSet shape."""

    # `id` is the real attribute name on declib's flag set, and the format
    # assertions below pin its repr: a renamed parameter would stop this
    # stand-in from standing in.
    def __init__(self, id: str, flags: dict[str, str]) -> None:  # ruff: ignore[builtin-argument-shadowing] -- id matches declib LanguageFlagSet attribute name
        self.id = id
        self.flags = flags


class TestFormatFlagsList:
    def test_short_flagset_inline(self) -> None:
        out = sdf.format_flags_list("COMMON_MSVC_FLAGS", [FlagSet(id="o", flags=("/O1", "/O2"))])
        assert "COMMON_MSVC_FLAGS: Flags = [" in out
        assert "FlagSet(id='o', flags=('/O1', '/O2'))," in out

    def test_long_flagset_multiline(self) -> None:
        flags = tuple(f"/flag{i}" for i in range(6))
        out = sdf.format_flags_list("X", [FlagSet(id="big", flags=flags)])
        assert "FlagSet(" in out
        assert "id='big'," in out
        assert repr(flags) in out

    def test_checkbox(self) -> None:
        out = sdf.format_flags_list("X", [Checkbox(id="opt", flag="/O2")])
        assert "Checkbox(id='opt', flag='/O2')," in out

    def test_language_flagset_converted(self) -> None:
        lfs = LanguageFlagSet(id="lang", flags={"C": "/TC", "C++": "/TP"})
        out = sdf.format_flags_list("X", [lfs])
        # FlagSet.flags is typed tuple[str, ...]; lists become tuples.
        assert "FlagSet(id='lang', flags=('C', 'C++'))," in out


class TestCountCombos:
    def test_all(self) -> None:
        items: list[Any] = [
            FlagSet(id="o", flags=("/O1", "/O2")),  # 3
            Checkbox(id="zi", flag="/ZI"),  # 2
            LanguageFlagSet(id="lang", flags={"C": "/TC"}),  # 2
        ]
        assert sdf.count_combos(items) == 3 * 2 * 2

    def test_tier_filter(self) -> None:
        items: list[Any] = [FlagSet(id="o", flags=("/O1", "/O2")), Checkbox(id="zi", flag="/ZI")]
        assert sdf.count_combos(items, tier_ids=["zi"]) == 2  # only the checkbox
        assert sdf.count_combos(items, tier_ids=["o"]) == 3

    def test_empty(self) -> None:
        assert sdf.count_combos([]) == 1


class TestGenerateFlagDataPy:
    def test_header_and_lists(self) -> None:
        msvc = [FlagSet(id="o", flags=("/O1", "/O2"))]
        msvc6_flags = [Checkbox(id="zi", flag="/ZI")]
        out = sdf.generate_flag_data_py(msvc, msvc6_flags, "2026-08-07")
        assert "Auto-generated compiler flag axes from decomp.me" in out
        assert "Synced: 2026-08-07" in out
        assert "COMMON_MSVC_FLAGS: Flags = [" in out
        assert "MSVC6_FLAGS: Flags = [" in out
        assert "MSVC_SWEEP_TIERS: dict[str, list[str] | None] = {" in out


class TestReproducibleOutput:
    def test_generated_output_has_no_unread_constant(self) -> None:
        # The generator's own MSVC7_ONLY_IDS set already filters MSVC6_FLAGS;
        # emitting it into flag_data.py left a name nothing reads.
        out = sdf.generate_flag_data_py([], [], "2026-08-07")
        assert "MSVC7_ONLY_IDS = (" not in out


class TestSyncDate:
    """SOURCE_DATE_EPOCH makes a re-sync of one upstream commit byte-identical."""

    def test_honors_source_date_epoch(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "1790635867")
        assert sdf.sync_date() == "2026-09-28"

    def test_epoch_is_read_as_utc(self, monkeypatch: Any) -> None:
        # One second before the same instant in UTC: a local-time reading would
        # land on the previous day west of Greenwich.
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        assert sdf.sync_date() == "1970-01-01"

    def test_missing_epoch_is_rejected(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        try:
            sdf.sync_date()
        except ValueError as exc:
            assert "SOURCE_DATE_EPOCH" in str(exc)
        else:
            raise AssertionError("sync_date without SOURCE_DATE_EPOCH must raise")

    def test_non_numeric_epoch_is_rejected(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "not-a-number")
        try:
            sdf.sync_date()
        except ValueError as exc:
            assert "SOURCE_DATE_EPOCH" in str(exc)
        else:
            raise AssertionError("sync_date with a non-numeric epoch must raise")

    @pytest.mark.parametrize("epoch", ["253402300800", "999999999999"])
    def test_epoch_past_9999_is_rejected(  # type: ignore[misc]
        self, monkeypatch: Any, epoch: str
    ) -> None:
        monkeypatch.setenv("SOURCE_DATE_EPOCH", epoch)
        with pytest.raises(ValueError, match="SOURCE_DATE_EPOCH"):
            sdf.sync_date()


class TestDriftedLines:
    def test_unchanged_upstream_is_current_on_another_day(self) -> None:
        committed = '"""doc."""\nSynced: 2026-08-07\n\nFLAG = 1\n'
        regenerated = '"""doc."""\nSynced: 2026-09-29\n\nFLAG = 1\n'
        assert sdf.drifted_lines(committed, regenerated) == []

    def test_real_difference_is_reported(self) -> None:
        committed = '"""doc."""\nSynced: 2026-08-07\n\nFLAG = 1\n'
        regenerated = '"""doc."""\nSynced: 2026-08-07\n\nFLAG = 2\n'
        diff = sdf.drifted_lines(committed, regenerated)
        assert [line for line in diff if line.startswith("-") and not line.startswith("---")] == [
            "-FLAG = 1"
        ]
        assert [line for line in diff if line.startswith("+") and not line.startswith("+++")] == [
            "+FLAG = 2"
        ]


class TestCheckedInStamp:
    def test_flag_data_stamp_matches_make_extraction(self) -> None:
        # `make gen-flags` defaults FLAGS_REF to the `Commit:` stamp in
        # src/rebrew/flag_data.py; the checked-in file has only a `Synced:` date, so
        # the bare target fails loud. Keeps Makefile extraction, generated
        # header, and docs agreed on whether a stamp exists.
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        flag_data = (root / "src" / "rebrew" / "flag_data.py").read_text(encoding="utf-8")
        makefile = (root / "Makefile").read_text(encoding="utf-8")
        assert "Synced:" in flag_data
        has_stamp = sdf._COMMIT_LINE_RE.search(flag_data) is not None
        assert "Commit:" in makefile
        if not has_stamp:
            assert "carries no stamp" in makefile
            threat = (root / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8")
            assert "carries no stamp" in threat


class TestCloneRef:
    def test_commit_below_the_tip_is_checked_out_sparse(
        self, monkeypatch: Any, tmp_path: Any
    ) -> None:
        # `git clone --branch <sha>` exits 128 ("Remote branch not found"), so
        # the sync runs real git against a local upstream, never decomp.me.
        upstream = tmp_path / "upstream"
        flags = upstream / sdf.FLAGS_PATH
        flags.parent.mkdir(parents=True)
        (upstream / "frontend").mkdir()

        def git(*args: str) -> str:
            identity = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
            return subprocess.run(
                ["git", *identity, *args],
                cwd=upstream,
                capture_output=True,
                check=True,
                text=True,
            ).stdout.strip()

        git("init", "--quiet")
        git("config", "uploadpack.allowFilter", "true")
        git("config", "uploadpack.allowReachableSHA1InWant", "true")
        flags.write_text("COMMON_MSVC_FLAGS = []\n", encoding="utf-8")
        (upstream / "frontend" / "app.js").write_text("x\n", encoding="utf-8")
        git("add", "-A")
        git("commit", "--quiet", "-m", "pinned")
        sha = git("rev-parse", "HEAD")
        flags.write_text("COMMON_MSVC_FLAGS = None\n", encoding="utf-8")
        git("commit", "--quiet", "-am", "moved on")

        monkeypatch.setattr(sdf, "REPO_URL", upstream.as_uri())
        monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
        monkeypatch.setenv("GIT_CONFIG_KEY_0", "protocol.file.allow")
        monkeypatch.setenv("GIT_CONFIG_VALUE_0", "always")
        work = tmp_path / "work"
        work.mkdir()
        repo_dir = sdf.clone_decomp_me(str(work), sha)
        assert sdf.resolved_commit(repo_dir) == sha
        assert (repo_dir / sdf.FLAGS_PATH).read_text(encoding="utf-8") == "COMMON_MSVC_FLAGS = []\n"
        assert not (repo_dir / "frontend").exists()

    def test_fetch_resolving_a_different_commit_is_refused(
        self, monkeypatch: Any, tmp_path: Any
    ) -> None:
        # A fetch/checkout that lands on a commit other than the requested
        # --ref must not be stamped or output as that ref (mirror of the
        # HEAD==pin check in tools/ci_clone_resembl.sh).
        requested = "a" * 40
        other = "b" * 40

        def fake_run(command: list[str], **kwargs: Any) -> Any:
            return subprocess.CompletedProcess(command, 0, stdout="")

        monkeypatch.setattr(sdf, "resolved_commit", lambda _dir: other)
        monkeypatch.setattr("tools.sync_decomp_flags.subprocess.run", fake_run)
        with pytest.raises(ValueError, match="not requested ref"):
            sdf.clone_decomp_me(str(tmp_path), requested)

    def test_tag_or_branch_ref_is_refused_before_clone(
        self, monkeypatch: Any, tmp_path: Any
    ) -> None:
        # Tags/branches can move upstream, so the same ref can regenerate different
        # flag_data.py bytes; only a full commit SHA names one tree.
        def fake_run(command: list[str], **kwargs: Any) -> Any:
            raise AssertionError("clone must not run for a mutable ref")

        monkeypatch.setattr("tools.sync_decomp_flags.subprocess.run", fake_run)
        for ref in ("v1.2.3", "main", "a" * 39, "A" * 40, "g" * 40):
            with pytest.raises(ValueError, match="40-hex"):
                sdf.clone_decomp_me(str(tmp_path), ref)

    def test_ref_is_required(self, monkeypatch: Any, tmp_path: Any) -> None:
        # A bare clone followed the remote's mutable default branch, so the
        # same checkout regenerated different bytes on different days.
        def fake_run(command: list[str], **kwargs: Any) -> Any:
            raise AssertionError("clone must not run without a ref")

        monkeypatch.setattr("tools.sync_decomp_flags.subprocess.run", fake_run)
        with pytest.raises(TypeError):
            getattr(sdf, "clone_decomp_me")(str(tmp_path))  # ruff: ignore[get-attr-with-constant] -- getattr exercises the dynamic attribute path under test
