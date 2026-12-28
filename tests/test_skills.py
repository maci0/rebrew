"""Tests for rebrew.skills, skill discovery and display commands."""

from __future__ import annotations

import re
import unicodedata

from cli_json import cli_command_section, cli_payload
from typer.testing import CliRunner

from rebrew.skills import _find_skill, _list_skills, parse_frontmatter
from rebrew.skills import app as skills_app

runner = CliRunner()

# ---------------------------------------------------------------------------
# Unit tests for helper functions
# ---------------------------------------------------------------------------


class TestParseFrontmatter:
    def test_basic_frontmatter(self) -> None:
        text = "---\nname: my-skill\ndescription: A test skill.\nlicense: MIT\n---\n# Body\n"
        fm = parse_frontmatter(text)
        assert fm["name"] == "my-skill"
        assert fm["description"] == "A test skill."
        assert fm["license"] == "MIT"

    def test_folded_description(self) -> None:
        text = (
            "---\nname: my-skill\ndescription: >-\n"
            "  Use for matching: test and verify.\n"
            "  Hand off to rebrew-matching.\nlicense: MIT\n---\n"
        )
        assert parse_frontmatter(text) == {
            "name": "my-skill",
            "description": "Use for matching: test and verify. Hand off to rebrew-matching.",
            "license": "MIT",
        }

    def test_literal_description(self) -> None:
        text = "---\nname: my-skill\ndescription: |-\n  First line.\n  Second line.\n---\n"
        assert parse_frontmatter(text)["description"] == "First line.\nSecond line."

    def test_no_frontmatter(self) -> None:
        text = "# Just a markdown file\nNo frontmatter here.\n"
        fm = parse_frontmatter(text)
        assert fm == {}

    def test_description_with_colon(self) -> None:
        text = "---\nname: foo\ndescription: Does X: and Y.\n---\n"
        fm = parse_frontmatter(text)
        assert fm["description"] == "Does X: and Y."


class TestListSkills:
    def test_returns_list(self) -> None:
        skills = _list_skills()
        assert isinstance(skills, list)
        # ``>= 3`` plus a 3-name subset also passes after a packaged skill
        # (data-analysis / ghidra-sync / init) is dropped from the wheel.
        assert {s["name"] for s in skills} == {
            "rebrew-data-analysis",
            "rebrew-ghidra-sync",
            "rebrew-init",
            "rebrew-intake",
            "rebrew-matching",
            "rebrew-workflow",
        }

    def test_each_entry_has_name(self) -> None:
        skills = _list_skills()
        # Non-vacuity: an empty listing would pass both loops below checking
        # nothing; ``test_returns_list`` pins the exact set, this pins bare
        # non-emptiness for the per-entry invariants.
        assert skills, "no skills listed"
        for s in skills:
            assert "name" in s
            # Truthiness alone passes a whitespace-only name, which no
            # ``find_skill`` lookup (exact match) can ever resolve.
            assert s["name"] and s["name"].strip() == s["name"]

    def test_each_entry_has_description(self) -> None:
        skills = _list_skills()
        assert skills, "no skills listed"
        for s in skills:
            # Key presence alone also passes an empty description that the
            # JSON list path would still publish as a blank skill blurb;
            # whitespace-only is truthy and publishes the same blank.
            description = s.get("description")
            assert description and description.strip()


class TestFindSkill:
    def test_finds_by_frontmatter_name(self) -> None:
        path = _find_skill("rebrew-workflow")
        assert path is not None
        assert path.is_file()
        assert path.name == "SKILL.md"

    def test_finds_by_dir_name(self) -> None:
        # Directory name and frontmatter name should both resolve
        path = _find_skill("rebrew-intake")
        assert path is not None
        assert path.is_file()
        assert path.name == "SKILL.md"
        assert path.parent.name == "rebrew-intake"

    def test_returns_none_for_missing(self) -> None:
        assert _find_skill("no-such-skill-xyz") is None


# ---------------------------------------------------------------------------
# CLI tests
# ---------------------------------------------------------------------------


class TestCLISkillsList:
    def test_list_exits_zero(self) -> None:
        result = runner.invoke(skills_app, ["list"])
        assert result.exit_code == 0
        assert "rebrew-workflow" in result.output
        assert "rebrew-intake" in result.output

    def test_list_table_is_stdout_data(self) -> None:
        """`rebrew skills list | grep` reads the table; the truncation note stays on stderr."""
        result = runner.invoke(skills_app, ["list", "--limit", "1", "--offset", "0"])
        assert result.exit_code == 0, result.output
        first = _list_skills()[0]["name"]
        assert first in result.stdout
        assert "showing 1 of" not in result.stdout
        assert "showing 1 of" in result.stderr
        assert first not in result.stderr

    def test_list_json_members_are_documented(self) -> None:
        """docs/CLI.md names every member `skills list --json` prints."""
        result = runner.invoke(skills_app, ["list", "--json", "--limit", "1"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["truncated"] is (payload["total"] > 1)
        section = cli_command_section("skills list")
        assert [key for key in payload if f'"{key}"' not in section] == []

    def test_list_fields_require_json(self) -> None:
        result = runner.invoke(skills_app, ["list", "--fields", "name"])
        assert result.exit_code == 2
        assert "--fields requires JSON" in result.output

    def test_list_json_output(self) -> None:
        result = runner.invoke(skills_app, ["list", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert "items" in data
        names = [s["name"] for s in data["items"]]
        assert "rebrew-workflow" in names
        assert "rebrew-intake" in names

    def test_workflow_description_contains_triggers(self) -> None:
        result = runner.invoke(skills_app, ["list", "--json"])
        assert result.exit_code == 0
        skills = {s["name"]: s for s in cli_payload(result)["items"]}
        description = skills["rebrew-workflow"]["description"]
        for trigger in ("todo", "skeleton", "verify", "rebrew-matching"):
            assert trigger in description
        assert len(description) <= 1024

    def test_list_json_has_description(self) -> None:
        result = runner.invoke(skills_app, ["list", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        # Non-vacuity: an empty ``items`` would pass the loop checking
        # nothing, and a missing key on the envelope would KeyError here
        # rather than fail as an assertion.
        assert data["total"] == len(data["items"]) > 0
        for s in data["items"]:
            assert "description" in s, s
            # Whitespace-only is truthy and publishes a blank blurb (see
            # TestListSkills.test_each_entry_has_description).
            assert s["description"] and s["description"].strip(), s


class TestCLISkillsShow:
    def test_show_known_skill(self) -> None:
        result = runner.invoke(skills_app, ["show", "rebrew-workflow"])
        assert result.exit_code == 0
        assert result.output.startswith("rebrew-workflow\n")
        assert "license:" not in result.output
        assert not re.search(r" $|[┏━┃]", result.output, re.MULTILINE)
        assert "\n\n\n" not in result.output

    def test_show_unknown_skill_fails(self) -> None:
        result = runner.invoke(skills_app, ["show", "no-such-skill-xyz"])
        # Exact exit: ``!= 0`` also passes any other failure (bad CLI
        # spelling, crash rendering) when the not-found path regresses.
        assert result.exit_code == 2, result.output
        # A terminal prints the message in lower case after ``error:``.
        assert "skill 'no-such-skill-xyz' not found" in result.output.lower()
        assert "rebrew-workflow" in result.output

    def test_show_unknown_skill_json_error_envelope(self) -> None:
        """``--json`` failures are one stderr envelope line, empty stdout."""
        result = runner.invoke(skills_app, ["show", "no-such-skill-xyz", "--json"])
        assert result.exit_code == 2, result.output
        assert result.stdout == ""
        payload = cli_payload(result)
        assert payload["error"] == (
            "Skill 'no-such-skill-xyz' not found. Available skills: "
            "rebrew-data-analysis, rebrew-ghidra-sync, rebrew-init, "
            "rebrew-intake, rebrew-matching, rebrew-workflow"
        )

    def test_show_json_output(self) -> None:
        result = runner.invoke(skills_app, ["show", "rebrew-workflow", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["name"] == "rebrew-workflow"
        assert data["content"]
        # Key presence alone also passes a blank description beside content.
        assert data["description"]

    def test_show_content_is_non_empty(self) -> None:
        result = runner.invoke(skills_app, ["show", "rebrew-intake", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["name"] == "rebrew-intake"
        assert data["content"].startswith("---\nname: rebrew-intake\n"), data["content"][:120]
        assert "Onboard a new binary" in data["content"]
        assert len(data["content"]) > 100  # SKILL.md is not trivially short


class TestSkillsEdgeCases:
    def test_list_skills_missing_dir(self, monkeypatch) -> None:
        from pathlib import Path

        import rebrew.skills as skills

        monkeypatch.setattr(skills, "_SKILLS_DIR", Path("/nonexistent/skills"))
        assert skills._list_skills() == []

    def test_find_skill_missing_dir(self, monkeypatch) -> None:
        from pathlib import Path

        import rebrew.skills as skills

        monkeypatch.setattr(skills, "_SKILLS_DIR", Path("/nonexistent/skills"))
        assert skills._find_skill("x") is None

    def test_list_skills_skips_non_md_dirs(self, tmp_path, monkeypatch) -> None:
        import rebrew.skills as skills

        (tmp_path / "no_skill_md").mkdir()
        (tmp_path / "with_skill").mkdir()
        (tmp_path / "with_skill" / "SKILL.md").write_text(
            "---\nname: demo\n---\n", encoding="utf-8"
        )
        monkeypatch.setattr(skills, "_SKILLS_DIR", tmp_path)
        names = [s["name"] for s in skills._list_skills()]
        assert names == ["demo"]

    def test_find_by_directory_name(self, tmp_path, monkeypatch) -> None:
        import rebrew.skills as skills

        (tmp_path / "myname").mkdir()
        md = tmp_path / "myname" / "SKILL.md"
        md.write_text("no frontmatter", encoding="utf-8")
        monkeypatch.setattr(skills, "_SKILLS_DIR", tmp_path)
        assert skills._find_skill("myname") == md


class TestUserSkillsDir:
    """REBREW_SKILLS_DIR overlay: community/user skills merge over packaged."""

    def _user_skill(self, tmp_path, name: str, fm_name: str | None = None) -> None:
        d = tmp_path / name
        d.mkdir(parents=True, exist_ok=True)
        label = fm_name or name
        (d / "SKILL.md").write_text(
            f"---\nname: {label}\ndescription: A community skill.\n---\n# {label}\n",
            encoding="utf-8",
        )

    def test_user_skill_listed(self, tmp_path, monkeypatch) -> None:
        from rebrew.skills import REBREW_SKILLS_DIR_ENV

        self._user_skill(tmp_path, "my-skill")
        monkeypatch.setenv(REBREW_SKILLS_DIR_ENV, str(tmp_path))
        names = [s["name"] for s in _list_skills()]
        assert "my-skill" in names
        assert "rebrew-workflow" in names  # packaged intact

    def test_user_skill_overrides_packaged(self, tmp_path, monkeypatch) -> None:
        from rebrew.skills import REBREW_SKILLS_DIR_ENV

        self._user_skill(tmp_path, "override", fm_name="rebrew-workflow")
        monkeypatch.setenv(REBREW_SKILLS_DIR_ENV, str(tmp_path))
        skills = {s["name"]: s for s in _list_skills()}
        assert "override" in skills["rebrew-workflow"]["path"]  # user wins

    def test_find_skill_prefers_user(self, tmp_path, monkeypatch) -> None:
        from rebrew.skills import REBREW_SKILLS_DIR_ENV

        self._user_skill(tmp_path, "my-skill")
        monkeypatch.setenv(REBREW_SKILLS_DIR_ENV, str(tmp_path))
        path = _find_skill("my-skill")
        # Exact user path: substring-in-string passes if the lookup returned
        # a packaged or parent path that merely mentions the dir name.
        assert path == tmp_path / "my-skill" / "SKILL.md"

    def test_unset_env_returns_packaged_only(self, tmp_path, monkeypatch) -> None:
        from rebrew.skills import REBREW_SKILLS_DIR_ENV

        monkeypatch.delenv(REBREW_SKILLS_DIR_ENV, raising=False)
        paths = [s["path"] for s in _list_skills()]
        assert "rebrew-workflow" in {s["name"] for s in _list_skills()}
        assert all("agent-skills" in p for p in paths)  # packaged dir only


class TestSafeSkillName:
    def test_dot_only_names_refused(self) -> None:
        """`..` survives the character fold and resolved to the PARENT of the
        skills dir, so an untrusted frontmatter name could copy a repo's files
        outside it."""
        from rebrew.skills import safe_skill_name

        assert safe_skill_name("..") == ""
        assert safe_skill_name(".") == ""
        assert safe_skill_name("...") == ""
        # Separators fold to '-', so a traversal spelling becomes one harmless
        # component (no path separator survives).
        assert safe_skill_name("../../evil") == "..-..-evil"

    def test_non_dot_names_pass(self) -> None:
        from rebrew.skills import safe_skill_name

        assert safe_skill_name("my-skill") == "my-skill"
        assert safe_skill_name("a..b") == "a..b"
        assert safe_skill_name("rebrew_workflow") == "rebrew_workflow"
        # Only a dot-ONLY component escapes; a leading dot stays inside the dir.
        assert safe_skill_name(".evil") == ".evil"


class TestSkillNameNormalization:
    """A skill name is its identity: one spelling, compared NFC on both sides."""

    def _skill(self, tmp_path, dir_name: str, body: str) -> None:
        d = tmp_path / dir_name
        d.mkdir(parents=True, exist_ok=True)
        (d / "SKILL.md").write_bytes(body.encode("utf-8"))

    def test_frontmatter_values_normalized_to_nfc(self) -> None:
        nfd = "re\u0065\u0301sum\u00e9"  # First accent decomposed, second precomposed
        fm = parse_frontmatter(f"---\nname: {nfd}\n---\nbody\n")
        assert fm["name"] == unicodedata.normalize("NFC", nfd)

    def test_find_skill_matches_nfd_argument_against_nfc_name(self, tmp_path, monkeypatch) -> None:
        from rebrew.skills import REBREW_SKILLS_DIR_ENV

        self._skill(tmp_path, "cafe-skill", "---\nname: caf\u00e9-skill\n---\nbody\n")
        monkeypatch.setenv(REBREW_SKILLS_DIR_ENV, str(tmp_path))
        # NFD spelling on the command line, NFC in the file: the same file.
        # ``is not None`` would also pass if a packaged skill of another name
        # were returned, or if only one of two spellings resolved.
        expected = tmp_path / "cafe-skill" / "SKILL.md"
        assert _find_skill("cafe\u0301-skill") == expected
        assert _find_skill("caf\u00e9-skill") == expected

    def test_find_skill_matches_nfd_directory_name(self, tmp_path, monkeypatch) -> None:
        from rebrew.skills import REBREW_SKILLS_DIR_ENV

        self._skill(tmp_path, "cafe\u0301-skill", "---\nname: other\n---\nbody\n")
        monkeypatch.setenv(REBREW_SKILLS_DIR_ENV, str(tmp_path))
        # Directory match is the NFD folder, not the unrelated frontmatter name
        # and not a packaged skill that merely happens to exist.
        assert _find_skill("caf\u00e9-skill") == tmp_path / "cafe\u0301-skill" / "SKILL.md"
        assert _find_skill("other") == tmp_path / "cafe\u0301-skill" / "SKILL.md"

    def test_bom_prefixed_skill_md_still_parses(self, tmp_path, monkeypatch) -> None:
        from rebrew.skills import REBREW_SKILLS_DIR_ENV

        self._skill(
            tmp_path,
            "bom-skill",
            "\ufeff---\nname: bom-skill\ndescription: Saved by Notepad.\n---\nbody\n",
        )
        monkeypatch.setenv(REBREW_SKILLS_DIR_ENV, str(tmp_path))
        assert "bom-skill" in {s["name"] for s in _list_skills()}

    def test_safe_skill_name_folds_nfc_and_nfd_alike(self) -> None:
        from rebrew.skills import safe_skill_name

        # Without NFC first, the NFD spelling kept "e" and turned the
        # combining acute into a separator: "cafe-skill" vs "caf-skill".
        assert safe_skill_name("caf\u00e9-skill") == safe_skill_name("cafe\u0301-skill")
