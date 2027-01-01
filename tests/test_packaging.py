"""Packaging contract — what the wheel/sdist must declare and ship.

Static checks against pyproject.toml / MANIFEST.in / packaged data files.
CI's ``package`` job still builds and smoke-installs the wheel; this module
pins the metadata honesty rules that keep that artifact PyPI-safe.
"""

from __future__ import annotations

import ast
import inspect
import os
import re
import subprocess
import sys
import tomllib
from functools import cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any
lazy from collections.abc import Iterator

import pytest
from cli_json import cli_payload
from session_cache import build_once, session_lock

from tools import release_check

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"
MANIFEST = ROOT / "MANIFEST.in"
PKG = ROOT / "src" / "rebrew"


@cache
def _pkg_py_files() -> tuple[Path, ...]:
    """Packaged ``*.py`` paths; several packaging scans re-walk the same tree."""
    return tuple(sorted(PKG.rglob("*.py")))


@cache
def _pkg_file_text(path: Path) -> str:
    """Packaged source body; packaging scans re-read the same trees."""
    return path.read_text(encoding="utf-8")


@cache
def _changelog_text() -> str:
    """CHANGELOG.md body; packaging gates re-read the same multi-megabyte file."""
    return (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


@cache
def _last_tag() -> str:
    """Newest ``v*`` tag at HEAD; tag gates spawn one ``git describe`` per call."""
    proc = subprocess.run(
        ["git", "describe", "--tags", "--abbrev=0"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        if os.environ.get("GITHUB_ACTIONS"):
            pytest.fail("expected a v* tag in CI (test job must fetch tags)")
        pytest.skip("no v* tags in this checkout")
    return proc.stdout.strip()


@cache
def _merged_v_tags() -> tuple[str, ...]:
    """``v*`` tags merged into HEAD; tag↔changelog gates share one ``git tag``."""
    proc = subprocess.run(
        # Only tags on this history: a maintenance branch carries its own
        # release line, not another branch's later tags.
        ["git", "tag", "--merged", "HEAD", "-l", "v*"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        if os.environ.get("GITHUB_ACTIONS"):
            pytest.fail(f"git tag failed in CI: {proc.stderr.strip()}")
        pytest.skip("not a git checkout (source archive)")
    tags = tuple(line.strip() for line in proc.stdout.splitlines() if line.strip())
    if not tags:
        # CI's test job sets fetch-tags: true so this runs on every PR;
        # skip only shallow local clones without tags.
        if os.environ.get("GITHUB_ACTIONS"):
            pytest.fail("expected v* tags in CI (test job checkout must set fetch-tags: true)")
        pytest.skip("no v* tags in this checkout (shallow/CI clone fetches none)")
    return tags


@cache
def _uv_lock_text() -> str:
    """``uv.lock`` body; floor, NOTICE, and SBOM checks re-parse the same lock."""
    return (ROOT / "uv.lock").read_text(encoding="utf-8")


@cache
def _pyproject_text() -> str:
    return PYPROJECT.read_text(encoding="utf-8")


@cache
def _pyproject_data() -> dict[str, Any]:
    return tomllib.loads(_pyproject_text())


@cache
def _makefile_text() -> str:
    return (ROOT / "Makefile").read_text(encoding="utf-8")


@cache
def _readme_text() -> str:
    return (ROOT / "README.md").read_text(encoding="utf-8")


@cache
def _notice_text() -> str:
    return (ROOT / "NOTICE").read_text(encoding="utf-8")


@cache
def _contributing_text() -> str:
    return (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")


@cache
def _manifest_text() -> str:
    return MANIFEST.read_text(encoding="utf-8")


@cache
def _python_version_text() -> str:
    return (ROOT / ".python-version").read_text(encoding="utf-8")


@cache
def _build_constraints_text() -> str:
    return (ROOT / "build-constraints.txt").read_text(encoding="utf-8")


_BREAKING_PREFIX = "- **Breaking:** "

CHANGELOG_GROUPS = ("Breaking", "Added", "Changed", "Removed", "Fixed", "Performance")

_GLUED_HEADING = re.compile(r"^### (" + "|".join(CHANGELOG_GROUPS) + r")- (.*)$")
#: Direct-dep floor lines in pyproject; compiled once for the lock sweep.
_DEP_FLOOR_RE = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+)\s*>=\s*(?P<floor>[0-9][0-9A-Za-z._+]*)")
#: ``uv.lock`` ``[[package]]`` fields; the license-table gate walks every block.
_LOCK_NAME_RE = re.compile(r'^name = "(.*)"', re.MULTILINE)
_LOCK_VERSION_RE = re.compile(r'^version = "(.*)"', re.MULTILINE)
_LOCK_SOURCE_RE = re.compile(r"^source = (.*)$", re.MULTILINE)

# Dev-only trees MANIFEST.in keeps out of the sdist: ``test_prunes_dev_trees``
# checks the manifest text, ``test_built_sdist_omits_dev_trees_and_egg_info_residue``
# the built archive.
_PRUNED_DEV_TREES = (
    "tests",
    "docs",
    "tools",
    ".agents",
    ".github",
    ".scratch",
    ".cache",
    ".hypothesis",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "build",
    "dist",
    "assets",
    "brand",
    "promo",
    "cmake",
    ".impeccable",
    ".venv",
    "venv",
    "rebrew.egg-info",
    "src/rebrew.egg-info",
)

# Root-level command-output dumps ``make clean`` deletes.  A release build
# from a dirty tree must not ship them even when present (see MANIFEST.in).
_SCRATCH_DUMPS = (
    "e.txt",
    "err.txt",
    "err2.txt",
    "err3.txt",
    "err4.txt",
    "o.txt",
    "out.txt",
    "out2.txt",
    "out3.txt",
    "out4.txt",
    "stderr.txt",
)


def _norm_changelog_line(line: str) -> str:
    """Ignore a Breaking label so a prefixed line still matches the tagged notes."""
    if line.startswith(_BREAKING_PREFIX):
        return "- " + line[len(_BREAKING_PREFIX) :]
    return line


def _expand_glued_heading(line: str) -> list[str]:
    """Split ``### Fixed- **entry.** rest`` into the heading and the bullet.

    A heading glued to its first bullet is a formatting slip, not a claim:
    reflowing it into ``### Fixed`` plus ``- **entry.** rest`` says nothing
    the tagged notes did not already say, so the frozen-section check has to
    match the reflowed form.  Only a tag written before
    ``test_no_section_glues_a_group_heading_to_its_bullet`` can carry one.
    """
    match = _GLUED_HEADING.match(line)
    if match is None:
        return [line]
    return [f"### {match.group(1)}", f"- {match.group(2)}"]


_RELEASE_HEADING = re.compile(r"^## \[(\d+\.\d+\.\d+)\](?: - |\s*$)", re.MULTILINE)
_SECTION_START = re.compile(r"^## \[", re.MULTILINE)
_GROUP_HEADING = re.compile(r"^### (.*)$", re.MULTILINE)


def _changelog_sections(body: str) -> dict[str, str]:
    """Body of each ``## [x.y.z]`` up to the next ``## [`` heading, first heading wins."""
    starts = [m.start() for m in _SECTION_START.finditer(body)]
    sections: dict[str, str] = {}
    for start, end in zip(starts, [*starts[1:], len(body)], strict=True):
        match = _RELEASE_HEADING.match(body, start)
        if match is not None:
            sections.setdefault(match.group(1), body[match.end() : end])
    return sections


def _project() -> dict:
    return _pyproject_data()["project"]


@cache
def _at_ref_cached(tag: str, path: str) -> str | None:
    """``git show`` for one path at *tag*; ``None`` when the path is absent."""
    proc = subprocess.run(
        ["git", "show", f"{tag}:{path}"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def _at_ref(*paths: str) -> str:
    """The contents of the first existing ``path`` at the latest tag, or skip."""
    last_tag = _last_tag()
    for path in paths:
        found = _at_ref_cached(last_tag, path)
        if found is not None:
            return found
    pytest.skip(f"cannot read {' or '.join(paths)} at {last_tag}")


def _notes_block(last_tag: str, subject: str) -> str:
    """The changelog block a breaking change about ``subject`` has to appear in.

    Between releases ``__version__`` stays pinned at the last tag, so the
    staged notes are the ``[Unreleased]`` block; once a release is being cut
    the same note belongs under the new ``[<version>]`` heading.  The block
    ends at the next release heading either way.
    """
    from rebrew import __version__

    text = _changelog_text()
    if __version__ != last_tag.lstrip("v"):
        header = f"## [{__version__}]"
        assert header in text, f"CHANGELOG.md has no {header} section for {subject}"
        block = text.split(header, 1)[1]
    else:
        first = next(line for line in text.splitlines() if line.startswith("## "))
        assert first == "## [Unreleased]", (
            f"{subject} changed since {last_tag} but CHANGELOG does not open with [Unreleased]"
        )
        block = text.split("## [Unreleased]", 1)[1]
    next_header = block.find("\n## [")
    return block if next_header == -1 else block[:next_header]


@pytest.fixture(scope="module")
def uv_cache_dir() -> str:
    """Resolve uv's dependency cache before per-test Rebrew cache isolation starts."""
    return subprocess.check_output(["uv", "cache", "dir"], text=True).strip()


def _build_dist(
    out: Path, kind: str, uv_cache_dir: str, tmp_path_factory: pytest.TempPathFactory
) -> str:
    """Build an archive in its own output directory and return its name.

    ``make build`` removes ``build/`` and the egg-info dirs before building
    because setuptools packs every file left in ``build/lib`` into the wheel
    (``install_lib`` copy_tree): residue from an aborted or bare ``uv build``
    — e.g. a module renamed since — ships in the wheel while the sdist,
    which never reads ``build/``, drops it.  Here setuptools builds in a
    fresh ``build_base`` under *out* (``DIST_EXTRA_CONFIG``), so the fixture
    wheel is the artifact a clean tree produces and the repository's
    ``build/`` (the coverage gate's ``build/coverage``) is never touched.
    Builds hold one session lock: each writes and removes the shared
    ``src/rebrew.egg-info``, so an overlapping build fails.
    """
    with session_lock(tmp_path_factory, "repo-build"):
        return _build_dist_locked(out, kind, uv_cache_dir)


def _build_dist_locked(out: Path, kind: str, uv_cache_dir: str) -> str:
    import shutil

    for residue in (ROOT / "rebrew.egg-info", PKG.parent / "rebrew.egg-info"):
        shutil.rmtree(residue, ignore_errors=True)
    work = out / ".build"
    work.mkdir()
    config = work / "setup.cfg"
    config.write_text(f"[build]\nbuild_base = {work}\n", encoding="utf-8")
    env = {
        **os.environ,
        "UV_CACHE_DIR": uv_cache_dir,
        "SOURCE_DATE_EPOCH": "0",
        "TZ": "UTC",
        "LC_ALL": "C",
        "PYTHONHASHSEED": "0",
        "DIST_EXTRA_CONFIG": str(config),
    }
    try:
        proc = subprocess.run(
            ["uv", "build", f"--{kind}", "--out-dir", str(out)],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    finally:
        shutil.rmtree(work)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    (archive,) = out.glob("*.whl" if kind == "wheel" else "*.tar.gz")
    return archive.name


@pytest.fixture(scope="module")
def wheel(tmp_path_factory: pytest.TempPathFactory, uv_cache_dir: str) -> Path:
    """The session's wheel, built once; read it, never write to it."""
    directory, name = build_once(
        tmp_path_factory,
        "packaging-wheel",
        lambda out: _build_dist(out, "wheel", uv_cache_dir, tmp_path_factory),
    )
    wheel: Path = directory / name
    return wheel


def _extras() -> dict[str, list[str]]:
    """The declared install extras, keyed by extra name."""
    data: dict[str, Any] = _pyproject_data()
    extras: dict[str, list[str]] = data["project"].get("optional-dependencies", {})
    return extras


class TestPackagingMetadata:
    def test_version_is_dynamic_from_package(self) -> None:
        proj = _project()
        assert "version" not in proj
        assert "version" in proj.get("dynamic", [])
        init = (PKG / "__init__.py").read_text(encoding="utf-8")
        assert '__version__ = "' in init

    def test_changelog_opens_with_unreleased_or_current_version(self) -> None:
        """Keep a Changelog: notes land under Unreleased until the tag bump.

        The dated ``[version]`` section must exist for every released
        ``__version__``; between tags the file opens with ``[Unreleased]``.
        """
        from rebrew import __version__

        text = _changelog_text()
        assert f"## [{__version__}]" in text
        first = next(line for line in text.splitlines() if line.startswith("## "))
        assert first == "## [Unreleased]" or first.startswith(f"## [{__version__}]")

    def test_every_git_tag_has_a_changelog_section(self) -> None:
        """Release tags must keep their dated notes (no swallowed sections).

        Past cuts dropped ``## [0.3.0]`` / ``## [0.9.0]`` headers into the
        next release body; this pins the tag→section contract so it cannot
        happen again without a failing packaging test.
        """
        tags = _merged_v_tags()
        text = _changelog_text()
        missing = [t for t in tags if f"## [{t.lstrip('v')}]" not in text]
        assert missing == [], f"CHANGELOG.md missing sections for tags: {missing}"

    def test_every_changelog_section_has_a_git_tag(self) -> None:
        """Dated sections must name a released tag, not a cut that never shipped.

        ``## [6.115.0]`` once carried full ``**Breaking:**`` notes and a
        release commit (``cb38fd878``) but no ``v6.115.0`` tag, so a consumer
        could not tell whether 6.115.0 existed, which wheel held those
        breaks, or whether the 6.116.0 notes re-described them.  A section
        for a version with no tag is either a tag that was never pushed
        (push it) or notes for a release that never happened (drop the
        section, or fold its entries into the next tagged release).
        """
        tags = {t.lstrip("v") for t in _merged_v_tags()}
        text = _changelog_text()
        sections = set(re.findall(r"^## \[(\d+\.\d+\.\d+)\]", text, flags=re.MULTILINE))
        # Historical cuts whose tags were never pushed stay readable (and
        # honest) only while their section says so up front; a bare dated
        # heading with no tag reads as a release that exists.
        never_tagged = set(
            re.findall(r"^## \[(\d+\.\d+\.\d+)\][^\n]*\n\n> Never tagged", text, flags=re.MULTILINE)
        )
        orphaned = sorted(sections - tags - never_tagged)
        assert orphaned == [], (
            f"CHANGELOG.md dated section(s) with no git tag: {orphaned} "
            "(tag the release commit, or drop the section)"
        )

    def test_each_version_has_exactly_one_changelog_section(self) -> None:
        """Two ``## [x.y.z]`` headings split one release's notes in half.

        ``make release-check`` counts the entries of the first
        ``## [<version>]`` it finds and every consumer reads the first one
        too, so a second heading for the same version (an abandoned cut whose
        heading stayed below the older releases) makes the rest of the notes
        unreachable and lets the release ship with a partial section.
        """
        text = _changelog_text()
        counts: dict[str, int] = {}
        for match in re.finditer(r"^## \[(\d+\.\d+\.\d+)\]", text, flags=re.MULTILINE):
            counts[match.group(1)] = counts.get(match.group(1), 0) + 1
        repeated = sorted(v for v, n in counts.items() if n > 1)
        assert repeated == [], f"CHANGELOG.md has more than one section for: {repeated}"

    def test_patch_release_never_ships_a_breaking_entry(self) -> None:
        """A patch carries fixes; a behavior change needs at least a minor.

        ``CONTRIBUTING.md`` lets the library import surface break in a minor
        with a ``**Breaking:**`` entry, never in a patch, where a consumer
        pinning ``~=2.13.1`` would take the break without a version signal.
        No patch in the tag history carries one, so this is a real invariant
        rather than a new rule: it fails when a patch release edits behavior
        its ``x.y.z`` patch number promises it did not.
        """
        text = _changelog_text()
        offenders = [
            m.group(1)
            for m in re.finditer(
                r"^## \[(\d+\.\d+\.\d+)\][^\n]*$(.*?)(?=^## \[|\Z)",
                text,
                flags=re.MULTILINE | re.DOTALL,
            )
            if int(m.group(1).rsplit(".", 1)[1]) != 0 and "**Breaking:**" in m.group(2)
        ]
        assert offenders == [], f"patch release(s) carry a **Breaking:** entry: {offenders}"

    def test_unreleased_uses_each_changelog_group_once(self) -> None:
        """``[Unreleased]`` has at most one Added/Changed/Removed/Fixed group.

        Repeated groups scatter the next release's ``**Breaking:**`` entries,
        and a heading glued to its first bullet (``### Added- ...``) renders
        the entry as a heading.
        """
        text = _changelog_text()
        unreleased = text.split("## [Unreleased]", 1)[1].split("\n## [", 1)[0]
        heads = re.findall(r"^### (.*)$", unreleased, flags=re.MULTILINE)
        bad = [h for h in heads if h not in CHANGELOG_GROUPS]
        bad += [f"repeated {h}" for h in set(heads) if heads.count(h) > 1]
        assert bad == [], bad

    def test_no_section_glues_a_group_heading_to_its_bullet(self) -> None:
        """A group heading is a heading in every section, not just Unreleased.

        ``## [2.14.0]`` shipped ``### Fixed- **`make format-check` passes
        again.** Four test modules had drifted from``, so the entry and the
        four fixes that follow it rendered as one multi-line H3: the release
        notes a consumer reads for that tag had no ``Fixed`` group they could
        find, and every bullet under the glued heading looked like part of
        its title.  The Unreleased group check missed it because it only read
        the staged block, and a section only grows wrong at the release cut,
        where that block has just been emptied.
        """
        text = _changelog_text()
        bad = [h for h in _GROUP_HEADING.findall(text) if h not in CHANGELOG_GROUPS]
        assert bad == [], f"changelog heading glued to its bullet: {bad}"

    def test_unreleased_repeats_no_entry(self) -> None:
        """``[Unreleased]`` lists every change exactly once.

        A merge of two release-prep branches landed 38 copies of the same
        bullets in the section, so a reader counted one change several times
        and the next release note was roughly twice the work it described.
        The first line of an entry is its identity: two entries that open the
        same way describe the same change.
        """
        text = _changelog_text()
        unreleased = text.split("## [Unreleased]", 1)[1].split("\n## [", 1)[0]
        opens = re.findall(r"^- (.*)$", unreleased, flags=re.MULTILINE)
        assert len(opens) == len(set(opens)), sorted({o for o in opens if opens.count(o) > 1})

    def test_notes_added_after_the_tag_stay_unreleased(self) -> None:
        """A bullet written after the tag must not land in that tag's section.

        ``## [2.9.0]`` once gained entries for commits that came after the
        tag, so the published notes described code the release does not
        contain. A line may gain a ``**Breaking:**`` prefix, and a line may
        move up under ``[Unreleased]``. A released section may not grow a
        line the tag's changelog did not have.
        """
        from collections import Counter

        tagged_versions = {t.lstrip("v") for t in _merged_v_tags()}
        last_tag = _last_tag()
        show_text = _at_ref_cached(last_tag, "CHANGELOG.md")
        if show_text is None:
            pytest.skip(f"cannot read CHANGELOG.md at {last_tag}")

        text = _changelog_text()
        unreleased = text.split("## [Unreleased]", 1)[1].split("\n## [", 1)[0]
        unreleased_lines = {
            _norm_changelog_line(line) for line in unreleased.splitlines() if line.strip()
        }
        headings = [
            v
            for v in re.findall(r"^## \[(\d+\.\d+\.\d+)\]", show_text, flags=re.MULTILINE)
            if v in tagged_versions
        ]
        # The public documentation cleanup redacted entries already in this tag.
        if last_tag == "v6.149.0":
            redacted = _at_ref_cached("2829eef969b1d6ddb1aa8327c200f2b3fc4dae76", "CHANGELOG.md")
            assert redacted is not None
            show_text = redacted
        tagged_sections = _changelog_sections(show_text)
        current_sections = _changelog_sections(text)
        for version in headings:
            tagged = tagged_sections.get(version)
            current = current_sections.get(version)
            # A section declared never tagged is no release, even if a
            # local-only tag names its cut.
            if current is not None and "\n> Never tagged" in "\n" + current.lstrip():
                continue
            assert tagged is not None and current is not None
            tag_lines = [
                expanded
                for line in tagged.splitlines()
                if line.strip()
                for expanded in _expand_glued_heading(_norm_changelog_line(line))
            ]
            cur_lines = [
                _norm_changelog_line(line) for line in current.splitlines() if line.strip()
            ]
            index = 0
            for line in tag_lines:
                if index < len(cur_lines) and cur_lines[index] == line:
                    index += 1
            assert index == len(cur_lines), (
                f"## [{version}] has lines {last_tag}'s changelog does not:\n"
                + "\n".join(cur_lines[index:])
            )
            dropped = list((Counter(tag_lines) - Counter(cur_lines)).elements())
            stray = [line for line in dropped if line not in unreleased_lines]
            assert stray == [], (
                f"## [{version}] dropped notes that are not under [Unreleased]:\n"
                + "\n".join(stray)
            )

    def test_contributing_major_line_matches_package(self) -> None:
        from rebrew import __version__

        major = __version__.split(".", 1)[0]
        text = _contributing_text()
        assert f"Rebrew is {major}.x." in text

    def test_console_script_dropped_since_last_tag_is_breaking(self) -> None:
        """Dropping an installed command requires a breaking-change note.

        A ``[project.scripts]`` key that disappears (a rename writes a new key
        and drops the old) is a rename for whoever calls the script, so each
        dropped name needs a ``**Breaking:**`` entry naming it. Three renames
        in the 2.13.1 delta shipped with only one of them written down.
        """
        from rebrew import __version__

        last_tag = _last_tag()
        show_text = _at_ref_cached(last_tag, "pyproject.toml")
        if show_text is None:
            pytest.skip(f"cannot read pyproject.toml at {last_tag}")
        tagged_scripts = tomllib.loads(show_text)["project"].get("scripts", {})

        dropped = sorted(set(tagged_scripts) - set(_project().get("scripts", {})))
        if not dropped:
            pytest.skip(f"no console script removed since {last_tag}")

        text = _changelog_text()
        if __version__ != last_tag.lstrip("v"):
            section_hdr = f"## [{__version__}]"
            assert section_hdr in text, f"CHANGELOG.md has no {section_hdr} section"
            block = text.split(section_hdr, 1)[1]
        else:
            first = next(line for line in text.splitlines() if line.startswith("## "))
            assert first == "## [Unreleased]", (
                f"{last_tag} dropped the console scripts {', '.join(dropped)} but "
                f"CHANGELOG does not open with [Unreleased]"
            )
            block = text.split("## [Unreleased]", 1)[1]
        next_hdr = block.find("\n## [")
        if next_hdr != -1:
            block = block[:next_hdr]

        undeclared = [name for name in dropped if name not in block]
        assert undeclared == [], (
            f"console script(s) dropped since {last_tag} with no **Breaking:** "
            f"entry naming them under [Unreleased] or [{__version__}]: "
            f"{', '.join(undeclared)}"
        )

    def test_coverage_format_bump_since_last_tag_is_breaking_in_unreleased(self) -> None:
        """CONTRIBUTING: a coverage-format bump needs ``**Breaking:**`` notes.

        Between tags ``__version__`` stays pinned; a format bump lands under
        ``## [Unreleased]`` and must be labeled Breaking, matching schema ``"7"``
        in 2.4.0.  The format moved from a SQLite ``coverage.db`` (whose
        ``_CURRENT_DB_VERSION`` this gate pinned) to one clear-text
        ``coverage-<target>.toml`` per target, versioned by
        :data:`rebrew.coverage.toml._TOML_VERSION`; the policy is unchanged,
        because a reader that cannot read yesterday's file still has to be told
        so in the notes. Older tags without ``_TOML_VERSION`` are skipped.
        """
        from rebrew.coverage.toml import _TOML_VERSION

        last_tag = _last_tag()
        tagged = re.search(
            r"_TOML_VERSION\s*=\s*(\d+)",
            _at_ref("src/rebrew/coverage/toml.py", "src/rebrew/coverage_toml.py"),
        )
        if tagged is None:
            pytest.skip(f"no _TOML_VERSION at {last_tag}")
        if tagged.group(1) == str(_TOML_VERSION):
            return

        target_block = _notes_block(last_tag, f"the coverage format moved to {_TOML_VERSION!r}")
        assert "**Breaking:**" in target_block, (
            f"the coverage format {_TOML_VERSION!r} (was {tagged.group(1)!r} at "
            f"{last_tag}) must have a **Breaking:** entry under [Unreleased] or its version"
        )
        assert str(_TOML_VERSION) in target_block, (
            f"Breaking notes must name the coverage format version {_TOML_VERSION!r}"
        )
        assert "coverage" in target_block or "db_version" in target_block

    def test_compile_cache_schema_bump_since_last_tag_is_breaking_in_unreleased(self) -> None:
        """CONTRIBUTING: a compile-cache schema bump is ``**Breaking:**`` too.

        The policy names both on-disk formats; only ``coverage.db`` had a gate,
        so 5 -> 6 in 2.7.0 shipped under ``Fixed`` unprefixed.  A bump retires
        every entry written under the old keys, so the notes have to say so.
        """
        from rebrew.compiler.cache import CACHE_SCHEMA_VERSION

        last_tag = _last_tag()
        tagged = re.search(
            r"^CACHE_SCHEMA_VERSION\s*=\s*(\d+)",
            _at_ref("src/rebrew/compiler/cache.py"),
            flags=re.MULTILINE,
        )
        if tagged is None:
            pytest.skip(f"no CACHE_SCHEMA_VERSION at {last_tag}")
        if tagged.group(1) == str(CACHE_SCHEMA_VERSION):
            return

        target_block = _notes_block(
            last_tag, f"the compile cache is at schema {CACHE_SCHEMA_VERSION}"
        )
        assert "**Breaking:**" in target_block, (
            f"the compile cache moved to schema {CACHE_SCHEMA_VERSION} (was "
            f"{tagged.group(1)} at {last_tag}) with no **Breaking:** entry naming it"
        )
        assert "CACHE_SCHEMA_VERSION" in target_block or (
            f"cache schema {CACHE_SCHEMA_VERSION}" in target_block
        ), f"Breaking notes must name compile-cache schema {CACHE_SCHEMA_VERSION}"

    def test_raised_minimum_python_since_last_tag_is_breaking_in_unreleased(self) -> None:
        """CONTRIBUTING names a raised minimum Python as ``**Breaking:``."""
        last_tag = _last_tag()
        tagged = tomllib.loads(_at_ref("pyproject.toml"))["project"]
        floor = _project()["requires-python"]
        if tagged.get("requires-python") == floor:
            return

        target_block = _notes_block(last_tag, f"the Python floor moved to {floor}")
        assert "**Breaking:**" in target_block, (
            f"requires-python moved to {floor!r} (was "
            f"{tagged.get('requires-python')!r} at {last_tag}) with no **Breaking:** entry"
        )
        assert "python" in target_block.lower()

    def test_dispatch_schema_digest_in_notes_matches_code(self) -> None:
        """A digest quoted in the notes must be the digest the code ships.

        ``DISPATCH_SCHEMA_SHA256`` moved twice while notes were staged for
        one release; the summary entry still named the first move's digest,
        so a client refreshing against the notes pinned a schema the worker
        no longer served. Between tags the staged block is ``[Unreleased]``;
        at the cut it is ``[<version>]``.
        """
        from rebrew.ops.core import DISPATCH_SCHEMA_SHA256

        last_tag = _last_tag()
        tagged = re.search(
            r'^DISPATCH_SCHEMA_SHA256\s*=\s*"([0-9a-f]{64})"',
            _at_ref("src/rebrew/ops/core.py"),
            flags=re.MULTILINE,
        )
        if tagged is None:
            pytest.skip(f"no DISPATCH_SCHEMA_SHA256 at {last_tag}")
        if tagged.group(1) == DISPATCH_SCHEMA_SHA256:
            return

        target_block = _notes_block(
            last_tag, f"the dispatch schema moved to {DISPATCH_SCHEMA_SHA256}"
        )
        # The move may already be released: its entry then sits under the last
        # [version] heading, not in [Unreleased]. Fall back to the whole
        # notes; the retired-digest check below still applies everywhere.
        if not any(DISPATCH_SCHEMA_SHA256 in line for line in target_block.splitlines()):
            target_block = _changelog_text()
        quoted = set(re.findall(r"\b[0-9a-f]{64}\b", target_block))
        assert any(
            line.startswith("- **Breaking:**") and DISPATCH_SCHEMA_SHA256 in line
            for line in target_block.splitlines()
        ), (
            f"DISPATCH_SCHEMA_SHA256 moved to {DISPATCH_SCHEMA_SHA256} (was "
            f"{tagged.group(1)} at {last_tag}) with no **Breaking:** entry naming it"
        )
        assert tagged.group(1) not in quoted, (
            f"notes still quote the retired digest {tagged.group(1)}; "
            "refresh the DISPATCH_SCHEMA_SHA256 entry"
        )

    def test_removed_install_extra_since_last_tag_is_breaking_in_unreleased(self) -> None:
        """Removing an install extra requires a ``**Breaking:**`` entry.

        An extra is how a consumer asks for an optional dependency, so
        dropping its name fails ``pip install rebrew[<extra>]`` outright.
        """
        last_tag = _last_tag()
        tagged = tomllib.loads(_at_ref("pyproject.toml"))["project"]
        dropped = sorted(set(tagged.get("optional-dependencies", {})) - set(_extras()))
        if not dropped:
            pytest.skip(f"no install extra removed since {last_tag}")

        target_block = _notes_block(last_tag, f"install extras {', '.join(dropped)} were removed")
        undeclared = [name for name in dropped if name not in target_block]
        assert undeclared == [], (
            f"install extra(s) removed since {last_tag} with no **Breaking:** entry "
            f"naming them: {', '.join(undeclared)}"
        )

    def test_config_warn_to_raise_since_last_tag_is_breaking_in_unreleased(self) -> None:
        """A config value that warned-and-fell-back now fails load: Breaking.

        ``as_bool`` (stringy boolean), ``lint_enum`` (typo'd lint enum),
        the link-version string check, and ``link.tsaware`` each warned and
        substituted a default at the last tag; they raise ``ConfigError``
        now, so a project relying on the fallback fails every command on
        upgrade.  The gate fires only while the tagged bodies still carry
        the fallback phrases: once a release carries the raise, the next
        delta has nothing to pin.
        """
        last_tag = _last_tag()
        schema_tagged = _at_ref("src/rebrew/config/schema.py")
        project_tagged = _at_ref("src/rebrew/config/project.py")
        fell_back = (
            "using default False" in schema_tagged
            or "using 'none'" in project_tagged
            or "; ignoring" in project_tagged
        )
        if not fell_back:
            pytest.skip(f"config warn-and-fallback already gone at {last_tag}")
        target_block = _notes_block(last_tag, "config load failing on warned values")
        breaking = [
            line for line in target_block.splitlines() if line.startswith("- **Breaking:**")
        ]
        assert any("as_bool" in line and "lint_enum" in line for line in breaking), (
            f"config warn-to-raise since {last_tag} has no **Breaking:** entry "
            "naming as_bool and lint_enum under [Unreleased] or its version"
        )
        assert any("link.tsaware" in line for line in breaking), (
            f"config warn-to-raise since {last_tag} has no **Breaking:** entry "
            "naming link.tsaware under [Unreleased] or its version"
        )

    def test_requires_python_matches_ci_floor(self) -> None:
        assert _project()["requires-python"] == ">=3.15"
        python_version = _python_version_text().strip()
        assert re.fullmatch(r"3\.15\.\d+", python_version)
        # The package job takes the shared action's default python-version.
        workflow = _pkg_file_text(ROOT / ".github/workflows/ci.yml")
        assert f'python-version: ["{python_version}"]' in workflow
        package_job = workflow.split("\n  package:\n", 1)[1].split("\n  cli-contract:\n", 1)[0]
        assert "uses: ./.github/actions/uv-env" in package_job
        assert "python-version:" not in package_job
        action = _pkg_file_text(ROOT / ".github/actions/uv-env/action.yml")
        assert f'default: "{python_version}"' in action

    def test_build_system_pins_exact_setuptools(self) -> None:
        """Isolated ``uv build`` resolves build-system.requires from PyPI.

        A range would let a new setuptools patch change wheel layout without
        a lockfile bump; keep the verified build backend pin exact.
        """
        data = _pyproject_data()
        requires = data["build-system"]["requires"]
        assert requires == ["setuptools==84.2.1"], requires
        assert data["build-system"]["build-backend"] == "setuptools.build_meta"
        constraints = _build_constraints_text()
        st_ver = requires[0].removeprefix("setuptools==")
        assert f"setuptools=={st_ver} " in constraints, (
            f"build-constraints.txt missing setuptools=={st_ver} pin from pyproject.toml"
        )

    def test_maturin_pin_matches_flirt_sdist_build_system(self) -> None:
        """``make setup`` builds python-flirt from its hash-pinned sdist where no wheel matches.

        The sdist's ``[build-system]`` is the only pin ``uv sync`` sees: it
        builds in an isolated env with ``maturin==1.15.0`` exactly, while
        ``uv.lock`` records only flirt's dev-extra ``maturin>=1.7.4`` and the
        Makefile's ``MATURIN_VERSION`` merely warns on a drifted host maturin.
        Nothing compared the two, so the Makefile comment claimed the host
        pin constrained the build backend range it never reaches, and a
        flirt bump moving the sdist pin would leave the advice stale.
        """
        makefile = _makefile_text()
        m = re.search(r"(?m)^MATURIN_VERSION\s*=\s*(\S+)\s*$", makefile)
        assert m is not None, "MATURIN_VERSION missing from Makefile"
        assert m.group(1) == "1.15.0", m.group(1)

    def test_license_file_ships(self) -> None:
        proj = _project()
        assert proj.get("license") == "MIT"
        assert (ROOT / "LICENSE").is_file()
        assert "LICENSE" in proj.get("license-files", ["LICENSE"])
        assert "NOTICE" in proj["license-files"]
        notice = _notice_text()
        # Wheel consumers need the non-permissive and attribution-bearing
        # grants traced to upstream.
        for needle in (
            "resembl",
            "GPL-3.0-only",
            "m2c",
            "c632946b8cfbe8fce442b522dba92dfa72f1f317",
            "pyvex",
            "BSD-2-Clause AND GPL-2.0-or-later",
            "LibVEX",
            "lmdb",
            "OLDAP-2.8",
        ):
            assert needle in notice, needle
        # Vendored ``toolchains.json`` is MIT under a third-party holder:
        # MIT requires the copyright and permission notices in copies, and
        # NOTICE is the license file the wheel carries for it (the upstream
        # LICENSE text itself is not vendored).
        section = notice.split("Vendored data: recompile-toolchains", 1)[1].split(
            "\nVendored data:", 1
        )[0]
        assert "Copyright (c) 2026 rebrew-toolchains contributors" in section
        assert "Permission is hereby granted" in section
        assert "shall be included in all" in section

    def test_attribution_family_covers_the_openldap_grant(self) -> None:
        """``_NOTICE_FAMILIES`` must see the grants its own table attributes.

        The regex is what decides which installed distributions the SBOM has to
        name by hand, so a family it does not match is a grant the audit can
        never surface.  ``lmdb`` (angr's key-value store, the ``prove`` extra)
        declares ``OLDAP-2.8``: not reciprocal, but a redistribution has to
        carry the upstream notice.  The list is a literal, so pin the one
        member that no other entry in the tree exercises.
        """
        from tools.generate_sbom import _NOTICE_EXPRESSIONS, _NOTICE_FAMILIES

        assert _NOTICE_FAMILIES.search("OLDAP-2.8")
        assert _NOTICE_EXPRESSIONS["lmdb"] == "OLDAP-2.8"

    def test_classifiers_declare_typed_console_package(self) -> None:
        """The wheel advertises a typed console tool for developers.

        The ``Typing :: Typed`` classifier describes the distribution. The
        separately packaged ``py.typed`` marker signals typing to consumers.
        """
        classifiers = set(_project()["classifiers"])
        assert "Typing :: Typed" in classifiers
        assert "Environment :: Console" in classifiers
        assert "Intended Audience :: Developers" in classifiers

    def test_optional_dependencies_are_pypi_safe(self) -> None:
        """Wheel Requires-Dist must not carry git/path/direct-URL pins.

        Path (resembl) and git (m2c) deps belong in [dependency-groups] so a
        ``pip install rebrew[…]`` cannot resolve the wrong PyPI name or fail
        Warehouse's direct-URL rejection.
        """
        extras = _project().get("optional-dependencies", {})
        assert "similarity" not in extras
        assert "m2c" not in extras
        for name, deps in extras.items():
            for dep in deps:
                assert "@" not in dep, f"extra {name!r} has direct URL: {dep}"
                assert "git+" not in dep, f"extra {name!r} has git URL: {dep}"

    def test_core_direct_url_dep_is_the_single_pinned_exception(self) -> None:
        """Core carries one logical direct-URL pin: hash-pinned python-flirt.

        Warehouse rejects direct-URL requirements, so no new *logical*
        dependency may enter ``[project].dependencies`` silently: the sole
        exception stays a versioned binding-release artifact carrying a
        sha256 fragment that matches ``uv.lock``.  ``library/flirt.py``
        already degrades without the binding, so the pin is removable the
        day an upstream wheel exists.

        The one logical pin is spelled once per artifact: a prebuilt wheel
        for each qualified cp315 platform, plus the sdist for everyone else
        (the fallback marker is the disjunction of the wheel markers'
        negations, so exactly one line is active per environment).  A bare
        sdist URL — the previous spelling — forced every installer to build
        the Rust binding from source even where a wheel exists.
        """
        core = _project()["dependencies"]
        direct = [dep for dep in core if "@" in dep]
        assert direct, "python-flirt direct-URL pin vanished from core dependencies"
        names = {dep.split(" @ ", 1)[0] for dep in direct}
        assert names == {"python-flirt"}, names
        for dep in direct:
            assert dep.startswith("python-flirt @ https://"), dep
            assert "git+" not in dep and "://" in dep.split("@", 1)[1], dep
            url, _, fragment = dep.partition("#sha256=")
            fragment = fragment.split(" ", 1)[0].split(";", 1)[0].strip()
            assert fragment and len(fragment) == 64, dep
            int(fragment, 16)
            assert "python_flirt-" in url, dep
        lock = _uv_lock_text()
        # uv forks one lock entry per direct URL, so the hashes span every block.
        block = "".join(
            entry for entry in lock.split("[[package]]") if 'name = "python-flirt"\n' in entry
        )
        for dep in direct:
            fragment = dep.partition("#sha256=")[2].split(" ", 1)[0].split(";", 1)[0].strip()
            assert f"sha256:{fragment}" in block, dep

    def test_flirt_direct_urls_cover_each_environment_exactly_once(self) -> None:
        """The python-flirt markers partition the environment space.

        Two active lines make the resolver demand two artifacts for one
        distribution; zero active lines drops the binding with no error at
        install time (``library/flirt.py`` only warns).  Evaluate every
        marker against representative environments — each qualified platform,
        plus the fallbacks (other arch, other OS, other python,
        non-CPython) — and demand exactly one hit each, with the qualified
        cp315 hosts landing on their platform wheel, never the sdist.

        ``packaging`` is only a transitive dev dependency (via pytest), so
        the marker expressions — a flat ``and``/``or`` chain over
        ``name == 'value'`` / ``name != 'value'`` comparisons, the only
        shapes pyproject.toml may use here — are evaluated directly.
        """
        direct = [dep for dep in _project()["dependencies"] if dep.startswith("python-flirt @ ")]
        assert direct
        markers = []
        for dep in direct:
            _, marker_text = dep.split(" ; ", 1) if " ; " in dep else (dep, "")
            markers.append((dep, marker_text))

        def _evaluate(expr: str, environment: dict[str, str]) -> bool:
            if not expr:
                return True
            terms = []
            for or_term in expr.split(" or "):
                if all(
                    _compare(part.strip(), environment)
                    for part in or_term.split(" and ")
                    if part.strip()
                ):
                    terms.append(True)
            return bool(terms)

        def _compare(part: str, environment: dict[str, str]) -> bool:
            m = re.fullmatch(r"(\w+) (==|!=) '([^']*)'", part)
            assert m is not None, f"unsupported marker term (extend the evaluator): {part!r}"
            name, op, value = m.groups()
            actual = environment[name]
            return actual == value if op == "==" else actual != value

        def env(pv: str, impl: str, sys_platform: str, system: str, machine: str) -> dict[str, str]:
            return {
                "python_version": pv,
                "platform_python_implementation": impl,
                "implementation_name": impl.lower(),
                "sys_platform": sys_platform,
                "platform_system": system,
                "platform_machine": machine,
                "platform_release": "",
                "platform_version": "",
                "extra": "",
            }

        qualified = {
            "cp315 linux x86_64": env("3.15", "CPython", "linux", "Linux", "x86_64"),
            "cp315 linux aarch64": env("3.15", "CPython", "linux", "Linux", "aarch64"),
            "cp315 darwin arm64": env("3.15", "CPython", "darwin", "Darwin", "arm64"),
            "cp315 win32 AMD64": env("3.15", "CPython", "win32", "Windows", "AMD64"),
        }
        fallback = {
            "cp315 linux ppc64le": env("3.15", "CPython", "linux", "Linux", "ppc64le"),
            "cp315 darwin x86_64": env("3.15", "CPython", "darwin", "Darwin", "x86_64"),
            "cp315 win32 ARM64": env("3.15", "CPython", "win32", "Windows", "ARM64"),
            "cp314 linux x86_64": env("3.14", "CPython", "linux", "Linux", "x86_64"),
            "cp316 linux x86_64": env("3.16", "CPython", "linux", "Linux", "x86_64"),
            "pypy linux x86_64": env("3.15", "PyPy", "linux", "Linux", "x86_64"),
            "cp315 freebsd amd64": env("3.15", "CPython", "freebsd13", "FreeBSD", "amd64"),
        }
        for label, environment in {**qualified, **fallback}.items():
            hits = [dep for dep, marker in markers if _evaluate(marker, environment)]
            assert len(hits) == 1, f"{label}: {len(hits)} python-flirt deps active: {hits}"
        for label, environment in qualified.items():
            (hit,) = [dep for dep, marker in markers if _evaluate(marker, environment)]
            assert ".whl" in hit, f"{label}: qualified host fell back to the sdist: {hit}"

    def test_linux_flirt_wheels_name_their_libc_floor(self) -> None:
        """Linux wheels are ``manylinux_2_28``: glibc 2.28+ only.

        PEP 508 markers have no libc variable, so Linux musl hosts and
        glibc < 2.28 select a manylinux_2_28 wheel and reject it at install
        with no sdist fallback. The fix cannot live in the marker; the
        README and the runtime hint must name the floor and the pinned-sdist
        override, and the linux URLs must keep stating the floor they need.
        """
        direct = [dep for dep in _project()["dependencies"] if dep.startswith("python-flirt @ ")]
        linux_wheels = [d for d in direct if "manylinux" in d]
        assert len(linux_wheels) == 2, linux_wheels
        for dep in linux_wheels:
            assert "manylinux_2_28" in dep, dep
        readme = _readme_text()
        assert "glibc 2.28+" in readme
        assert "musl" in readme
        assert "override" in readme
        from rebrew.library.flirt import FLIRT_MISSING_MSG

        assert "musl" in FLIRT_MISSING_MSG
        assert "glibc < 2.28" in FLIRT_MISSING_MSG

    def test_m2c_rev_is_pinned_everywhere(self) -> None:
        """The audited m2c commit must be the only one the tree can point at.

        m2c is not on PyPI under its real name, so every install path is a
        direct git URL.  A floating branch in the ``fetch_m2c`` docstring hands
        the decompiler whatever upstream HEAD happens to be; the dependency
        group, ``uv.lock`` and ``NOTICE`` carry the reviewed commit, and the
        GPL grant in ``NOTICE`` is made against that commit.
        """
        import rebrew.decompiler

        data = _pyproject_data()
        (grouped,) = data["dependency-groups"]["m2c"]
        rev = grouped.rsplit("@", 1)[1]
        assert re.fullmatch(r"[0-9a-f]{40}", rev), rev
        assert f"m2c.git@{rev}" in _notice_text()
        assert f"m2c.git?rev={rev}" in _uv_lock_text()
        # Every install command in the shipped source carries the rev; a bare
        # `m2c.git"` is the unpinned form this test exists to stop.
        doc = inspect.getdoc(rebrew.decompiler.fetch_m2c) or ""
        install_lines = [line for line in doc.splitlines() if "pip install" in line]
        assert install_lines, "fetch_m2c no longer documents how to install m2c"
        for line in install_lines:
            assert f"m2c.git@{rev}" in line, f"unpinned m2c install: {line.strip()}"
        for path in _pkg_py_files():
            text = _pkg_file_text(path)
            if "matt-kempster/m2c.git" not in text:
                continue
            for line in text.splitlines():
                if "matt-kempster/m2c.git" not in line or "pip install" not in line:
                    continue
                assert f"m2c.git@{rev}" in line, (
                    f"{path.name}: unpinned m2c install: {line.strip()}"
                )

    def test_notice_versions_match_the_lock(self) -> None:
        """NOTICE attributes a grant to a version; a lock bump must move it.

        The grant text is checked elsewhere.  The version it is attached to
        was not, so angr, pyvex, hypothesis, pycryptodome, and python-discovery
        kept naming revisions the lock had already left.  A consumer tracing a
        grant back to its origin would look up an artifact this tree no longer
        ships.
        """
        locked: dict[str, str] = {}
        current: str | None = None
        for line in _uv_lock_text().splitlines():
            if line.startswith("name = "):
                current = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("version = ") and current and current not in locked:
                locked[current] = line.split("=", 1)[1].strip().strip('"')
        notice = _notice_text()
        stale = [
            f"{name} {version} (lock pins {locked[name]})"
            for name, version in re.findall(
                r"([A-Za-z][\w-]*) (\d+\.\d+\.\d+(?:\+[A-Za-z0-9.]+)?)", notice
            )
            if name in locked
            and locked[name] != version
            and not locked[name].startswith(version + "+")
        ]
        assert stale == [], f"NOTICE names versions the lock no longer pins: {stale}"

    def test_extra_install_hints_name_the_distribution(self) -> None:
        """Missing-extra hints must name the git source the README installs from.

        rebrew is not published to PyPI, so a bare ``pip install 'rebrew[…]'``
        resolves a PyPI name this project does not own, and does not reach the
        ``uv tool install`` venv. Editable ``.[extra]`` hints strand anyone
        without a source tree beside them.
        """
        from rebrew.binsync.serial import _DECLIB_MISSING_MSG
        from rebrew.matching.prove import _ANGR_MISSING_MSG

        version = __import__("rebrew").__version__
        pinned = f"@ git+https://github.com/maci0/rebrew.git@v{version}"
        readme = _readme_text()
        # Every git install carries this release's tag: an unpinned
        # ``git+`` URL resolves the moving default branch, so a user
        # following a hint from an older release could pull newer,
        # unreviewed code.  The runtime messages build the tag from
        # ``__version__`` so they cannot drift from the README pin.
        assert "uv tool install git+https://github.com/maci0/rebrew.git@v" in readme
        assert "rebrew.git@v" + version in readme
        assert f"uv tool install --reinstall 'rebrew[prove] {pinned}'" in _ANGR_MISSING_MSG
        assert "--editable '/path/to/rebrew[prove]'" in _ANGR_MISSING_MSG
        assert "uv sync --extra prove" not in _ANGR_MISSING_MSG
        assert f"uv tool install --reinstall 'rebrew[binsync] {pinned}'" in _DECLIB_MISSING_MSG
        assert "'rebrew[prove] @ git+https://github.com/maci0/rebrew.git@v" in readme
        from rebrew.binary.asm import _get_capstone_x86
        from rebrew.c_syntax.parser import _get_parser
        from rebrew.doctor.integrations import check_binsync_state, check_optional_tools
        from rebrew.library.flirt import FLIRT_MISSING_MSG
        from rebrew.metadata.pgsql import _driver as _pgsql_driver

        assert f"uv tool install --reinstall rebrew {pinned} " in FLIRT_MISSING_MSG
        # Core dependencies (capstone, tree-sitter) and the pgsql extra use
        # the same pinned reinstall form. A ``uv pip install`` never reaches
        # a ``uv tool`` venv, and a bare ``rebrew[pgsql]`` name resolves a
        # PyPI package this project does not own.
        core_hints: list[str] = []
        saved_capstone = sys.modules.get("capstone")
        sys.modules["capstone"] = None  # type: ignore[assignment]
        try:
            _get_capstone_x86()
        except Exception as exc:
            assert "capstone required" in str(exc)
            core_hints.append(str(exc))
        else:
            pytest.fail("poisoned capstone must raise, not return")
        finally:
            if saved_capstone is None:
                sys.modules.pop("capstone", None)
            else:
                sys.modules["capstone"] = saved_capstone
        import rebrew.c_syntax.parser as _parser_mod

        saved_language = _parser_mod._language
        saved_ts_c = sys.modules.get("tree_sitter_c")
        _parser_mod._language = None
        sys.modules["tree_sitter_c"] = None  # type: ignore[assignment]
        try:
            _get_parser()
        except ImportError as exc:
            assert "tree-sitter and tree-sitter-c are required" in str(exc)
            core_hints.append(str(exc))
        else:
            pytest.fail("poisoned tree_sitter_c must raise ImportError, not return")
        finally:
            _parser_mod._language = saved_language
            if saved_ts_c is None:
                sys.modules.pop("tree_sitter_c", None)
            else:
                sys.modules["tree_sitter_c"] = saved_ts_c
        saved_psycopg = sys.modules.get("psycopg")
        sys.modules["psycopg"] = None  # type: ignore[assignment]
        try:
            _pgsql_driver()
        except Exception as exc:
            assert "libpq" in str(exc)
            core_hints.append(str(exc))
        else:
            pytest.fail("poisoned psycopg must raise, not return")
        finally:
            if saved_psycopg is None:
                sys.modules.pop("psycopg", None)
            else:
                sys.modules["psycopg"] = saved_psycopg
        assert len(core_hints) == 3, core_hints
        for text in core_hints:
            assert f"uv tool install --reinstall rebrew {pinned}" in text or (
                f"uv tool install --reinstall 'rebrew[pgsql] {pinned}'" in text
            ), text
            assert "uv pip install" not in text
            assert "--with angr" not in text
        # Doctor must probe with the same pinned forms, never a bare
        # ``--with angr`` / checkout-only ``uv sync --extra`` default:
        # doctor runs in the installed tool venv, where neither reaches it.
        prove_fix = check_optional_tools().fix or ""
        assert f"uv tool install --reinstall 'rebrew[prove] {pinned}'" in prove_fix, prove_fix
        assert "--editable '/path/to/rebrew[prove]'" in prove_fix
        assert "uv sync --extra prove" not in prove_fix
        assert "--with angr" not in prove_fix
        binsync_cfg = SimpleNamespace(binsync_state_dir="/nonexistent/rebrew-state")
        # check_binsync_state names the pinned reinstall only on its
        # missing-declib branch; with declib installed (the --all-extras
        # sync) a nonexistent state dir falls through to the export hint.
        # Poison declib like the capstone/tree-sitter probes above so the
        # branch under test runs regardless of which extras are synced.
        saved_declib = sys.modules.get("declib")
        sys.modules["declib"] = None  # type: ignore[assignment]
        try:
            binsync_fix = check_binsync_state(binsync_cfg).fix or ""  # type: ignore[arg-type]
        finally:
            if saved_declib is None:
                sys.modules.pop("declib", None)
            else:
                sys.modules["declib"] = saved_declib
        assert f"uv tool install --reinstall 'rebrew[binsync] {pinned}'" in binsync_fix, binsync_fix
        for text in (
            _ANGR_MISSING_MSG,
            _DECLIB_MISSING_MSG,
            FLIRT_MISSING_MSG,
            readme,
            *core_hints,
            prove_fix,
            binsync_fix,
        ):
            assert "pip install 'rebrew[" not in text
            assert 'install -e ".[' not in text
            assert "rebrew.git' " not in text.replace("rebrew.git@v", "")
        # Docs outside the README must not carry the floating form either:
        # an unpinned git URL silently tracks the default branch, so the
        # documented install differs from the tested/pinned release.
        for doc in (
            "docs/PYTHON_API.md",
            "docs/BINSYNC_INTEGRATION.md",
            "docs/GETTING_STARTED.md",
        ):
            body = (ROOT / doc).read_text(encoding="utf-8")
            assert f"rebrew.git@v{version}" in body, doc
            assert "rebrew.git' " not in body.replace("rebrew.git@v", "")
            assert "rebrew.git`" not in body.replace("rebrew.git@v", "")

    def test_non_pypi_deps_live_in_dependency_groups(self) -> None:
        data = _pyproject_data()
        groups = data.get("dependency-groups", {})
        assert "similarity" in groups
        assert "m2c" in groups
        assert any(d == "resembl" or d.startswith("resembl") for d in groups["similarity"])
        assert any("git+" in d or "@" in d for d in groups["m2c"])

    def test_direct_dep_floors_match_lock(self) -> None:
        """pyproject floors must equal the audited lock versions.

        A lock-free install resolves the floor; keeping it equal to ``uv.lock``
        means ``pip install rebrew`` cannot pull an older advisory this tree
        already left behind.  When bumping the lock, bump the floor in the
        same change.
        """
        data = _pyproject_data()
        lock_text = _uv_lock_text()
        locked: dict[str, str] = {}
        cur: str | None = None
        for line in lock_text.splitlines():
            if line.startswith("name = "):
                cur = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("version = ") and cur and cur not in locked:
                locked[cur] = line.split("=", 1)[1].strip().strip('"')

        decls: list[str] = list(data["project"]["dependencies"])
        for extra_deps in data["project"].get("optional-dependencies", {}).values():
            decls.extend(extra_deps)
        for group_deps in data.get("dependency-groups", {}).values():
            decls.extend(group_deps)

        checked = 0
        for decl in decls:
            if "git+" in decl or decl.strip() == "resembl":
                continue
            m = _DEP_FLOOR_RE.match(decl.split("#", 1)[0].strip())
            if m is None:
                continue
            lock_name = m.group("name").lower().replace("_", "-")
            floor = m.group("floor")
            assert lock_name in locked, f"{lock_name} missing from uv.lock"
            assert locked[lock_name] == floor, (
                f"{lock_name}: floor {floor} != lock {locked[lock_name]}"
            )
            checked += 1
        assert checked >= 20, checked


class TestCycloneDxSbom:
    def test_generate_sbom_from_lock(self) -> None:
        from tools.generate_sbom import _project_version, build_bom

        bom = build_bom(_uv_lock_text(), _project_version())
        assert bom["bomFormat"] == "CycloneDX"
        assert bom["specVersion"] == "1.5"
        component = bom["metadata"]["component"]
        assert component["name"] == "rebrew"
        assert component["licenses"] == [{"license": {"id": "MIT"}}]
        assert component["purl"] == f"pkg:github/maci0/rebrew@v{component['version']}"
        assert component["bom-ref"] == component["purl"]
        refs = {(item["type"], item["url"]) for item in component["externalReferences"]}
        assert refs == {
            ("vcs", "https://github.com/maci0/rebrew"),
            ("website", "https://github.com/maci0/rebrew"),
            ("issue-tracker", "https://github.com/maci0/rebrew/issues"),
            ("release-notes", "https://github.com/maci0/rebrew/blob/main/CHANGELOG.md"),
            ("advisories", "https://github.com/maci0/rebrew/blob/main/SECURITY.md"),
        }
        by_name = {c["name"]: c for c in bom["components"]}
        # resembl 5.0.0 declares License-Expression: GPL-3.0-only.
        assert by_name["resembl"]["licenses"] == [{"expression": "GPL-3.0-only"}]
        assert by_name["m2c"]["licenses"] == [{"expression": "GPL-3.0-only"}]
        assert by_name["pyvex"]["licenses"] == [{"expression": "BSD-2-Clause AND GPL-2.0-or-later"}]
        assert by_name["certifi"]["licenses"] == [{"expression": "MPL-2.0"}]
        assert by_name["hypothesis"]["licenses"] == [{"expression": "MPL-2.0"}]
        # The declarations above are the locked artifacts' own.  A lock bump
        # that changes one has to update NOTICE too.  resembl (similarity
        # group) and pyvex (prove extra) are absent from a default `uv sync`
        # and from `uv sync --all-extras` respectively, so check each against
        # the installed artifact only where it is installed: the SBOM itself is
        # built from the lock and needs no environment.
        import importlib.metadata as importlib_metadata

        installed: dict[str, Any] = {}
        for dist in ("resembl", "pyvex", "certifi", "hypothesis"):
            try:
                installed[dist] = importlib_metadata.metadata(dist)
            except importlib_metadata.PackageNotFoundError:
                continue
        if "resembl" in installed:
            # The pinned sibling declares License-Expression (PEP 639).
            # A pin that predates it would have to bring "License: GPLv3" back.
            assert installed["resembl"].get("License-Expression") == "GPL-3.0-only"
        if "pyvex" in installed:
            assert installed["pyvex"].get("License-Expression") == (
                "BSD-2-Clause AND GPL-2.0-or-later"
            )
        # certifi and hypothesis ride every resolve, so this asserts the loop
        # above saw the environment rather than skipping over it.
        assert {"certifi", "hypothesis"} <= set(installed)
        # certifi predates PEP 639 and still uses the free-text field.
        assert installed["certifi"].get("License") == "MPL-2.0"
        assert installed["certifi"].get("License-Expression") is None
        assert installed["hypothesis"].get("License-Expression") == "MPL-2.0"
        names = {c["name"] for c in bom["components"]}
        assert "httpx" in names
        assert "typer" in names
        assert "rebrew" not in names
        # Registry wheels carry sha256 hashes in the lock.
        hashed = [c for c in bom["components"] if c.get("hashes")]
        assert len(hashed) > 10
        for c in bom["components"]:
            assert c["purl"].startswith("pkg:")
            assert c["version"]

    def test_url_artifacts_keep_distinct_provenance(self) -> None:
        """Same-version fork artifacts retain their own source and digest."""
        from urllib.parse import parse_qs, urlsplit

        from tools.generate_sbom import build_bom

        sources = {
            "https://example.org/releases/python_flirt-0.10.2.tar.gz": "a" * 64,
            "https://example.org/releases/python_flirt-0.10.2-cp315-cp315-win_amd64.whl": "b" * 64,
        }
        lock_text = "\n".join(
            f'[[package]]\nname = "python-flirt"\nversion = "0.10.2"\n'
            f'source = {{ url = "{url}" }}\n'
            f'sdist = {{ url = "{url}", hash = "sha256:{digest}" }}\n'
            for url, digest in sources.items()
        )
        components = build_bom(lock_text, "0.0.0")["components"]
        assert len(components) == 2
        assert len({component["bom-ref"] for component in components}) == 2
        for component in components:
            (reference,) = component["externalReferences"]
            assert reference["type"] == "distribution"
            url = reference["url"]
            assert component["purl"].startswith("pkg:generic/python-flirt@0.10.2?")
            assert component["bom-ref"] == component["purl"]
            assert parse_qs(urlsplit(component["purl"]).query) == {"download_url": [url]}
            assert component["hashes"] == [{"alg": "SHA-256", "content": sources[url]}]
            assert component["licenses"] == [
                {"license": {"name": "License :: OSI Approved :: Apache Software License"}}
            ]

    def test_every_component_carries_its_declared_license(self) -> None:
        """A component with no license field reads to a scanner as public domain.

        The grants come from tools/licenses.py, each transcribed from the pinned
        artifact's own METADATA; a lock bump that adds a package must add its
        row there or `make sbom` fails rather than emitting a blank field.
        """
        from tools.generate_sbom import _project_version, build_bom

        bom = build_bom(_uv_lock_text(), _project_version())
        for component in bom["components"]:
            (entry,) = component["licenses"]
            assert entry.keys() & {"expression", "license"}, component["name"]

    def test_every_component_is_scoped_required_or_optional(self) -> None:
        """The lock resolves one file for a dev group, two extras, and the
        runtime tree, so an unscoped BOM reads as shipping ty, pytest, and
        angr to every consumer of the wheel.  `required` is the closure of
        `[project].dependencies`; everything else the lock holds is optional.
        """
        from tools.generate_sbom import _project_version, build_bom

        bom = build_bom(_uv_lock_text(), _project_version())
        by_scope: dict[str, set[str]] = {"required": set(), "optional": set()}
        for component in bom["components"]:
            scope = component["scope"]
            assert scope in by_scope, f"{component['name']}: scope {scope!r}"
            by_scope[scope].add(component["name"])
        assert by_scope["required"], "no component resolved to the runtime closure"
        # Direct requirements and what the lock hangs off them.
        for name in (
            "brotli",
            "capstone",
            "click",
            "diskcache",
            "cachetools",
            "httpx",
            "jinja2",
            "lief",
            "markupsafe",
            "msgspec",
            "numpy",
            "pyyaml",
            "rapidfuzz",
            "rich",
            "rtoml",
            "tenacity",
            "tomlkit",
            "tree-sitter",
            "tree-sitter-c",
            "typer",
            "httpcore",
            "h11",
            "anyio",
        ):
            assert name in by_scope["required"], name
        # Dev group, the prove/binsync extras, and the non-shipping groups.
        for name in (
            "ty",
            "pytest",
            "ruff",
            "pre-commit",
            "hypothesis",
            "angr",
            "z3-solver",
            "declib",
            "pyghidra",
            "m2c",
            "resembl",
        ):
            assert name in by_scope["optional"], name
        assert not by_scope["required"] & by_scope["optional"]

    def test_validator_rejects_an_unscoped_or_all_optional_inventory(self) -> None:
        from tools.generate_sbom import MIN_COMPONENTS, validate_bom

        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "rebrew"}},
            "components": [
                {
                    "name": f"p{i}",
                    "licenses": [{"expression": "MIT"}],
                    "scope": "required",
                }
                for i in range(MIN_COMPONENTS)
            ],
        }
        validate_bom(bom)
        bom["components"][2].pop("scope")
        with pytest.raises(ValueError, match="without a CycloneDX scope"):
            validate_bom(bom)
        for component in bom["components"]:
            component["scope"] = "optional"
        with pytest.raises(ValueError, match="no component is scoped 'required'"):
            validate_bom(bom)

    def test_validator_rejects_an_unlicensed_component(self) -> None:
        from tools.generate_sbom import MIN_COMPONENTS, validate_bom

        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "rebrew"}},
            "components": [
                {
                    "name": f"p{i}",
                    "licenses": [{"expression": "MIT"}],
                    "scope": "required",
                }
                for i in range(MIN_COMPONENTS)
            ],
        }
        validate_bom(bom)
        bom["components"][3] = {"name": "blank"}
        with pytest.raises(ValueError, match="without a license"):
            validate_bom(bom)

    def test_license_table_covers_the_lock_exactly(self) -> None:
        """`uv lock --upgrade` adds a distribution; an unrecorded grant means the
        released SBOM and NOTICE both describe a tree nobody reviewed."""
        from tools.licenses import PATH_OR_GIT_LICENSES, REGISTRY_LICENSES

        lock_text = _uv_lock_text()
        registry: set[str] = set()
        by_name: dict[str, str] = {}
        for block in lock_text.split("[[package]]")[1:]:
            name = _LOCK_NAME_RE.search(block)
            version = _LOCK_VERSION_RE.search(block)
            source = _LOCK_SOURCE_RE.search(block)
            assert name, block
            if version is None:
                # The editable self-package; its version lives in the wheel.
                continue
            by_name.setdefault(name.group(1), version.group(1))
            if source and "registry" in source.group(1):
                registry.add(f"{name.group(1)}=={version.group(1)}")

        assert set(REGISTRY_LICENSES) == registry, {
            "unrecorded": sorted(registry - set(REGISTRY_LICENSES)),
            "stale": sorted(set(REGISTRY_LICENSES) - registry),
        }
        non_registry = {
            name
            for name in by_name
            if f"{name}=={by_name[name]}" not in registry and name != "rebrew"
        }
        assert set(PATH_OR_GIT_LICENSES) == non_registry, sorted(non_registry)
        recorded = dict(REGISTRY_LICENSES) | PATH_OR_GIT_LICENSES
        for key, value in recorded.items():
            assert value.strip(), key

    def test_license_table_records_a_grant_not_license_prose(self) -> None:
        """A value cut out of a multi-line ``License`` header is not a grant.

        ``tools/licenses.py`` records the string an artifact declares, and two
        locked distributions (``python-discovery``, ``pyxdia``) put the whole
        MIT text in that header.  Truncating it to the first line put
        ``"Permission is hereby granted..."`` and ``"Copyright 2024 ..."`` in
        the table, and the SBOM emitted them as license names a scanner cannot
        act on.  Neither opener may reappear: the grant is the trove
        classifier, the SPDX expression, or ``NOASSERTION``.
        """
        from tools.licenses import PATH_OR_GIT_LICENSES, REGISTRY_LICENSES

        recorded = dict(REGISTRY_LICENSES) | PATH_OR_GIT_LICENSES
        for key, value in recorded.items():
            assert not value.startswith(("Permission is hereby", "Copyright")), key

    def test_generated_bom_passes_its_own_validator(self) -> None:
        """`make sbom` gates on this, so the real lock must clear it."""
        from tools.generate_sbom import MIN_COMPONENTS, _project_version, build_bom, validate_bom

        bom = build_bom(_uv_lock_text(), _project_version())
        validate_bom(bom)
        # Pin the inventory the validator only shapes: a lock parsed short
        # must not pass as complete, and every component needs a license,
        # a scope, and at least one required runtime entry.
        assert bom["bomFormat"] == "CycloneDX"
        assert bom["specVersion"] == "1.5"
        assert "component" in bom["metadata"]
        components = bom["components"]
        assert len(components) >= MIN_COMPONENTS
        assert all(c.get("licenses") for c in components)
        assert all(c.get("scope") in {"required", "optional", "excluded"} for c in components)
        assert any(c.get("scope") == "required" for c in components)

    def test_components_sorted_by_canonical_name(self) -> None:
        """Component order must not depend on a lock stanza's name casing.

        PyPI legacy projects spell names with casing (``Django``,
        ``Zope.interface``); a raw-name sort interleaves them before the
        lowercase names while PEP 503 canonical order groups them. The
        BOM must sort by the canonical name so the same lock bytes
        always emit the same bytes.
        """
        from tools.generate_sbom import _project_version, build_bom, canonicalize

        bom = build_bom(_uv_lock_text(), _project_version())
        components = bom["components"]
        keys = [(canonicalize(c["name"]), c["version"], c.get("bom-ref", "")) for c in components]
        assert keys == sorted(keys), [c["name"] for c in components[:5]]

    def test_timestamp_comes_from_source_date_epoch(self) -> None:
        """`make sbom` sets SOURCE_DATE_EPOCH; the BOM must honor it.

        Without a timestamp the env var was inert and two builds of the same
        commit produced indistinguishable SBOMs with no creation time.  The
        timestamp is RFC3339 UTC derived from the epoch, so the output stays
        byte-identical across machines and dates.  A direct build_bom() call
        with no epoch omits the field (backward compatible).
        """
        from tools.generate_sbom import _project_version, build_bom, validate_bom

        lock = _uv_lock_text()
        stamped = build_bom(lock, _project_version(), 0)
        assert stamped["metadata"]["timestamp"] == "1970-01-01T00:00:00Z"
        validate_bom(stamped)
        unstamped = build_bom(lock, _project_version())
        assert "timestamp" not in unstamped["metadata"]
        validate_bom(unstamped)

    def test_sbom_cli_writes_without_an_installed_project(self, tmp_path: Path) -> None:
        import json
        import subprocess
        import sys

        output = tmp_path / "sbom.json"
        result = subprocess.run(
            [sys.executable, "-I", "-S", "tools/generate_sbom.py", "-o", str(output)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert json.loads(output.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"

    def test_epoch_past_9999_is_refused_before_build(self) -> None:
        """A 12-digit epoch fits the length check but not a timestamp.

        ``999999999999`` passed the old digit-count bound yet
        ``fromtimestamp`` raised inside the BOM build, surfacing as
        "generated SBOM is not scannable" for a bad clock input. The CLI
        must refuse it at the env parse (exit 1 naming the range) and
        ``build_bom`` must raise ValueError for a direct caller.
        """
        import os
        import subprocess
        import sys

        import pytest

        if sys.executable is None:  # pragma: no cover - never under pytest
            raise AssertionError("no interpreter to run the SBOM CLI")
        for raw in ("999999999999", "253402300800"):
            env = {**os.environ, "SOURCE_DATE_EPOCH": raw}
            result = subprocess.run(
                [sys.executable, "tools/generate_sbom.py", "-o", "/dev/null"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            assert result.returncode == 1, (raw, result.stdout, result.stderr)
            assert "0..253402300799" in result.stderr, (raw, result.stderr)
            assert "not scannable" not in result.stderr, (raw, result.stderr)
        from tools.generate_sbom import _project_version, build_bom

        lock = _uv_lock_text()
        with pytest.raises(ValueError, match="outside the 1970..9999 range"):
            build_bom(lock, _project_version(), 253402300800)

    def test_unset_epoch_defaults_to_zero_reproducibly(self) -> None:
        """Unset/empty SOURCE_DATE_EPOCH stamps epoch 0, never wall clock.

        ``make sbom`` on a non-git tree exports the empty expansion; the CLI
        must fold that into the same 0 default `make build` uses, so the
        shipped BOM is byte-identical for a given lockfile. A set-but-invalid
        value still fails (see above); only unset/empty defaults.
        """
        import os
        import subprocess
        import sys

        if sys.executable is None:  # pragma: no cover - never under pytest
            raise AssertionError("no interpreter to run the SBOM CLI")
        for env_extra in ({}, {"SOURCE_DATE_EPOCH": ""}):
            env = {k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"}
            env.update(env_extra)
            result = subprocess.run(
                [sys.executable, "tools/generate_sbom.py"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            assert result.returncode == 0, (env_extra, result.stderr)
            assert '"timestamp": "1970-01-01T00:00:00Z"' in result.stdout

    def test_validator_rejects_an_empty_inventory(self) -> None:
        """A BOM that inventories nothing reads to a scanner as a clean result."""
        from tools.generate_sbom import MIN_COMPONENTS, validate_bom

        empty = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "rebrew"}},
            "components": [],
        }
        with pytest.raises(ValueError, match=f"at least {MIN_COMPONENTS}"):
            validate_bom(empty)

    def test_validator_rejects_a_wrong_format_or_spec(self) -> None:
        from tools.generate_sbom import validate_bom

        base = {
            "metadata": {"component": {"name": "rebrew"}},
            "components": [{"name": "x"}] * 10,
        }
        with pytest.raises(ValueError, match="bomFormat"):
            validate_bom({**base, "bomFormat": "SPDX", "specVersion": "1.5"})
        with pytest.raises(ValueError, match="specVersion"):
            validate_bom({**base, "bomFormat": "CycloneDX", "specVersion": "1.4"})
        with pytest.raises(ValueError, match="metadata.component"):
            validate_bom({**base, "bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {}})

    def test_validator_rejects_a_hashless_downloaded_component(self) -> None:
        """A registry component with no lock sha256 reads as verified to a
        scanner but cannot be checked against anything it downloads."""
        from tools.generate_sbom import MIN_COMPONENTS, validate_bom

        def _component(name: str, purl: str) -> dict[str, object]:
            return {
                "name": name,
                "purl": purl,
                "licenses": [{"expression": "MIT"}],
                "scope": "required",
                "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
            }

        components: list[dict[str, object]] = [
            _component(f"p{i}", f"pkg:pypi/p{i}@1.0") for i in range(MIN_COMPONENTS)
        ]
        bom: dict[str, object] = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "rebrew"}},
            "components": components,
        }
        validate_bom(bom)
        # Git and path components legitimately carry no artifact hash (commit
        # pin / sibling checkout); registry and direct-URL ones do not pass.
        components[0] = {
            **components[0],
            "purl": "pkg:generic/m2c@0.1.0?vcs_url=https://example.invalid/m2c.git&commit="
            + "a" * 40,
        }
        components[0].pop("hashes", None)
        validate_bom(bom)
        components[1].pop("hashes", None)
        with pytest.raises(ValueError, match="without a lock sha256"):
            validate_bom(bom)

    def test_no_distribution_resolves_to_two_versions(self) -> None:
        """Two locked versions of one distribution double the CVE surface
        and split the license/floor gates (which key by bare name).  The
        two direct-URL artifacts of python-flirt/atheris share one version;
        a second version of anything is a resolution the tree never audited.
        """
        locked: dict[str, set[str]] = {}
        current_name: str | None = None
        for line in _uv_lock_text().splitlines():
            if line.startswith("name = "):
                current_name = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("version = ") and current_name is not None:
                version = line.split("=", 1)[1].strip().strip('"')
                locked.setdefault(current_name.lower().replace("_", "-"), set()).add(version)
                current_name = None
        assert "rebrew" not in locked or locked["rebrew"], "self-package stanza parsed"
        doubled = {name: sorted(v) for name, v in locked.items() if len(v) > 1}
        assert not doubled, f"distributions resolved to two versions: {doubled}"


class TestWheelSmokeScript:
    """The package job runs tools/smoke_wheel_install.py under the wheel's own
    interpreter, so the script has to be runnable that way and has to name the
    file it cannot find."""

    def test_runs_clean_against_an_installed_package(self) -> None:
        """The CI invocation, end to end: exit 0 and the version on stderr."""
        import rebrew

        result = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "smoke_wheel_install.py")],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "rebrew" in result.stderr
        assert str(Path(rebrew.__file__).resolve().parent) in result.stderr

    def test_probes_every_console_script_the_manifest_declares(self) -> None:
        """The probe reads the installed entry points, so dropping a script
        from ``[project.scripts]`` would shrink the gate with the artifact it
        exists to check."""
        from tools.smoke_wheel_install import console_scripts

        assert console_scripts() == sorted(_project()["scripts"])

    def test_names_a_console_script_that_exits_nonzero(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A shim that resolves but dies on first run is the packaging bug the
        static entry-point check cannot see: the module imports, the entry
        point resolves, and only running it fails."""
        from tools.smoke_wheel_install import unusable_console_scripts

        shim = tmp_path / "rebrew-broken"
        shim.write_text("#!/bin/sh\necho 'Traceback: boom' >&2\nexit 3\n", encoding="utf-8")
        shim.chmod(0o755)
        monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
        assert unusable_console_scripts(["rebrew-broken"]) == [
            "rebrew-broken --help exited 3: Traceback: boom"
        ]

    def test_names_a_console_script_the_installer_did_not_write(self, tmp_path: Path) -> None:
        """A declared target with no shim installs cleanly and fails when the
        user types its name, which nothing else in the gates reaches."""
        from tools.smoke_wheel_install import unusable_console_scripts

        names = ["rebrew-not-a-real-command"]
        assert unusable_console_scripts(names) == [
            f"no console script installed at {Path(sys.executable).parent / names[0]}"
        ]

    def test_names_every_missing_runtime_file(self, tmp_path: Path) -> None:
        """A wheel that imports but ships no agent-skills must fail the gate."""
        import rebrew
        from tools.smoke_wheel_install import RUNTIME_ENTRIES, check

        package = tmp_path / "pkg"
        package.mkdir()
        (package / "__init__.py").write_text("", encoding="utf-8")
        monkey = pytest.MonkeyPatch()
        monkey.setattr(rebrew, "__file__", str(package / "__init__.py"))
        try:
            missing = check(probe_scripts=False)
        finally:
            monkey.undo()
        # Declared-side messages are the whole missing set; this test pins
        # only the named runtime entries.
        named = [m for m in missing if not m.startswith("missing declared file")]
        assert [message.split(" ", 2)[2] for message in named] == [
            str(package / entry) for entry, _ in RUNTIME_ENTRIES
        ]

    def test_names_a_skill_directory_without_a_manifest(self, tmp_path: Path) -> None:
        """A wheel carrying ``agent-skills/`` but no ``SKILL.md`` installs and
        imports, then ships an empty ``rebrew skills list``."""
        import rebrew
        from tools.smoke_wheel_install import RUNTIME_ENTRIES, check

        package = tmp_path / "pkg"
        package.mkdir()
        (package / "__init__.py").write_text("", encoding="utf-8")
        for entry, kind in RUNTIME_ENTRIES:
            path = package / entry
            if kind == "dir":
                path.mkdir(parents=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("", encoding="utf-8")
        (package / "agent-skills" / "rebrew-workflow").mkdir()
        (package / "agent-skills" / "rebrew-init").mkdir()
        (package / "agent-skills" / "rebrew-init" / "SKILL.md").write_text("", encoding="utf-8")
        monkey = pytest.MonkeyPatch()
        monkey.setattr(rebrew, "__file__", str(package / "__init__.py"))
        try:
            missing = check(probe_scripts=False)
        finally:
            monkey.undo()
        named = [m for m in missing if not m.startswith("missing declared file")]
        assert named == [
            f"missing file {package / 'agent-skills' / 'rebrew-workflow' / 'SKILL.md'}"
        ]

    def test_names_unexpected_installed_files(self, tmp_path: Path) -> None:
        """An installed file no source file accounts for fails the gate.

        A stray test/bench file riding into the wheel beside the declared
        set passes every named-present check (the runtime never reads it),
        so the smoke gate must name the whole-set diff, not only missing
        names. Declared = source tree minus contributor ``AGENTS.md``.
        """
        import rebrew
        from tools.smoke_wheel_install import RUNTIME_ENTRIES, check

        package = tmp_path / "pkg"
        package.mkdir()
        (package / "__init__.py").write_text("", encoding="utf-8")
        for entry, kind in RUNTIME_ENTRIES:
            path = package / entry
            if kind == "dir":
                path.mkdir(parents=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("", encoding="utf-8")
        (package / "agent-skills" / "rebrew-workflow").mkdir(parents=True)
        (package / "agent-skills" / "rebrew-workflow" / "SKILL.md").write_text("", encoding="utf-8")
        (package / "test_stray.py").write_text("", encoding="utf-8")
        (package / "bench_stray.py").write_text("", encoding="utf-8")
        monkey = pytest.MonkeyPatch()
        monkey.setattr(rebrew, "__file__", str(package / "__init__.py"))
        try:
            missing = check(probe_scripts=False)
        finally:
            monkey.undo()
        unexpected = [m for m in missing if m.startswith("unexpected installed file")]
        assert unexpected == [
            f"unexpected installed file {package / 'bench_stray.py'}",
            f"unexpected installed file {package / 'test_stray.py'}",
        ], missing

    def test_names_missing_declared_files(self, tmp_path: Path) -> None:
        """A wheel dropping a declared file no ``RUNTIME_ENTRIES`` names fails.

        ``unexpected_installed_files`` names whole-set extras; the declared
        side must be compared too, or a pattern change dropping e.g. a
        ``.py`` module passes the smoke while every extra is still named.
        """
        from tools.smoke_wheel_install import missing_declared_files

        package = tmp_path / "pkg"
        package.mkdir()
        missing = missing_declared_files(package)
        assert missing, "empty package must miss every declared file"
        assert all(m.startswith("missing declared file ") for m in missing)
        rel = missing[0].removeprefix("missing declared file ")
        assert Path(rel).is_absolute()
        # A declared file present on disk drops out; others stay named.
        first = Path(rel).relative_to(package).as_posix()
        present = package / first
        present.parent.mkdir(parents=True, exist_ok=True)
        present.write_text("", encoding="utf-8")
        after = missing_declared_files(package)
        assert len(after) == len(missing) - 1
        assert all(first not in m for m in after)

    def test_every_expected_runtime_entry_is_declared(self) -> None:
        from tools.smoke_wheel_install import RUNTIME_ENTRIES

        entries = dict(RUNTIME_ENTRIES)
        assert entries["agent-skills"] == "dir"
        assert entries["AGENTS.md.template"] == "file"
        assert entries["PRINCIPLES.md"] == "file"
        assert entries["py.typed"] == "file"
        assert entries["workspace/py.typed"] == "file"
        # The install gate has to cover the marker the METADATA claims, or a
        # wheel that dropped it still passes and every consumer's type-checker
        # sees an untyped rebrew.
        assert "Typing :: Typed" in _project()["classifiers"]
        # The script must assert exactly what the source tree ships, or the
        # wheel gate quietly stops covering a packaged runtime file.
        package = ROOT / "src" / "rebrew"
        for entry, kind in RUNTIME_ENTRIES:
            path = package / entry
            assert path.is_dir() if kind == "dir" else path.is_file(), path

    def test_every_attributed_dependency_is_named_in_the_sbom(self) -> None:
        """A non-plain-permissive package absent from ``_NOTICE_EXPRESSIONS`` is unattributed.

        The SBOM names attributed components by hand because ``uv.lock``
        records no license.  The three expressions above are asserted
        individually, which cannot catch a *new* one: a lock bump that pulls in
        another reciprocal-license or attribution-bearing package would ship a
        CycloneDX document that calls the whole tree MIT-permissive, and
        NOTICE would stop being a complete attribution.  Resolve the
        environment instead and require every distribution found there whose
        grant falls in ``_NOTICE_FAMILIES`` to be declared.
        """
        from tools.generate_sbom import (
            _NOTICE_EXPRESSIONS,
            notice_grant_names_in_environment,
        )

        found = notice_grant_names_in_environment()
        # resembl / pyvex / m2c live in non-default groups, so they are absent
        # from a plain `uv sync`. certifi and hypothesis are not, and without
        # them the loop below would never run and the gate would be vacuous.
        assert {"certifi", "hypothesis"} <= {n for n, _ in found}, found
        undeclared = [(n, lic) for n, lic in found if n not in _NOTICE_EXPRESSIONS]
        assert undeclared == [], (
            "dependencies missing from _NOTICE_EXPRESSIONS (add the "
            "SPDX expression and a NOTICE entry): " + repr(undeclared)
        )


class TestPackagedDataFiles:
    def test_runtime_package_data_present_on_disk(self) -> None:
        assert (PKG / "AGENTS.md.template").is_file()
        assert (PKG / "PRINCIPLES.md").is_file()
        assert (PKG / "py.typed").is_file()
        skills = PKG / "agent-skills"
        assert skills.is_dir()
        skill_mds = list(skills.glob("*/SKILL.md"))
        # ``>= 6`` also passes after a packaged skill directory is dropped
        # while six other SKILL.md files still exist under agent-skills/.
        assert {path.parent.name for path in skill_mds} == {
            "rebrew-data-analysis",
            "rebrew-ghidra-sync",
            "rebrew-init",
            "rebrew-intake",
            "rebrew-matching",
            "rebrew-workflow",
        }

    def test_vendored_toolchains_manifest_ships(self) -> None:
        """The toolchain source pins are read from this file at run time."""
        data = _pyproject_data()
        assert "compiler/toolchains.json" in data["tool"]["setuptools"]["package-data"]["rebrew"]
        assert (PKG / "compiler" / "toolchains.json").is_file()

    def test_package_data_globs_cover_skills(self) -> None:
        data = _pyproject_data()
        pkg_data = data["tool"]["setuptools"]["package-data"]["rebrew"]
        assert any(g.startswith("agent-skills/") for g in pkg_data)
        assert "PRINCIPLES.md" in pkg_data
        assert any(g.endswith("py.typed") or g == "py.typed" for g in pkg_data)
        assert "**/py.typed" in pkg_data
        # All skill assets (not only *.md) so a non-markdown reference ships.
        assert "agent-skills/**/*" in pkg_data

    def test_project_urls_include_issues_and_changelog(self) -> None:
        urls = _project()["urls"]
        assert urls["Homepage"].startswith("https://github.com/")
        assert urls["Issues"].endswith("/issues")
        assert "CHANGELOG" in urls["Changelog"]
        assert urls["Security"].endswith("/SECURITY.md")

    def test_readme_long_description_links_are_absolute(self) -> None:
        """The README used for the wheel description contains no relative file links."""
        text = _readme_text()
        relative = re.findall(r"\[[^\]]*\]\((?!https?://|mailto:|#)([^)]+)\)", text)
        assert relative == [], f"README has relative markdown links: {relative}"

    def test_exclude_package_data_drops_subpackage_agents(self) -> None:
        """Subpackage AGENTS.md files guide contributors."""
        data = _pyproject_data()
        excluded = data["tool"]["setuptools"]["exclude-package-data"]["rebrew"]
        assert "**/AGENTS.md" in excluded
        assert (PKG / "matcher" / "AGENTS.md").is_file()
        assert (PKG / "catalog" / "AGENTS.md").is_file()

    def test_no_library_modules_have_shebangs(self) -> None:
        """Library modules in src/rebrew must not contain shebang lines.

        Installed entry point wrappers provide shebangs; in-package shebangs
        trigger distro package linter warnings (non-executable-script).
        """
        shebang_files: list[str] = []
        for path in _pkg_py_files():
            # Only the first two bytes decide a shebang; skip reading the body.
            with path.open("rb") as handle:
                if handle.read(2) == b"#!":
                    shebang_files.append(path.relative_to(PKG).as_posix())
        assert shebang_files == [], f"library modules have shebangs: {shebang_files}"


class TestUserFacingDocPointers:
    """``docs/`` is pruned from the sdist and never enters the wheel.

    A message saying "see docs/TOOLCHAIN.md" names a file the installed
    package does not carry, and a scaffolded project has no ``docs/`` either.
    The packaged agent skills already qualify their pointers as "rebrew
    repo ``docs/…``"; gate the same wording on every string a user can read.
    """

    #: A full GitHub URL opens anywhere, so only a bare path is a pointer.
    _POINTER = re.compile(r"(?<!/main/)docs/[A-Za-z0-9_./-]+\.md")

    @staticmethod
    def _user_facing_strings(path: Path) -> Iterator[tuple[int, str]]:
        """``(lineno, text)`` for string literals that mention ``docs/``.

        Comments never reach the AST and a docstring is always the child of a
        bare ``Expr`` statement, so both contributor-facing forms drop out.
        The pointer this scan looks for contains the characters ``docs/``.
        A file without those characters cannot match, so it is not parsed.
        One walk records docstring nodes before their values, which is the
        order ``ast.walk`` yields a parent and its children.
        """
        text = _pkg_file_text(path)
        if "docs/" not in text:
            return
        tree = ast.parse(text)
        docstrings: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Expr):
                for child in ast.iter_child_nodes(node):
                    docstrings.add(id(child))
                continue
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in docstrings
                and "docs/" in node.value
            ):
                yield node.lineno, node.value

    def test_console_doc_pointers_name_the_repo(self) -> None:
        unqualified = [
            f"{path.relative_to(ROOT)}:{lineno}"
            for path in _pkg_py_files()
            for lineno, text in self._user_facing_strings(path)
            if self._POINTER.search(text) and "rebrew repo" not in text
        ]
        assert unqualified == [], (
            "user-facing text points at a docs/ file the install does not ship; "
            f'qualify it as "the rebrew repo\'s docs/…": {unqualified}'
        )

    def test_no_message_prints_a_python_list(self) -> None:
        """``{sorted(names)}`` prints brackets and quotes; join the names."""
        listed = re.compile(r"\{(?:list|sorted|set|tuple|dict)\([^{}]*\)\}")
        found = [
            f"{path.relative_to(ROOT)}:{number}"
            for path in _pkg_py_files()
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
            if listed.search(line)
        ]
        assert found == []

    def test_pointer_scan_skips_files_that_do_not_name_docs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Parse count is the cost of the scan. It does not move with load.

        A module with no ``docs/`` text is not parsed. A docstring that names
        a doc is not a user-facing string. A real string is.
        """
        path = tmp_path / "note.py"
        path.write_text(
            '"""see docs/TOOLCHAIN.md"""\n'
            'MSG = "see docs/TOOLCHAIN.md"\n'
            'OK = "see the rebrew repo docs/TOOLCHAIN.md"\n'
            "x = 1\n",
            encoding="utf-8",
        )
        parses = 0
        real_parse = ast.parse

        def counting(source: str, *args: Any, **kwargs: Any) -> ast.AST:
            nonlocal parses
            parses += 1
            return real_parse(source, *args, **kwargs)

        monkeypatch.setattr(ast, "parse", counting)
        assert list(self._user_facing_strings(path)) == [
            (2, "see docs/TOOLCHAIN.md"),
            (3, "see the rebrew repo docs/TOOLCHAIN.md"),
        ]
        assert parses == 1

        plain = tmp_path / "plain.py"
        plain.write_text("x = 1\n", encoding="utf-8")
        assert list(self._user_facing_strings(plain)) == []
        assert parses == 1

    def test_shipped_markdown_doc_pointers_name_the_repo(self) -> None:
        """Shipped skill/template markdown cannot use bare ``docs/…`` paths.

        ``docs/`` is pruned from the sdist and never enters the wheel, so a
        bare pointer in a packaged skill names a file the install does not
        carry (and a downstream project has no ``docs/`` at all). Absolute
        GitHub URLs and "rebrew repo" qualifications name the same file
        without pretending it sits beside the skill.
        """
        shipped = [
            path
            for path in PKG.rglob("*.md")
            if path.name != "AGENTS.md" and "__pycache__" not in path.parts
        ] + [PKG / "AGENTS.md.template"]
        unqualified: list[str] = []
        for path in shipped:
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for match in self._POINTER.finditer(line):
                    if "rebrew repo" in line[: match.start()]:
                        continue
                    if "http://" in line or "https://" in line:
                        continue
                    unqualified.append(f"{path.relative_to(ROOT)}:{lineno}:{match.group(0)}")
        assert unqualified == [], (
            "shipped markdown points at a docs/ file the install does not ship; "
            f"use an absolute URL or qualify it as the rebrew repo's docs/…: {unqualified}"
        )


class TestSdistManifest:
    def test_prunes_dev_trees(self) -> None:
        text = _manifest_text()
        for tree in _PRUNED_DEV_TREES:
            assert f"prune {tree}" in text, tree
        assert "recursive-exclude src/rebrew AGENTS.md" in text
        for dump in _SCRATCH_DUMPS:
            assert dump in text, dump
        for dump_path in _SCRATCH_DUMPS:
            assert not (ROOT / dump_path).exists(), dump_path
        assert "global-exclude .coverage" in text
        # Local environment files carry credentials: the sdist is built from
        # a dirty tree, so they must stay out even when present.
        assert "global-exclude .env" in text
        assert "global-exclude .env.*" in text
        assert "exclude repo-review.md" in text
        for doc in ("CHANGELOG.md", "SECURITY.md"):
            assert f"include {doc}" in text, doc
        # Build-environment record: buildinfo hashes uv.lock and
        # build-constraints.txt; the sdist must carry them (and the
        # interpreter/Rust pins buildinfo names) so the hashes are
        # recomputable from the release artifacts alone.
        for record in (
            "uv.lock",
            "build-constraints.txt",
            ".python-version",
            "rust-toolchain.toml",
        ):
            assert f"include {record}" in text, record

    def test_built_sdist_omits_dev_trees_and_egg_info_residue(
        self, tmp_path: Path, uv_cache_dir: str, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        """The built sdist carries only the runtime tree, not the dev checkout.

        A src/ layout places egg-info next to the package.  Without an explicit
        MANIFEST prune the residue (PKG-INFO, entry_points, requires.txt)
        lands in the sdist.  setuptools always force-appends
        ``<egg-info>/SOURCES.txt`` after prune — that single file is the
        recorded manifest and is expected.

        The pruned dev trees are asserted against the built archive, not
        against the MANIFEST text: ``test_prunes_dev_trees`` only proves the
        prune lines exist, and ``check_sdist_wheel.py`` compares wheels, which
        never carry these files.  A ``graft``/``global-include`` added later, or
        a prune whose path drifted, would otherwise ship the whole checkout and
        still pass every gate.  Build into tmp_path so this stays
        offline-friendly when the pinned setuptools wheel is already cached.
        """
        import tarfile

        out = tmp_path / "dist"
        out.mkdir()
        sdist = out / _build_dist(out, "sdist", uv_cache_dir, tmp_path_factory)
        with tarfile.open(sdist) as tf:
            names = tf.getnames()
        assert not any("/services/jobs/" in name for name in names)
        egg_files = [n for n in names if ".egg-info/" in n or n.endswith(".egg-info")]
        # Directory entry + SOURCES.txt only, no duplicated metadata files.
        bad = [
            n for n in egg_files if not n.endswith(".egg-info") and not n.endswith("SOURCES.txt")
        ]
        assert bad == [], f"sdist contains egg-info residue: {bad}"
        assert any(n.endswith("SOURCES.txt") for n in egg_files), egg_files
        # Nothing from the dev checkout may ride along, at any depth.  Every
        # member is ``<dist>-<version>/<path>`` (the bare archive-root entry
        # carries no path); the first component is the root, so the rest is
        # what MANIFEST.in decided on.  The egg-info trees are skipped: the
        # setuptools-forced SOURCES.txt is expected, and the assertions above
        # pin its directory down to that one file.
        pruned = tuple(f"{tree}/" for tree in _PRUNED_DEV_TREES if not tree.endswith("egg-info"))
        leaked = sorted(n for n in names if "/" in n and n.split("/", 1)[1].startswith(pruned))
        assert leaked == [], f"sdist ships dev-only files: {leaked[:10]}"
        dumps = [n for n in names if n.rsplit("/", 1)[-1] in _SCRATCH_DUMPS]
        assert dumps == [], f"sdist ships command-output dumps: {dumps[:10]}"
        residue = [n for n in names if n.endswith((".pyc", ".pyo")) or "__pycache__/" in n]
        assert residue == [], f"sdist ships bytecode: {residue[:10]}"
        # setuptools force-writes an empty egg_info stub into the sdist after
        # MANIFEST processing (same class as SOURCES.txt); accept only that
        # harmless form, never a real setuptools config.
        setup_cfgs = [n for n in names if n.endswith(("/setup.cfg", "setup.cfg"))]
        if setup_cfgs:
            assert len(setup_cfgs) == 1, setup_cfgs
            with tarfile.open(sdist) as tf:
                raw = tf.extractfile(setup_cfgs[0])
                assert raw is not None
                stub = raw.read().decode("utf-8")
            assert stub == "[egg_info]\ntag_build = \ntag_date = 0\n\n", stub
        assert any(n.endswith("src/rebrew/py.typed") for n in names)
        assert any(n.endswith("src/rebrew/workspace/py.typed") for n in names)
        assert any(n.endswith("src/rebrew/PRINCIPLES.md") for n in names)
        assert any(n.endswith("src/rebrew/AGENTS.md.template") for n in names)
        assert any(n.endswith("src/rebrew/coverage/dashboard_app.mjs") for n in names)
        assert any(n.endswith("src/rebrew/coverage/dashboard_views.mjs") for n in names)
        assert any(n.endswith("/NOTICE") for n in names)
        assert any(n.endswith("/CHANGELOG.md") for n in names)
        assert any(n.endswith("/SECURITY.md") for n in names)
        # The build-environment record buildinfo hashes must ship in the
        # sdist, byte-identical to the checkout files.
        import hashlib

        for record in (
            "uv.lock",
            "build-constraints.txt",
            ".python-version",
            "rust-toolchain.toml",
        ):
            member = next(n for n in names if n.endswith("/" + record))
            with tarfile.open(sdist) as tf:
                raw = tf.extractfile(member)
                assert raw is not None
                shipped = raw.read()
            assert (
                hashlib.sha256(shipped).hexdigest()
                == hashlib.sha256((ROOT / record).read_bytes()).hexdigest()
            ), record
        # Normalization gives every file mode 0644 (no executable bits).
        from tools.normalize_sdist import normalize

        normalize(sdist, 0)
        with tarfile.open(sdist) as tf:
            exec_files = [m.name for m in tf.getmembers() if m.isfile() and (m.mode & 0o111)]
        assert exec_files == [], f"normalized sdist has executable files: {exec_files}"

    def test_wheel_build_leaves_the_repo_build_directory(
        self, tmp_path: Path, uv_cache_dir: str, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        """Building the fixture wheel neither removes nor writes ``ROOT/build``.

        The coverage gate keeps its shard logs and junit records in
        ``build/coverage`` while this suite runs; removing ``build/`` lost
        them mid-run and crashed the gate.
        """
        build = ROOT / "build"
        created = not build.exists()
        build.mkdir(exist_ok=True)
        marker = build / f"keep-{os.getpid()}-{tmp_path.name}"
        marker.write_text("kept\n", encoding="utf-8")
        before = sorted(build.iterdir())
        try:
            _build_dist(tmp_path, "wheel", uv_cache_dir, tmp_path_factory)
            assert marker.is_file()
            assert sorted(build.iterdir()) == before
        finally:
            marker.unlink(missing_ok=True)
            if created and not any(build.iterdir()):
                build.rmdir()

    def test_built_wheel_ships_skill_tree_and_typing_marker(self, wheel: Path) -> None:
        """Wheel must carry every on-disk skill asset plus Typing :: Typed."""
        import zipfile

        with zipfile.ZipFile(wheel) as zf:
            names = set(zf.namelist())
            meta = zf.read(next(n for n in names if n.endswith(".dist-info/METADATA"))).decode()
            ep_name = next(n for n in names if n.endswith(".dist-info/entry_points.txt"))
            ep_text = zf.read(ep_name).decode()
        skills_root = PKG / "agent-skills"
        missing = [
            f"rebrew/agent-skills/{p.relative_to(skills_root).as_posix()}"
            for p in skills_root.rglob("*")
            if p.is_file()
            and f"rebrew/agent-skills/{p.relative_to(skills_root).as_posix()}" not in names
        ]
        assert missing == [], f"wheel missing skill assets: {missing}"
        assert "rebrew/py.typed" in names
        assert "rebrew/workspace/py.typed" in names
        assert "rebrew/PRINCIPLES.md" in names
        assert "rebrew/AGENTS.md.template" in names
        assert "rebrew/coverage/dashboard_app.mjs" in names
        assert "rebrew/coverage/dashboard_views.mjs" in names
        for script_name in _project()["scripts"]:
            assert f"{script_name} = " in ep_text, f"wheel missing entry point: {script_name}"
        assert "Typing :: Typed" in meta
        assert "Environment :: Console" in meta
        assert "Project-URL: Security," in meta
        assert any(n.endswith("/licenses/LICENSE") for n in names)
        assert any(n.endswith("/licenses/NOTICE") for n in names)
        assert "License-File: NOTICE" in meta
        # Contributor docs: MANIFEST.in recursive-excludes src/rebrew AGENTS.md,
        # [tool.setuptools.exclude-package-data] drops it from the wheel.  Cover
        # every one on disk, not a hand-picked pair, so a new subpackage's copy
        # cannot ride into the runtime artifact.
        shipped_agents = sorted(n for n in names if n.endswith("/AGENTS.md"))
        assert shipped_agents == [], f"wheel ships contributor docs: {shipped_agents}"
        # One walk serves both the contributor-docs check and the
        # stale-build check below; a second rglob re-stats every file.
        on_disk_files = {
            f"rebrew/{p.relative_to(PKG).as_posix()}"
            for p in PKG.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
        }
        on_disk = {name for name in on_disk_files if name.endswith("/AGENTS.md")}
        assert on_disk, "expected contributor AGENTS.md files under the package"
        # Nothing beyond the source tree may ride along.  setuptools copies
        # whatever a stale build/lib still holds into the wheel (install_lib
        # copy_tree), so a renamed/deleted module ships in the wheel while
        # the sdist (which never reads build/) drops it, and the wheel and
        # sdist silently diverge.  ``make build`` removes build/ first; this
        # pins the same invariant for every other build entry point.
        shipped = {n for n in names if n.startswith("rebrew/")}
        extra = sorted(shipped - on_disk_files)
        assert extra == [], f"wheel ships files absent from the source tree: {extra}"
        exec_wheel_files = [
            info.filename for info in zf.infolist() if (info.external_attr >> 16) & 0o111
        ]
        assert exec_wheel_files == [], f"wheel has executable files: {exec_wheel_files}"


class TestReleaseCheck:
    """tools/release_check.py — the preflight `make release-check` runs.

    The target is a manual gate (CONTRIBUTING.md), so nothing else exercises
    its logic; a rewrite that silently stopped catching a half-documented
    release would only show up on the one push a release is cut from.
    """

    @staticmethod
    def _check(
        tmp_path: Path,
        monkeypatch: Any,
        changelog: str,
        version: str = "1.2.3",
        *,
        dirty: bool = False,
    ) -> int:
        (tmp_path / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
        # Changelog cases own their Git state instead of inheriting a parent repo.
        subprocess.run(["git", "init", "-q", "--template=", str(tmp_path)], check=True)
        subprocess.run(["git", "-C", str(tmp_path), "add", "CHANGELOG.md"], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(tmp_path),
                "-c",
                "user.name=Rebrew test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
                "commit",
                "-qm",
                "fixture",
            ],
            check=True,
        )
        if dirty:
            (tmp_path / "uncommitted.txt").write_text("dirty\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(release_check, "CHANGELOG", tmp_path / "CHANGELOG.md")
        monkeypatch.setattr(release_check, "_package_version", lambda: version)
        monkeypatch.setattr(release_check, "_last_tag", lambda: "v1.2.2")
        monkeypatch.setattr(release_check, "_resembl_problems", list)
        return release_check.main()

    #: ``git ls-remote https://github.com/maci0/resembl.git refs/tags/v5.2.0
    #: 'refs/tags/v5.2.0^{}'`` on 2026-11-14.
    _V5_2_0 = (
        "08ecc3a1306dc2e2d9543af01de5118160d83dfa\trefs/tags/v5.2.0\n"
        "529b9df24a8d39d67df8369da154ac570036d107\trefs/tags/v5.2.0^{}\n"
    )

    def test_resembl_pin_must_be_the_commit_its_tag_resolves_to(self) -> None:
        """6.37.0 pinned v5.2.0 at 15108fa, eight commits past the tag, so the
        CI clone and ``make setup`` refused every fresh checkout."""
        stale = release_check._resembl_pin_problems(
            "v5.2.0", "15108fa1c4c941c3249a7442e78dc59f39927447", self._V5_2_0
        )
        assert len(stale) == 1 and "resolves to 529b9df24a8d" in stale[0]
        good = "529b9df24a8d39d67df8369da154ac570036d107"
        assert release_check._resembl_pin_problems("v5.2.0", good, self._V5_2_0) == []
        # A lightweight tag lists only its commit.
        lightweight = f"{good}\trefs/tags/v5.2.0\n"
        assert release_check._resembl_pin_problems("v5.2.0", good, lightweight) == []

    def test_an_unpublished_or_unreadable_resembl_tag_fails(self) -> None:
        good = "529b9df24a8d39d67df8369da154ac570036d107"
        assert "not published" in release_check._resembl_pin_problems("v9.9.9", good, "")[0]
        assert "ls-remote failed" in release_check._resembl_pin_problems("v5.2.0", good, None)[0]

    def test_release_check_reads_the_shipped_resembl_pin(self, monkeypatch: Any) -> None:
        monkeypatch.setattr(release_check, "MAKEFILE", ROOT / "Makefile")
        listed: list[str] = []
        monkeypatch.setattr(release_check, "_ls_remote_tag", lambda ref: listed.append(ref))
        problems = release_check._resembl_problems()
        pinned = re.search(r"(?m)^RESEMBL_REF = (v\S+)$", _makefile_text())
        assert pinned is not None and listed == [pinned.group(1)]
        assert len(problems) == 1 and "ls-remote failed" in problems[0]

    def test_github_release_needs_no_package_index_environment(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        monkeypatch.setenv("UV_PUBLISH_NO_ATTESTATIONS", "1")
        changelog = "## [Unreleased]\n\n## [1.2.3] - 2026-01-02\n\n### Fixed\n- a thing\n"
        assert self._check(tmp_path, monkeypatch, changelog) == 0

    def test_clean_release_passes(self, tmp_path: Path, monkeypatch: Any) -> None:
        changelog = "## [Unreleased]\n\n## [1.2.3] - 2026-01-02\n\n### Fixed\n- a thing\n\n## [1.2.2] - 2026-01-01\n"
        assert self._check(tmp_path, monkeypatch, changelog) == 0

    def test_dirty_release_fails(self, tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
        changelog = "## [Unreleased]\n\n## [1.2.3] - 2026-01-02\n\n### Fixed\n- a thing\n"
        assert self._check(tmp_path, monkeypatch, changelog, dirty=True) == 1
        assert "working tree not clean" in capsys.readouterr().out

    def test_version_not_bumped_fails(self, tmp_path: Path, monkeypatch: Any) -> None:
        changelog = "## [Unreleased]\n\n## [1.2.3] - 2026-01-02\n\n### Fixed\n- a thing\n"
        assert self._check(tmp_path, monkeypatch, changelog, version="1.2.2") == 1

    @pytest.mark.parametrize(
        "changelog",
        [
            pytest.param(
                "## [Unreleased]\n\n### Fixed\n- not moved yet\n\n## [1.2.3] - 2026-01-02\n"
                "\n### Fixed\n- a thing\n",
                id="unreleased-not-empty",
            ),
            pytest.param(
                "## [Unreleased]\n\n## [1.2.3] - 2026-01-02\n\n### Fixed\n\n## [1.2.2] - 2026-01-01\n",
                id="no-entries",
            ),
            pytest.param(
                "## [Unreleased]\n\n## [1.2.3]\n\n### Fixed\n- a thing\n",
                id="undated",
            ),
            pytest.param(
                "## [Unreleased]\n\n## [1.2.3] - 2026-01-02\n\n### Fixed\n- a thing\n"
                "\n## [1.2.3] - 2026-01-03\n\n### Fixed\n- another\n",
                id="split-heading",
            ),
        ],
    )
    def test_changelog_contract_failures(
        self, tmp_path: Path, monkeypatch: Any, changelog: str
    ) -> None:
        assert self._check(tmp_path, monkeypatch, changelog) == 1

    def test_version_compares_numerically_not_lexically(self) -> None:
        assert release_check._is_bumped_past("0.10.0", "v0.9.0")
        assert not release_check._is_bumped_past("0.9.1", "v0.9.1")
        assert not release_check._is_bumped_past("0.9.0", "v0.10.0")

    def test_patch_release_carrying_a_breaking_entry_fails(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A patch that ships a break is caught while the tag can still move.

        The dated section is what a `2.13.1` reader reads, and CONTRIBUTING
        lets a break ship in a minor only, so a patch carrying one is a
        version number that does not match what it shipped.
        """
        changelog = (
            "## [Unreleased]\n\n## [1.2.3] - 2026-01-02\n\n### Changed\n"
            "- **Breaking:** `rebrew.thing` is gone.\n"
        )
        assert self._check(tmp_path, monkeypatch, changelog) == 1

    def test_minor_release_carrying_a_breaking_entry_passes(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        changelog = (
            "## [Unreleased]\n\n## [1.3.0] - 2026-01-02\n\n### Changed\n"
            "- **Breaking:** `rebrew.thing` is gone.\n"
        )
        assert self._check(tmp_path, monkeypatch, changelog, version="1.3.0") == 0

    def test_unbumped_version_is_not_scored_as_a_patch_release(self) -> None:
        """Mid-cycle, the dated section is the last release's own notes.

        ``__version__`` sits at the last tag between releases, so its section
        legitimately carries that release's ``**Breaking:**`` entries; scoring
        the bump before the version moves would blame a shipped release.
        """
        text = "## [1.2.2] - 2026-01-01\n\n### Changed\n- **Breaking:** gone.\n"
        assert release_check._bump_problems("1.2.2", "v1.2.2", text) == []

    def test_patch_cut_from_unreleased_breaking_entries_fails(
        self, tmp_path: Path, monkeypatch: Any, capsys: Any
    ) -> None:
        """A break left under ``[Unreleased]`` still fails a patch cut.

        The release flow dates the block as part of the cut, so a patch
        bumped straight from ``[Unreleased]`` would otherwise score zero
        breaking entries in a dated section that does not exist yet and
        ship the break as a patch.
        """
        changelog = (
            "## [Unreleased]\n\n### Changed\n- **Breaking:** `rebrew.thing` is gone.\n"
            "\n## [1.2.2] - 2026-01-01\n\n### Fixed\n- a thing\n"
        )
        assert self._check(tmp_path, monkeypatch, changelog, version="1.2.3") == 1
        out = capsys.readouterr().out
        assert "must not be a patch" in out
        assert "entries for [1.2.3]" in out

    def test_minor_cut_from_unreleased_breaking_entries_fails_only_on_unmoved_notes(
        self, tmp_path: Path, monkeypatch: Any, capsys: Any
    ) -> None:
        """A minor bump may carry the break; only the unmoved notes fail it."""
        changelog = (
            "## [Unreleased]\n\n### Changed\n- **Breaking:** `rebrew.thing` is gone.\n"
            "\n## [1.2.2] - 2026-01-01\n\n### Fixed\n- a thing\n"
        )
        assert self._check(tmp_path, monkeypatch, changelog, version="1.3.0") == 1
        out = capsys.readouterr().out
        assert "must not be a patch" not in out
        assert "move them into the dated section" in out

    def test_cli_flag_break_in_a_minor_fails_and_in_a_major_passes(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """CONTRIBUTING.md reserves CLI/config breaks for a major bump.

        A Python-import break may ship in a minor (see the minor test
        above), but removing or renaming a CLI command or flag must not:
        `release_check` scores the wording those entries use, so a minor
        cut carrying one fails while the tag can still move, and the same
        entry under a major bump passes.
        """
        minor = (
            "## [Unreleased]\n\n## [1.3.0] - 2026-01-02\n\n### Changed\n"
            "- **Breaking:** the `--old` flag is removed; use `--new`.\n"
        )
        assert self._check(tmp_path, monkeypatch, minor, version="1.3.0") == 1
        major = (
            "## [Unreleased]\n\n## [2.0.0] - 2026-01-02\n\n### Changed\n"
            "- **Breaking:** the `--old` flag is removed; use `--new`.\n"
        )
        assert self._check(tmp_path, monkeypatch, major, version="2.0.0") == 0

    def test_cli_break_split_over_wrapped_lines_fails_a_minor(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A wrapped bullet joins before scoring, or its verb is invisible.

        Changelog bullets wrap at the house line width: "the `frobnicate`"
        and "command is removed" land on different physical lines, and the
        old first-line-only scoring passed the minor cut. A dotted config
        key name puts a period between the noun and its verb the same way.
        """
        wrapped = (
            "## [Unreleased]\n\n## [1.3.0] - 2026-01-02\n\n### Changed\n"
            "- **Breaking:** the `frobnicate`\n  command is removed; use `frob`.\n"
        )
        assert self._check(tmp_path, monkeypatch, wrapped, version="1.3.0") == 1
        dotted = (
            "## [Unreleased]\n\n## [1.3.0] - 2026-01-02\n\n### Changed\n"
            "- **Breaking:** config key `toolchains.dir` is renamed to `toolchains.root`.\n"
        )
        assert self._check(tmp_path, monkeypatch, dotted, version="1.3.0") == 1
        meaning = (
            "## [Unreleased]\n\n## [1.3.0] - 2026-01-02\n\n### Changed\n"
            "- **Breaking:** config key `compiler.timeout` now means seconds.\n"
        )
        assert self._check(tmp_path, monkeypatch, meaning, version="1.3.0") == 1

    def test_wrapped_python_break_in_a_patch_still_fails(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The join feeds the patch gate too, not only the CLI wording."""
        patched = (
            "## [Unreleased]\n\n## [1.2.3] - 2026-01-02\n\n### Changed\n"
            "- **Breaking:** `rebrew.thing` is\n  gone.\n"
        )
        assert self._check(tmp_path, monkeypatch, patched) == 1

    def test_marker_drop_named_before_a_flag_target_does_not_force_a_major(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A verb in one clause must not pair with a noun in the next.

        ``NON_TARGET_MARKERS`` dropping a marker, then ``rebrew todo`` later
        suggesting a ``flag-sweep`` target, scored as a flag removal under the
        old unbounded bridge (it crossed ``;``/``:`` and whole sentences), so a
        minor-level Python break forced a major bump. The bridge now stops at a
        clause boundary. A real flag removal in the same 1.3.0 shape still fails.
        """
        minor = (
            "## [Unreleased]\n\n## [1.3.0] - 2026-01-02\n\n### Changed\n"
            "- **Breaking:** `NON_TARGET_MARKERS` dropped `'not reproducible'` since `v1.2.2`: "
            "a STUB blocked only for that reason is no longer a documented non-target, so "
            "`rebrew todo` may now suggest it as a fix-delta quick-win or flag-sweep target.\n"
        )
        assert self._check(tmp_path, monkeypatch, minor, version="1.3.0") == 0
        flag = (
            "## [Unreleased]\n\n## [1.3.0] - 2026-01-02\n\n### Changed\n"
            "- **Breaking:** the `--old` flag is removed; use `--new` instead.\n"
        )
        assert self._check(tmp_path, monkeypatch, flag, version="1.3.0") == 1


class TestInstalledWheelAssetRuntime:
    """Proves the built wheel provides working runtime behaviors for packaged assets.

    Executes runtime behaviors against an unpacked wheel without relying on the
    source checkout on sys.path or hardcoding internal module layouts.
    """

    def test_wheel_runtime_skill_and_scaffold_behavior(self, tmp_path: Path, wheel: Path) -> None:
        """The built wheel executes skills listing and resolves packaged scaffold assets."""
        import zipfile

        site_dir = tmp_path / "wheel_site"
        with zipfile.ZipFile(wheel) as zf:
            zf.extractall(site_dir)  # ruff: ignore[tarfile-unsafe-members] -- extractall of a controlled wheel fixture into tmp

        sub_env = os.environ.copy()
        sub_env["PYTHONPATH"] = str(site_dir)

        test_code = (
            "import json, sys\n"
            "from importlib.metadata import entry_points\n"
            "from pathlib import Path\n"
            "# 1. Resolve unified console script entry point dynamically\n"
            "eps = [ep for ep in entry_points(group='console_scripts') if ep.name == 'rebrew']\n"
            "assert len(eps) == 1, f'Expected 1 rebrew entry point, found {eps}'\n"
            "cli_fn = eps[0].load()\n"
            "# 2. Verify packaged assets exist inside the wheel distribution\n"
            "import rebrew\n"
            "pkg_dir = Path(rebrew.__file__).resolve().parent\n"
            "assert (pkg_dir / 'AGENTS.md.template').is_file(), 'Missing AGENTS.md.template in wheel'\n"
            "assert (pkg_dir / 'PRINCIPLES.md').is_file(), 'Missing PRINCIPLES.md in wheel'\n"
            "assert (pkg_dir / 'agent-skills').is_dir(), 'Missing agent-skills in wheel'\n"
            "# 3. Execute skills listing command through the entry point\n"
            "sys.argv = ['rebrew', 'skills', 'list', '--json']\n"
            "try:\n"
            "    cli_fn()\n"
            "except SystemExit as exc:\n"
            "    assert exc.code in (0, None), f'CLI exited with {exc.code}'\n"
        )
        run_proc = subprocess.run(
            [sys.executable, "-c", test_code],
            cwd=str(tmp_path),
            env=sub_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert run_proc.returncode == 0, (
            f"Wheel runtime probe failed:\n{run_proc.stderr}\n{run_proc.stdout}"
        )
        data = cli_payload(run_proc)
        skills = data.get("items", [])
        # Presence of two names beside ``>= 6`` also passes after a third
        # packaged skill is omitted from the wheel's agent-skills tree.
        assert {s["name"] for s in skills} == {
            "rebrew-data-analysis",
            "rebrew-ghidra-sync",
            "rebrew-init",
            "rebrew-intake",
            "rebrew-matching",
            "rebrew-workflow",
        }
