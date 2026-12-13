"""release_check.py — the version / changelog / tag contract a release must meet.

Manual by design (CONTRIBUTING.md "Cut the release in this order"): the
version is bumped only on release commits, so in CI it would fail every
other push. ``make release-check`` runs it before tagging and names the
reason when ``__version__`` is not past the last tag, the tree is dirty,
changelog notes are split across ``[Unreleased]`` and ``[<version>]``, a
patch bump carries a ``**Breaking:**`` entry, or the resembl pin
(``RESEMBL_REF`` / ``RESEMBL_SHA``) names a commit the published tag does
not resolve to (``git ls-remote``). GitHub release artifacts are verified
separately.

Usage:

    python tools/release_check.py

Exits 0 when ready to tag, else 1 listing every problem.
"""

from __future__ import annotations

import re
import sys
from functools import cache
from pathlib import Path
lazy import subprocess

CHANGELOG = Path("CHANGELOG.md")
MAKEFILE = Path("Makefile")

#: Where the sibling resembl checkout is cloned from (tools/ci_clone_resembl.sh).
RESEMBL_REMOTE = "https://github.com/maci0/resembl.git"

#: Bound on the one network call, so an unreachable remote fails the check.
_LS_REMOTE_TIMEOUT_SECONDS = 60

_NO_TAG = "v0.0.0"

_UNRELEASED_HEADING = re.compile(r"^## \[Unreleased\]$")
_RESEMBL_REF_RE = re.compile(r"(?m)^RESEMBL_REF\s*=\s*(\S+)\s*$")
_RESEMBL_SHA_RE = re.compile(r"(?m)^RESEMBL_SHA\s*=\s*(\S+)\s*$")


@cache
def _version_section_heading(version: str) -> re.Pattern[str]:
    """``## [<version>] - `` heading matcher; compiled once per version string."""
    return re.compile(rf"^## \[{re.escape(version)}\] - ")


@cache
def _version_dated_heading(version: str) -> re.Pattern[str]:
    """Dated ``## [<version>] - YYYY-MM-DD`` heading; compiled once per version."""
    return re.compile(rf"^## \[{re.escape(version)}\] - \d{{4}}-\d{{2}}-\d{{2}}$")


def _package_version() -> str:
    """Return ``rebrew.__version__`` from the working tree."""
    from rebrew import __version__

    return __version__


def _last_tag() -> str:
    """Return the most recent tag reachable from HEAD, or v0.0.0 without one."""
    result = subprocess.run(
        ["git", "describe", "--tags", "--abbrev=0"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return result.stdout.strip() or _NO_TAG


def _is_bumped_past(version: str, last: str) -> bool:
    """True when ``version`` sorts strictly after the last tag's version.

    Compares tuples of leading numeric segments (0.10.0 > 0.9.0), stopping
    at the first nonnumeric segment. Trailing zero segments are dropped
    first: ``1.2.0`` and ``1.2`` are the same numeric version, so comparing
    raw tuples would call the longer spelling a bump past the shorter.
    """
    last_parts = _release_segments(last.removeprefix("v"))
    new_parts = _release_segments(version)
    while last_parts and last_parts[-1] == 0:
        last_parts.pop()
    while new_parts and new_parts[-1] == 0:
        new_parts.pop()
    return tuple(new_parts) > tuple(last_parts)


def _release_segments(version: str) -> list[int]:
    """Return the leading numeric segments of a version string.

    ASCII decimal digits only: ``"١".isdigit()`` is true and ``int("١")``
    is 1, so a non-ASCII spelling would invent a bump past the last tag.
    """
    segments: list[int] = []
    for part in version.split("."):
        if not part.isascii() or not part.isdigit() or len(part) > 18:
            break
        segments.append(int(part))
    return segments


def _changelog() -> str:
    return CHANGELOG.read_text(encoding="utf-8")


def _section_body(text: str, heading: re.Pattern[str]) -> list[str]:
    """Return the non-blank lines under the first heading ``heading`` matches.

    The block ends at the next ``## `` heading, not the end of the file.
    """
    body: list[str] = []
    inside = False
    for line in text.splitlines():
        if heading.match(line):
            inside = True
            continue
        if not inside:
            continue
        if line.startswith("## "):
            break
        if line.strip():
            body.append(line)
    return body


def _problems(version: str, text: str) -> list[str]:
    """Return every CHANGELOG contract the current version breaks."""
    problems: list[str] = []
    section = _version_section_heading(version)
    dated = _version_dated_heading(version)
    headings = [line for line in text.splitlines() if section.match(line)]
    if len(headings) != 1:
        problems.append(
            f"CHANGELOG.md has {len(headings)} '## [{version}] - ' headings,"
            " not 1 (merge the split notes)"
        )
    if not any(dated.match(line) for line in headings):
        problems.append(
            f"CHANGELOG.md has no dated [{version}] - YYYY-MM-DD section"
            " (date the [Unreleased] block)"
        )

    unreleased = _section_body(text, _UNRELEASED_HEADING)
    if unreleased:
        problems.append(
            f"CHANGELOG.md [Unreleased] still has {len(unreleased)} entries;"
            f" move them into [{version}]"
        )
    staged_breaking = [line for line in unreleased if line.startswith("- **Breaking:**")]
    if staged_breaking:
        problems.append(
            f"CHANGELOG.md [Unreleased] still carries {len(staged_breaking)} '**Breaking:**'"
            f" entries for [{version}]; move them into the dated section so the bump gate"
            " can score them"
        )

    if not [line for line in _section_body(text, section) if line.startswith("- ")]:
        problems.append(f"CHANGELOG.md [{version}] section has no entries")

    return problems


def _breaking_bullets(lines: list[str]) -> list[str]:
    """The ``**Breaking:**`` bullets in *lines*, wrapped continuations joined.

    A bullet wraps at the changelog's line width, so "the ``frobnicate``"
    and "command is removed" land on different lines; scoring the first
    line only misses every break whose verb lands on the continuation.
    """
    bullets: list[str] = []
    current: list[str] = []
    for line in lines:
        if line.startswith("- "):
            if current:
                bullets.append(" ".join(current))
            current = [line] if line.startswith("- **Breaking:**") else []
        elif current:
            current.append(line.strip())
    if current:
        bullets.append(" ".join(current))
    return bullets


def _bump_problems(version: str, last: str, text: str) -> list[str]:
    """Return every reason the bump itself is the wrong level for the notes.

    Same rule as ``tests/test_packaging.py``, applied at tag time while
    editing the version still fixes it.
    """
    problems: list[str] = []
    if not _is_bumped_past(version, last):
        # Not bumped (reported elsewhere): the dated section is already shipped.
        return problems
    segment = _version_section_heading(version)
    breaking = _breaking_bullets(_section_body(text, segment))
    # A break under [Unreleased] ships in this release, so a patch cut from it
    # still needs the minor bump.
    breaking += _breaking_bullets(_section_body(text, _UNRELEASED_HEADING))
    if not breaking:
        return problems
    old, new = _release_segments(last.removeprefix("v")), _release_segments(version)
    if new[:2] == old[:2]:
        problems.append(
            f"CHANGELOG.md [{version}] carries {len(breaking)} '**Breaking:**' entries, so "
            f"the {last} -> {version} bump must not be a patch (CONTRIBUTING.md: a break "
            f"ships in a minor, where a '~=' pin does not take it)"
        )
    # CONTRIBUTING.md reserves CLI/config breaks for a major: same major, new
    # minor may carry Python/format breaks, but a CLI/config break named in a
    # Breaking entry must not ship there. Keyed on the entry wording those
    # breaks use (command/flag/config-key removal, rename, meaning change),
    # so an ordinary Python-symbol break in a minor stays allowed. The
    # bridge crosses backtick spans because a dotted key name
    # (``config key `toolchains.dir` is renamed``) puts a period between the
    # noun and its verb, but it stops at a period outside backticks so two
    # sentences cannot pair up. It also stops at a clause boundary
    # (``;``/``:``) and at a sentence end, and spans at most six words: a
    # verb in one clause must not pair with a noun in the next, or
    # ``NON_TARGET_MARKERS`` dropping a marker and later ``rebrew todo``
    # suggesting a ``flag-sweep`` target scores as a flag removal and
    # forces a major on a minor-level change. The word bound follows the
    # same nouns; a removal named further away than that is not the
    # phrasing these breaks use.
    bridge = r"(?:`[^`]*`|[^\s.`;:])+(?:\s+(?:`[^`]*`|[^\s.`;:])+){0,5}?"
    cli_config = [
        line
        for line in breaking
        if re.search(
            r"\b(?:command|flag|config key)\b\s+"
            + bridge
            + r"\s*\b(?:removed|renamed|gone|dropped|no longer)\b"
            r"|\b(?:removed|renamed|gone|dropped)\b\s+"
            + bridge
            + r"\s*\b(?:command|flag|config key)\b"
            r"|\bconfig key\b\s+" + bridge + r"\s*\b(?:renamed|meaning|means)\b"
            r"|\b(?:renamed|meaning changed|meaning)\b\s+" + bridge + r"\s*\bconfig key\b",
            line,
            re.IGNORECASE,
        )
    ]
    if cli_config and new[:1] == old[:1] and new != old[:1] + [0]:
        problems.append(
            f"CHANGELOG.md [{version}] carries {len(cli_config)} CLI/config '**Breaking:**'"
            f" entries, so the {last} -> {version} bump must be a major"
            " (CONTRIBUTING.md: removing or renaming a CLI command/flag, or changing"
            " a config key's meaning, takes a major bump)"
        )
    return problems


def _resembl_pin() -> tuple[str, str]:
    """``RESEMBL_REF`` and ``RESEMBL_SHA`` as the Makefile pins them."""
    text = MAKEFILE.read_text(encoding="utf-8")
    ref = _RESEMBL_REF_RE.search(text)
    sha = _RESEMBL_SHA_RE.search(text)
    if ref is None or sha is None:
        raise ValueError(f"{MAKEFILE} pins no RESEMBL_REF / RESEMBL_SHA")
    return ref.group(1), sha.group(1)


def _ls_remote_tag(ref: str) -> str | None:
    """``git ls-remote`` lines for tag *ref* of :data:`RESEMBL_REMOTE`, None when unreadable.

    Runs git: no in-process git protocol client is installed.
    """
    try:
        result = subprocess.run(
            ["git", "ls-remote", "--", RESEMBL_REMOTE, f"refs/tags/{ref}", f"refs/tags/{ref}^{{}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=_LS_REMOTE_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return None
    return result.stdout if result.returncode == 0 else None


def _resembl_pin_problems(ref: str, sha: str, listing: str | None) -> list[str]:
    """A problem unless the published tag *ref* resolves to commit *sha*.

    An annotated tag lists its object under ``refs/tags/<ref>`` and the commit
    under ``refs/tags/<ref>^{}``; a lightweight tag lists only the commit.
    """
    if listing is None:
        return [f"cannot list resembl tags on {RESEMBL_REMOTE} (git ls-remote failed)"]
    objects: dict[str, str] = {}
    for line in listing.splitlines():
        object_id, _, name = line.partition("\t")
        objects[name] = object_id
    commit = objects.get(f"refs/tags/{ref}^{{}}") or objects.get(f"refs/tags/{ref}")
    if commit is None:
        return [f"resembl tag {ref} is not published on {RESEMBL_REMOTE}"]
    if commit != sha:
        return [
            (
                f"resembl {ref} resolves to {commit} on {RESEMBL_REMOTE}, but RESEMBL_SHA is {sha}"
                " (Makefile and .github/actions/uv-env/action.yml); every fresh clone is refused"
            )
        ]
    return []


def _resembl_problems() -> list[str]:
    """Whether the pinned resembl tag still resolves to the pinned commit."""
    ref, sha = _resembl_pin()
    return _resembl_pin_problems(ref, sha, _ls_remote_tag(ref))


def main() -> int:
    """Print every reason the tree is not ready to tag, or confirm it is."""
    version = _package_version()
    last = _last_tag()
    problems: list[str] = []

    if not _is_bumped_past(version, last):
        problems.append(f"__version__ ({version}) not bumped past last tag ({last})")
    dirty = subprocess.run(
        ["git", "status", "--porcelain"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    ).stdout.strip()
    if dirty:
        problems.append("working tree not clean (commit first)")

    changelog = _changelog()
    problems += _problems(version, changelog)
    problems += _bump_problems(version, last, changelog)
    problems += _resembl_problems()

    if problems:
        for problem in problems:
            print(f"ERROR: {problem}")
        return 1
    print(f"release preflight OK: version {version} (last tag {last})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
