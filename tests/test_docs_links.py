"""Relative markdown link gate.

Every ``[label](target)`` link in the rule files, ``docs/``, ``.github/``,
and packaged markdown that names a repository file resolves relative to the
document containing it, and every ``#anchor`` names a heading (GitHub slug)
or ``id="..."`` in the target document. The project template resolves from
the generated project root. A link into a sibling checkout
(``../guild-rebrew/...``) or an external URL is out of scope; a link into
this tree that no longer exists is drift, because it is how a reader finds
the evidence behind a claim.
"""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
PROJECT_TEMPLATE = ROOT / "src" / "rebrew" / "AGENTS.md.template"
_LINK = re.compile(r"(?<!!)\[([^\]\[]*)\]\(([^)\s]+)\)")
_CODE_SPAN = re.compile(r"`[^`]*`")

RULE_FILES = (
    "AGENTS.md",
    "CONTRIBUTING.md",
    "README.md",
    "SECURITY.md",
    "PRINCIPLES.md",
    "CHANGELOG.md",
)

_EXCLUDED = {"SECURITY.md", "THREAT_MODEL.md", "THREAT_MODEL_REVIEWS.md"}
_HEADING = re.compile(r"#{1,6}\s+(.+)")
_ID_ATTR = re.compile(r'id="([^"]+)"')
_HTML_TAG = re.compile(r"<[^>]+>")
_NON_SLUG = re.compile(r"[^\w\- ]", flags=re.UNICODE)


@cache
def _resolved_link(base: Path, bare: str) -> Path:
    """``(base / bare).resolve()`` memoised: the same target is linked from many docs."""
    return (base / bare).resolve()


@cache
def _doc_files() -> tuple[Path, ...]:
    """Markdown surfaces the link gates scan; both tests re-glob the same trees."""
    return (
        *sorted((ROOT / "docs").rglob("*.md")),
        *sorted((ROOT / ".github").rglob("*.md")),
        *(ROOT / name for name in RULE_FILES),
        *sorted((ROOT / "src" / "rebrew").rglob("*.md")),
        PROJECT_TEMPLATE,
    )


@cache
def _doc_text(path: Path) -> str:
    """Document body; link and anchor scans both re-read every surface."""
    return path.read_text(encoding="utf-8")


def _strip_code_spans(line: str) -> str:
    """Blank out inline code so a C array literal is not read as a link."""
    if "`" not in line:
        return line
    return _CODE_SPAN.sub(lambda m: " " * len(m.group(0)), line)


@cache
def _all_links(path: Path) -> tuple[tuple[int, str, str], ...]:
    """``(lineno, label, target)`` for every markdown link in one document.

    One scan serves both gates: 65k lines paid the link regex twice.
    Lines without ``[`` cannot hold a link.
    """
    found: list[tuple[int, str, str]] = []
    for lineno, line in enumerate(_doc_text(path).splitlines(), 1):
        if "[" not in line:
            continue
        stripped = _strip_code_spans(line)
        # search (not findall) first: most bracket lines are array/prose
        # brackets, and _LINK.findall builds the full match list regardless.
        if _LINK.search(stripped) is None:
            continue
        found.extend((lineno, label, target) for label, target in _LINK.findall(stripped))
    return tuple(found)


def _repository_links(path: Path) -> list[tuple[int, str, Path]]:
    base = ROOT if path == PROJECT_TEMPLATE else path.parent
    found: list[tuple[int, str, Path]] = []
    in_root_cache: dict[Path, bool] = {}
    for lineno, label, target in _all_links(path):
        bare = target.split("#", 1)[0]
        if not bare or bare.startswith(("http", "mailto:", "<")) or "://" in bare:
            continue
        resolved = _resolved_link(base, bare)
        in_root = in_root_cache.get(resolved)
        if in_root is None:
            in_root = ROOT in resolved.parents
            in_root_cache[resolved] = in_root
        if not in_root:
            continue
        found.append((lineno, label or bare, resolved))
    return found


def test_relative_doc_links_resolve() -> None:
    broken = [
        f"{path.relative_to(ROOT)}:{lineno}: {label} -> {target}"
        for path in _doc_files()
        for lineno, label, target in _repository_links(path)
        if not target.exists()
    ]
    assert not broken, "markdown links into this repository do not resolve:\n" + "\n".join(broken)


def _slug(heading: str) -> str:
    return _NON_SLUG.sub("", _HTML_TAG.sub("", heading).strip().lower()).replace(" ", "-")


@cache
def _anchors(path: Path) -> frozenset[str]:
    """GitHub-slug anchors for one document, plus explicit ``id`` values."""

    seen: dict[str, int] = {}
    found: set[str] = set()
    for line in _doc_text(path).splitlines():
        match = _HEADING.match(line)
        if match:
            slug = _slug(match.group(1))
            count = seen.get(slug, 0)
            seen[slug] = count + 1
            found.add(slug if count == 0 else f"{slug}-{count}")
        found.update(m.group(1).lower() for m in _ID_ATTR.finditer(line))
    return frozenset(found)


def _anchored_links(path: Path) -> list[tuple[int, str, Path, str]]:
    base = ROOT if path == PROJECT_TEMPLATE else path.parent
    found: list[tuple[int, str, Path, str]] = []
    for lineno, label, target in _all_links(path):
        if "#" not in target:
            continue
        bare, fragment = target.split("#", 1)
        if not fragment or bare.startswith(("http", "mailto:", "<")) or "://" in bare:
            continue
        resolved = _resolved_link(base, bare) if bare else _resolved_link(path.parent, path.name)
        if resolved.suffix != ".md" or resolved.name in _EXCLUDED:
            continue
        try:
            resolved.relative_to(ROOT)
        except ValueError:
            continue
        found.append((lineno, label or target, resolved, unquote(fragment).lower()))
    return found


def test_relative_doc_anchors_resolve() -> None:
    broken = [
        f"{path.relative_to(ROOT)}:{lineno}: {label} -> {target}#{fragment}"
        for path in _doc_files()
        if path.name not in _EXCLUDED
        for lineno, label, target, fragment in _anchored_links(path)
        if target.exists() and fragment not in _anchors(target)
    ]
    assert not broken, "markdown anchors into this repository do not resolve:\n" + "\n".join(broken)


def test_every_docs_page_is_indexed() -> None:
    """``docs/README.md`` or a ``README.md`` above a page links to it."""
    docs = ROOT / "docs"
    linked: dict[Path, set[Path]] = {
        index: {
            _resolved_link(index.parent, target.partition("#")[0])
            for _label, target in _LINK.findall(_doc_text(index))
            if "://" not in target
        }
        for index in docs.rglob("README.md")
    }
    missing = [
        page.relative_to(docs).as_posix()
        for page in sorted(docs.rglob("*.md"))
        if page not in (docs / "README.md", docs / "AGENTS.md")
        and not any(
            page.resolve() in targets
            for index, targets in linked.items()
            if index != page and page.is_relative_to(index.parent)
        )
    ]
    assert missing == [], f"link these pages from an index: {missing}"
