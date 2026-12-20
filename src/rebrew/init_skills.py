"""Packaged and user-overlay agent skill rendering (Typer-free).

Shared by ``rebrew.init`` (initial copy and ``--refresh-agents``) and
``rebrew.lint`` (W033 scaffold drift check) without pulling ``typer`` into
the lint fast path.
"""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path

logger = logging.getLogger(__name__)

AGENT_SKILLS_SRC = Path(__file__).parent / "agent-skills"


def require_packaged_asset(path: Path) -> Path:
    """*path* when the install carries it, else a failure naming the gap.

    ``package-data`` is the only thing that puts these files in the wheel, so a
    glob that stops matching leaves an install that imports fine and then
    renders a project with no principles and no skills.  Skipping quietly
    would report success on an incomplete artifact.
    """
    if not path.exists():
        raise FileNotFoundError(
            f"packaged asset missing: {path.name} (expected at {path}); "
            "the rebrew install is incomplete"
        )
    return path


def _iter_skill_tree_files(root: Path) -> list[Path]:
    """Regular files under *root*, never following symlinks out of the tree.

    Community skills (``REBREW_SKILLS_DIR``) are untrusted overlays: a symlink
    to ``/etc/passwd`` or a directory junction outside the skill tree must not
    be read into ``.agents/skills`` (content exfiltration via ``rebrew init``).
    """
    try:
        root_resolved = root.resolve()
    except OSError as exc:
        logger.warning("cannot resolve skill tree root %s: %s; no skill files read", root, exc)
        return []
    found: list[Path] = []
    # Recursive scandir skipping symlinked directories and symlinked files
    # avoids descending into external trees and uses d_type without extra
    # stat/resolve syscalls per entry.
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            src = Path(entry.path)
                            if not src.resolve().is_relative_to(root_resolved):
                                continue
                            found.append(src)
                    except OSError as exc:
                        logger.warning(
                            "skipping unreadable skill file %s: %s; skill install will be incomplete",
                            entry.path,
                            exc,
                        )
        except OSError as exc:
            logger.warning(
                "skipping unreadable skill file %s: %s; skill install will be incomplete",
                current,
                exc,
            )
    found.sort()
    return found


#: Packaged skill bytes, read once per process (``agent_skill_files`` runs on
#: every lint scaffold check and refresh; the 23-file, ~244K tree is static).
#: ``REBREW_SKILLS_DIR`` overlays are read fresh each call, so edits apply
#: without a restart. Locked because lint may check targets concurrently.
_PACKAGED_SKILL_CACHE_LOCK = threading.Lock()
_PACKAGED_SKILL_CACHE: dict[str, bytes] | None = None
_PACKAGED_SKILL_MARKER_KEYS: frozenset[str] = frozenset()
_TARGET_MARKER = b"<target>"


def _packaged_skill_snapshot() -> tuple[dict[str, bytes], frozenset[str]]:
    """Return ``(packaged_bytes, marker_keys)`` memoized for this process."""
    global _PACKAGED_SKILL_CACHE, _PACKAGED_SKILL_MARKER_KEYS
    with _PACKAGED_SKILL_CACHE_LOCK:
        cached = _PACKAGED_SKILL_CACHE
        if cached is not None:
            return cached, _PACKAGED_SKILL_MARKER_KEYS
    # Build outside the lock: the tree is ~244K across dozens of files, and
    # holding ``_PACKAGED_SKILL_CACHE_LOCK`` across those reads starved
    # concurrent lint scaffold checks that share this memo (same shape as
    # walk-up / TOML cache validation).
    built = {
        src.relative_to(AGENT_SKILLS_SRC).as_posix(): src.read_bytes()
        for src in _iter_skill_tree_files(require_packaged_asset(AGENT_SKILLS_SRC))
    }
    marker_keys = frozenset(
        rel for rel, data in built.items() if rel.endswith(".md") and _TARGET_MARKER in data
    )
    with _PACKAGED_SKILL_CACHE_LOCK:
        if _PACKAGED_SKILL_CACHE is None:
            _PACKAGED_SKILL_CACHE = built
            _PACKAGED_SKILL_MARKER_KEYS = marker_keys
        return _PACKAGED_SKILL_CACHE, _PACKAGED_SKILL_MARKER_KEYS


def _packaged_skill_files() -> dict[str, bytes]:
    """Packaged skill bytes by relative path, memoized for this process."""
    cached, _ = _packaged_skill_snapshot()
    return dict(cached)


def agent_skill_files(target_name: str) -> dict[str, bytes]:
    """Expected ``.agents/skills`` contents: relative path -> bytes.

    Public because two callers need the same answer: ``rebrew init`` (initial
    copy and ``--refresh-agents``), and ``rebrew lint``'s scaffold check (W033),
    which must not re-derive the render and drift from it.

    Packaged skills first, then user/community skills from
    ``REBREW_SKILLS_DIR`` (a user skill with the same name overrides the
    packaged one, the same overlay semantics ``rebrew skills list`` serves),
    then the ``<target>`` substitution over ``.md`` files.  One source of truth
    for the initial copy and a later refresh/check."""
    packaged, marker_keys = _packaged_skill_snapshot()
    replacement = target_name.encode("utf-8")

    from rebrew.config import REBREW_SKILLS_DIR_ENV, ConfigError, env_dir_path

    env = os.environ.get(REBREW_SKILLS_DIR_ENV, "").strip()
    user_skills: Path | None = None
    if env:
        try:
            user_skills = env_dir_path(REBREW_SKILLS_DIR_ENV, env)
        except ConfigError:
            user_skills = None
    if user_skills is None or not user_skills.is_dir():
        if not marker_keys:
            return dict(packaged)
        return {
            rel: data.replace(_TARGET_MARKER, replacement) if rel in marker_keys else data
            for rel, data in packaged.items()
        }

    import re
    import unicodedata

    frontmatter_re = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)
    safe_name_re = re.compile(r"[^A-Za-z0-9._-]+")

    def _read_name(skill_md: Path, fallback: str) -> str:
        raw = skill_md.read_text(encoding="utf-8-sig")
        normalized = raw if raw.isascii() else unicodedata.normalize("NFC", raw)
        fm_name = ""
        m = frontmatter_re.match(normalized)
        if m:
            for line in m.group(1).splitlines():
                if not line.strip() or line[0].isspace():
                    continue
                if ":" in line:
                    key, _, val = line.partition(":")
                    if key.strip() == "name":
                        val = val.strip().strip('"').strip("'")
                        fm_name = val if val.isascii() else unicodedata.normalize("NFC", val)
                        break
        candidate = fm_name or fallback
        folded = candidate if candidate.isascii() else unicodedata.normalize("NFC", candidate)
        safe = safe_name_re.sub("-", folded).strip("-")
        if not safe or not safe.strip("."):
            return ""
        return safe

    files: dict[str, bytes] = dict(packaged)
    overlay_keys: set[str] = set()
    for skill_dir in sorted(user_skills.iterdir()):
        # Even with a sanitized output name, rglob could follow a symlinked
        # skill directory into an arbitrary host tree.
        if skill_dir.is_symlink() or not skill_dir.is_dir():
            continue
        skill_md = skill_dir / "SKILL.md"
        if skill_md.is_symlink() or not skill_md.is_file():
            continue
        # Merge by canonical name (frontmatter or dir name, as in
        # `rebrew skills list`): a user "rebrew-workflow" replaces the
        # packaged one.
        name = _read_name(skill_md, skill_dir.name)
        if not name:
            continue
        for src in _iter_skill_tree_files(skill_dir):
            rel = src.relative_to(skill_dir).as_posix()
            if Path(rel).is_absolute() or ".." in Path(rel).parts:
                continue
            key = f"{name}/{rel}"
            files[key] = src.read_bytes()
            overlay_keys.add(key)

    return {
        rel: (
            data.replace(_TARGET_MARKER, replacement)
            if (rel in overlay_keys and rel.endswith(".md"))
            or (rel not in overlay_keys and rel in marker_keys)
            else data
        )
        for rel, data in files.items()
    }
