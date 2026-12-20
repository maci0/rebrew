"""Typer-free reader for ``rebrew skills list --json``."""

import os
import re
import unicodedata
from pathlib import Path
from typing import Any

from rebrew.config import REBREW_SKILLS_DIR_ENV, ConfigError, env_dir_path

_SKILLS_DIR = Path(__file__).parent / "agent-skills"
_FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)


def _read_skill_md(path: Path) -> str:
    return unicodedata.normalize("NFC", path.read_text(encoding="utf-8-sig"))


def _parse_frontmatter(text: str) -> dict[str, str]:
    normalized = text if text.isascii() else unicodedata.normalize("NFC", text)
    m = _FRONTMATTER_RE.match(normalized)
    if not m:
        return {}
    result: dict[str, str] = {}
    block_key: str | None = None
    separator = " "
    for line in m.group(1).splitlines():
        if block_key is not None and (not line.strip() or line[0].isspace()):
            if result[block_key]:
                result[block_key] += separator
            result[block_key] += line.strip()
            continue
        block_key = None
        if ":" in line:
            key, _, val = line.partition(":")
            key, val = key.strip(), val.strip()
            if val in {">", ">-", ">+", "|", "|-", "|+"}:
                block_key = key
                separator = " " if val.startswith(">") else "\n"
                result[key] = ""
            else:
                result[key] = val
    return {key: value.rstrip() for key, value in result.items()}


def _scan_dir(skills_dir: Path, origin: str) -> list[dict[str, Any]]:
    skills: list[dict[str, Any]] = []
    if not skills_dir.is_dir():
        return skills
    for skill_dir in sorted(skills_dir.iterdir()):
        skill_md = skill_dir / "SKILL.md"
        if not skill_md.is_file():
            continue
        fm = _parse_frontmatter(_read_skill_md(skill_md))
        dir_name = skill_dir.name
        name = fm.get("name") or (
            dir_name if dir_name.isascii() else unicodedata.normalize("NFC", dir_name)
        )
        skills.append(
            {
                "name": name,
                "description": fm.get("description", ""),
                "origin": origin,
            }
        )
    return skills


def list_skills_json() -> dict[str, Any]:
    """Return the exact ``rebrew skills list --json`` envelope without importing Typer."""
    skills: dict[str, dict[str, Any]] = {}
    user_dir: Path | None = None
    env = os.environ.get(REBREW_SKILLS_DIR_ENV, "").strip()
    if env:
        try:
            user_dir = env_dir_path(REBREW_SKILLS_DIR_ENV, env)
        except ConfigError:
            user_dir = None
    for root, origin in ((_SKILLS_DIR, "packaged"), (user_dir, "user")):
        if root is None:
            continue
        for entry in _scan_dir(root, origin):
            skills[entry["name"]] = entry
    items = [skills[name] for name in sorted(skills)]
    return {
        "items": items,
        "total": len(items),
        "offset": 0,
        "limit": None,
        "truncated": False,
    }
