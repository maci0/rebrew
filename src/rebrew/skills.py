"""skills.py – Discover and display agent skills bundled with rebrew.

Enumerates the ``agent-skills/`` directory that ships with the package and
exposes two subcommands:

``rebrew skills list`` — table of skill name + first line of description.
``rebrew skills show NAME`` — pretty-print the full SKILL.md for NAME.

Community/user skills extend the packaged set through the
``REBREW_SKILLS_DIR`` environment variable: a directory of SKILL.md
directories, merged over the packaged tree (a user skill with the same name
as a packaged one wins — skills are docs, and the user's copy is the one
they want served).  Drop skill directories there by hand (or check them out
of version control) — no install/remove commands; copying a directory needs
no CLI.
"""

from __future__ import annotations

import logging
import re
import threading
from pathlib import Path
lazy import os
lazy import unicodedata
lazy from typing import Any, override

import typer

lazy from rebrew.cli import (
    console,
    error_exit,
    json_print,
    page_truncated,
    print_truncated_if,
    require_non_negative,
    select_output_fields,
)
lazy from rebrew.config import REBREW_SKILLS_DIR_ENV, ConfigError, env_dir_path
lazy from rebrew.utils import TerminalTable, make_stdout_console, truncate_text, untrusted_ident

logger = logging.getLogger(__name__)


_stdout_console: Any = None


def _get_stdout_console() -> Any:
    global _stdout_console
    if _stdout_console is None:
        _stdout_console = make_stdout_console()
    return _stdout_console


_SKILLS_DIR = Path(__file__).parent / "agent-skills"

_FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)
_SAFE_SKILL_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_FIRST_SENTENCE_RE = re.compile(r"(?<=\. )")

#: Last bad REBREW_SKILLS_DIR value warned about (a missing dir otherwise
#: silently yields packaged-only skills).  Keyed on the value so repointing to a
#: second bad directory warns again.  Holds one value, so it cannot grow.
_missing_dir_warned: str | None = None
_missing_dir_warned_lock = threading.Lock()


def read_skill_md(path: Path) -> str:
    """Read a SKILL.md as NFC text, tolerating a leading UTF-8 BOM.

    ``utf-8-sig`` because Windows editors save community skills with
    ``EF BB BF``; plain ``utf-8`` leaves U+FEFF as the first character, the
    frontmatter regex never matches, and the skill reads as having no name.
    NFC because a skill name is its identity: a macOS checkout hands back NFD
    directory and frontmatter spellings of the same name, which then fail
    every equality comparison against the other side.
    """
    text = path.read_text(encoding="utf-8-sig")
    return text if text.isascii() else unicodedata.normalize("NFC", text)


def parse_frontmatter(text: str) -> dict[str, str]:
    """Extract YAML-style frontmatter from a SKILL.md string.

    Handles flat ``key: value`` fields and folded/literal block strings.
    Block strings are stripped of trailing whitespace for display.  Values
    are normalized to NFC so every consumer compares one spelling.
    """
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


def safe_skill_name(name: str) -> str:
    """A skill name usable as a directory component, or ``""`` when unusable.

    Frontmatter ``name`` is attacker-influenced (community skills); a value
    like ``../../evil`` or ``/abs`` must never escape the skills directory.
    Non-identifier characters are folded to ``-``.  A dot-ONLY name
    (``.``/``..``) survives that fold and would resolve to the skills directory
    or its parent, so it is refused; a leading dot followed by other characters
    (``.evil``) is a valid in-directory component and is kept.
    """
    folded = name if name.isascii() else unicodedata.normalize("NFC", name)
    safe = _SAFE_SKILL_NAME_RE.sub("-", folded).strip("-")
    if not safe or not safe.strip("."):
        return ""
    return safe


def _scan_skills_dir(skills_dir: Path, origin: str = "packaged") -> list[dict[str, Any]]:
    """All skills under one directory (keys: name, description, path, origin)."""
    skills: list[dict[str, Any]] = []
    if not skills_dir.is_dir():
        return skills
    for skill_dir in sorted(skills_dir.iterdir()):
        skill_md = skill_dir / "SKILL.md"
        if not skill_md.is_file():
            continue
        text = read_skill_md(skill_md)
        fm = parse_frontmatter(text)
        dir_name = skill_dir.name
        name = fm.get("name") or (
            dir_name if dir_name.isascii() else unicodedata.normalize("NFC", dir_name)
        )
        description = fm.get("description", "")
        # First sentence, not first period: "rebrew init" triggers contain ".".
        first = _FIRST_SENTENCE_RE.split(description, maxsplit=1)[0]
        first_line = first.strip() if description else ""
        skills.append(
            {
                "name": name,
                "description": description,
                "first_line": first_line,
                "path": str(skill_md),
                "origin": origin,
                # Kept so ``skills show`` can reuse the scan bytes instead of
                # reading SKILL.md a second time after _list_skills.
                "text": text,
            }
        )
    return skills


def user_skills_dir() -> Path | None:
    """The user/community skills dir from ``REBREW_SKILLS_DIR``, or None.

    Warns once when the configured directory does not exist — a typo'd env
    var otherwise silently yields packaged-only skills."""
    global _missing_dir_warned

    env = os.environ.get(REBREW_SKILLS_DIR_ENV, "").strip()
    if not env:
        return None
    try:
        return env_dir_path(REBREW_SKILLS_DIR_ENV, env)
    except ConfigError:
        with _missing_dir_warned_lock:
            if _missing_dir_warned != env:
                _missing_dir_warned = env
                logger.warning(
                    "%s=%s is not a directory; community skills are disabled until it exists",
                    REBREW_SKILLS_DIR_ENV,
                    env,
                )
        return None


def _list_skills() -> list[dict[str, Any]]:
    """Return a list of dicts with keys: name, description, path, origin.

    Packaged skills first; a user skill (``REBREW_SKILLS_DIR``) with the
    same name overrides the packaged one."""
    skills: dict[str, dict[str, Any]] = {}
    for root, origin in ((_SKILLS_DIR, "packaged"), (user_skills_dir(), "user")):
        if root is None:
            continue
        for entry in _scan_skills_dir(root, origin):
            skills[entry["name"]] = entry
    return [skills[name] for name in sorted(skills)]


def _match_listed_skill(name: str, skills: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Resolve *name* against an already-scanned skill list (one disk walk).

    Replays the legacy walk order: user origin first, then packaged; within an
    origin, directory names sorted; each entry matches on directory name or
    frontmatter ``name``. User overrides are already applied by
    :func:`_list_skills`.
    """
    want = name if name.isascii() else unicodedata.normalize("NFC", name)
    by_origin: dict[str, list[dict[str, Any]]] = {"user": [], "packaged": []}
    for entry in skills:
        by_origin.setdefault(entry["origin"], []).append(entry)
    for origin in ("user", "packaged"):
        # Decorate once: the sort key and the match test normalized the
        # same parent name twice per entry.
        decorated = []
        for e in by_origin.get(origin, ()):
            raw_parent = Path(e["path"]).parent.name
            decorated.append(
                (
                    raw_parent
                    if raw_parent.isascii()
                    else unicodedata.normalize("NFC", raw_parent),
                    e,
                )
            )
        decorated.sort(key=lambda item: item[0])
        for parent, entry in decorated:
            if parent == want or entry["name"] == want:
                return entry
    return None


def _find_skill(name: str) -> Path | None:
    """Return the SKILL.md path for the given skill name (by frontmatter name or dir name).

    User skills are searched first so they override packaged ones. Directory
    name matches return without reading SKILL.md so a known dir is one
    ``iterdir`` pass, not a full frontmatter scan.
    """
    roots = [r for r in (user_skills_dir(), _SKILLS_DIR) if r is not None]
    want = name if name.isascii() else unicodedata.normalize("NFC", name)
    for root in roots:
        for skill_dir in sorted(root.iterdir()) if root.is_dir() else []:
            skill_md = skill_dir / "SKILL.md"
            if not skill_md.is_file():
                continue
            # Match by directory name or frontmatter name
            dir_name = skill_dir.name
            if (dir_name if dir_name.isascii() else unicodedata.normalize("NFC", dir_name)) == want:
                return skill_md
            text = read_skill_md(skill_md)
            fm = parse_frontmatter(text)
            if fm.get("name") == want:
                return skill_md
    return None


# ---------------------------------------------------------------------------
# Typer app
# ---------------------------------------------------------------------------

app = typer.Typer(
    help="Discover and display agent skills bundled with rebrew.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew skills list\n\n"
        "  rebrew skills list --json\n\n"
        "  rebrew skills show rebrew-workflow\n\n"
        "[dim]show writes the skill guide to stdout. REBREW_SKILLS_DIR merges user skills over packaged skills by name. rebrew init copies the merged skill set into a project.[/dim]\n\n"
    ),
)


@app.command(
    "list",
    epilog=("[bold]Examples:[/bold]\n\n  rebrew skills list --json"),
)
def list_skills(
    limit: int | None = typer.Option(None, "--limit", help="Maximum skills to list"),
    offset: int = typer.Option(0, "--offset", help="Skip this many skills"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """List the agent skills and what each is for."""
    available = ("name", "description", "origin")
    selected = select_output_fields(fields, available, json_mode=json_output) or available
    offset = require_non_negative(offset, "--offset", json_mode=json_output)
    if limit is not None:
        limit = require_non_negative(limit, "--limit", json_mode=json_output)
    skills = _list_skills()
    page = skills[offset : offset + limit if limit is not None else None]
    truncated = page_truncated(len(skills), offset, len(page))
    if json_output:
        json_print(
            {
                "items": [{key: skill[key] for key in selected} for skill in page],
                "total": len(skills),
                "offset": offset,
                "limit": limit,
                "truncated": truncated,
            }
        )
        return

    if not skills:
        console.print("No skills found under agent-skills/.")
        return

    print_truncated_if(truncated, len(page), len(skills), offset, limit)
    table = TerminalTable()
    table.add_column("Name", no_wrap=True)
    table.add_column("Description")
    for s in page:
        name = f"{s['name']} [dim](user)[/dim]" if s["origin"] == "user" else s["name"]
        table.add_row(
            name, untrusted_ident(s["first_line"] or truncate_text(s["description"], 80, mark="…"))
        )
    _get_stdout_console().print(table)


def _print_guide(text: str) -> None:
    """Print a SKILL.md: name and description, then bold headings and plain code."""
    from rich.console import Group
    from rich.markdown import CodeBlock, Heading, Markdown
    from rich.padding import Padding
    from rich.text import Text
    from rich.theme import Theme

    class PlainHeading(Heading):
        @override
        def __rich_console__(self, console: Any, options: Any) -> Any:
            self.text.justify = "left"
            self.text.stylize_before("bold")
            yield self.text

    class PlainCode(CodeBlock):
        @override
        def __rich_console__(self, console: Any, options: Any) -> Any:
            yield Padding(Text(str(self.text).rstrip()), (0, 0, 0, 2))

    class Guide(Markdown):
        elements = Markdown.elements | {
            "heading_open": PlainHeading,
            "fence": PlainCode,
            "code_block": PlainCode,
        }

    stdout = _get_stdout_console()
    header = parse_frontmatter(text)
    parts: list[Any] = [
        Text(header.get("name", ""), style="bold"),
        Text(header.get("description", "")),
        Text(""),
    ]
    body = _FRONTMATTER_RE.sub("", text, count=1)
    roles = ("code", "block_quote", "item.number", "item.bullet", "link_url")
    roles += tuple(f"h{n}" for n in range(1, 7))
    plain = {f"markdown.{role}": "none" for role in roles} | {"markdown.link": "underline"}
    plain |= {f"markdown.table.{part}": "dim" for part in ("header", "border")}
    plain["table.header"] = "none"
    with stdout.use_theme(Theme(plain)):
        # An anchor on its own line prints as blank lines.
        body = re.sub(r'^<a id="[^"]*"></a>\n', "", body, flags=re.MULTILINE)
        body = re.sub(
            r"^> \[!([A-Z]+)\]\n",
            lambda alert: f"> **{alert[1].capitalize()}:**\n",
            body,
            flags=re.MULTILINE,
        )
        parts.append(Guide(body.strip()))
        # Rich pads the lines of a guide to the full width.
        # It also leaves two empty lines on each side of a table.
        above = ""
        for line in stdout.render_lines(Group(*parts), pad=False):
            row = Text.assemble(*((part.text, part.style or "") for part in line))
            row.rstrip()
            if row.plain or above:
                stdout.print(row, soft_wrap=True)
            above = row.plain


@app.command(
    "show",
    epilog=("[bold]Examples:[/bold]\n\n  rebrew skills show rebrew-workflow --json"),
)
def show_skill(
    name: str = typer.Argument(..., help="Skill name (e.g. 'rebrew-workflow')"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Print the guide of one skill."""
    # One tree walk serves lookup and the not-found available-names list;
    # the previous path walked every SKILL.md twice on a miss.
    skills = _list_skills()
    match = _match_listed_skill(name, skills)
    if match is None:
        available = [s["name"] for s in skills]
        error_exit(
            f"Skill '{name}' not found. Available skills: {', '.join(available)}",
            json_mode=json_output,
        )

    skill_path = Path(match["path"])
    text = match["text"]

    if json_output:
        fm = parse_frontmatter(text)
        json_print(
            {
                "name": fm.get("name", name),
                "description": fm.get("description", ""),
                "path": str(skill_path),
                "origin": match["origin"],
                "content": text,
            }
        )
        return

    try:
        _print_guide(text)
    except Exception as exc:
        logger.debug("markdown render failed: %s", exc)
        print(text, end="")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
