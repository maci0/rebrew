"""validate_skill_commands.py – Validate that rebrew CLI flags referenced in SKILL.md files exist.

Collects Rebrew invocations from Bash blocks, inline code, and Mermaid
diagrams in each packaged ``SKILL.md`` and ``references/*.md``; in a table row
naming one command, flags in other cells count too. Resolves each distinct
route once on the composed command tree and checks flags against registered
long options (no ``--help`` render). ``--docs`` adds current guides and agent
templates.

Exit codes:
    0 — all flags resolved
    1 — one or more flags missing or subcommand not found

Usage:

    uv run --frozen --managed-python --python 3.15.3 python tools/validate_skill_commands.py
    uv run --frozen --managed-python --python 3.15.3 python tools/validate_skill_commands.py --quiet
    uv run --frozen --managed-python --python 3.15.3 python tools/validate_skill_commands.py --docs
"""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path
lazy import argparse
lazy import os
lazy import sys
lazy from typing import cast

lazy from click.core import Command
lazy from click.testing import CliRunner
lazy from typer._click.core import Command as TyperBaseCommand
lazy from typer._click.core import Context as TyperContext
lazy from typer.core import TyperGroup

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SKILLS_DIR = _REPO_ROOT / "src" / "rebrew" / "agent-skills"

# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

_BASH_BLOCK_RE = re.compile(r"```bash\n(.*?)```", re.DOTALL)
_INLINE_SPAN_RE = re.compile(r"`(rebrew [^`]+)`")
_CODE_SPAN_RE = re.compile(r"`([^`\n]+)`")
_MERMAID_BLOCK_RE = re.compile(r"```mermaid\n(.*?)```", re.DOTALL)
#: Mermaid node/edge labels and arrows; splitting ``Pick[a<br/>rebrew todo --json]``
#: here leaves bare commands.
_MERMAID_SEP_RE = re.compile(r"[\[\]{}()|<>]+")
_MERMAID_CMD_RE = re.compile(r"rebrew [a-z][a-z0-9-]*[^\n]*")
_FLAG_RE = re.compile(r"(--[a-z][a-z0-9-]+)")

# Strip terminal styling from help-probe diagnostics.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_SUBCMD_RE = re.compile(r"[a-z][a-z0-9-]*")
# Same shape as inline spans; table command cells reuse it.
_TABLE_INVOCATION_RE = _INLINE_SPAN_RE

# Universal Typer flags. --json and --target are validated per route (a blanket
# exemption hid commands lacking them).
_SKIP_FLAGS: frozenset[str] = frozenset(
    {
        "--help",
        "--version",
    }
)


def _is_placeholder(word: str) -> bool:
    """True for ``<va>``-style placeholders and ``a/b`` slash alternations.

    Prose like ``rebrew toolchain list/status/pull/build`` or ``rebrew
    diff/match/prove/test 0x<va>`` names several commands, not one.
    """
    return any(c in word for c in "<>/{}[]*…") or word == "..."


@cache
def _command_tree() -> TyperBaseCommand:
    """Use the composed command tree to resolve arbitrarily nested routes."""
    import typer

    from rebrew.app.main import app

    return typer.main.get_command(app)


@cache
def _resolve_route(path: tuple[str, ...]) -> TyperBaseCommand | None:
    """Walk the composed tree for *path*; None when any segment is missing."""
    command: TyperBaseCommand = _command_tree()
    for name in path:
        if not isinstance(command, TyperGroup):
            return None
        child = command.get_command(TyperContext(command), name)
        if child is None:
            return None
        command = child
    return command


def _registered_flags(subcommand: str) -> set[str] | None:
    """Resolve a mounted command and return its declared long option names."""
    parts = tuple(subcommand.split())
    command = _resolve_route(parts)
    if command is None:
        return None
    return {
        flag
        for param in command.params
        for flag in (*param.opts, *getattr(param, "secondary_opts", ()))
        if flag.startswith("--")
    }


@cache
def _mounted_prefix(tokens: tuple[str, ...]) -> tuple[str, ...]:
    """Longest mounted route prefix of *tokens*, retaining a trailing unknown.

    Matches ``_parse_command``: an unknown segment is kept so callers can
    report ``subcommand not found``, but scanning stops there.
    """
    if not tokens:
        return ()
    command: TyperBaseCommand = _command_tree()
    path: list[str] = []
    for token in tokens:
        if not isinstance(command, TyperGroup):
            break
        child = command.get_command(TyperContext(command), token)
        path.append(token)
        if child is None:
            break
        command = child
    return tuple(path)


def _parse_command(line: str) -> tuple[str, list[str]] | None:
    """Return ``(subcommand, flags)`` for one ``rebrew …`` invocation, or None.

    Resolves nested routes (e.g. ``cfg target add``) before flags;
    ``rebrew help COMMAND`` checks the requested path.
    """
    line = line.split("#", maxsplit=1)[0].strip()
    # After a bare `--` come a wrapped command's arguments, not rebrew options.
    line = line.split(" -- ", maxsplit=1)[0]
    if not line.startswith("rebrew "):
        return None
    tokens = line.split()
    if tokens[1:2] == ["help"]:
        tokens.pop(1)
    if len(tokens) < 2 or _is_placeholder(tokens[1]):
        return None
    subcommand = tokens[1].strip("\"'")
    if not _SUBCMD_RE.fullmatch(subcommand):
        return None

    route_tokens: list[str] = []
    for token in tokens[1:]:
        token = token.strip("\"'")
        if token.startswith("-") or _is_placeholder(token):
            break
        route_tokens.append(token)
    path = _mounted_prefix(tuple(route_tokens))
    subcommand = " ".join(path) or subcommand

    return subcommand, [f for f in _FLAG_RE.findall(line) if f not in _SKIP_FLAGS]


def _extract_commands(skill_md: Path) -> list[tuple[str, list[str]]]:
    """Return list of (subcommand, [flags]) from *skill_md*.

    Covers ``bash`` code blocks, ``` `rebrew …` ``` prose spans, and
    ```mermaid``` flowchart command lines (which agents read first).
    """
    text = skill_md.read_text(encoding="utf-8")
    lines = [
        line for block in _BASH_BLOCK_RE.finditer(text) for line in block.group(1).splitlines()
    ]
    # Inline spans wrapping a line break are prose sentences, not invocations.
    lines += [m.group(1) for m in _INLINE_SPAN_RE.finditer(text) if "\n" not in m.group(1)]
    # Tables often put options in the description cell; validate them when the
    # first cell names exactly one command (else cells may be alternatives).
    for row in text.splitlines():
        if not row.lstrip().startswith("|"):
            continue
        cells = row.strip().strip("|").split("|")
        command_cell = cells[0].strip()
        invocation = _TABLE_INVOCATION_RE.fullmatch(command_cell)
        if invocation is None:
            continue
        descriptions = "|".join(cells[1:])
        spans = _CODE_SPAN_RE.findall(descriptions)
        if any(span.startswith("rebrew ") for span in spans):
            continue
        flags = [flag for span in spans if span.startswith("--") for flag in _FLAG_RE.findall(span)]
        if flags:
            lines.append(" ".join([invocation.group(1), *flags]))
    lines += [
        m.group(0).strip()
        for block in _MERMAID_BLOCK_RE.finditer(text)
        for fragment in _MERMAID_SEP_RE.split(block.group(1))
        for m in _MERMAID_CMD_RE.finditer(fragment)
    ]
    return [cmd for line in lines if (cmd := _parse_command(line)) is not None]


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


@cache
def _cli_runner() -> CliRunner:
    return CliRunner()


def _run_help(subcommand: str) -> tuple[bool, str]:
    """Render ``rebrew <subcommand> --help`` and return (ok, output).

    In process via :func:`_command_tree` (built once). COLUMNS=200 keeps Rich
    from truncating flag names. *subcommand* may be a route like
    ``cfg target add``.
    """
    result = _cli_runner().invoke(
        cast("Command", _command_tree()),
        [*subcommand.split(), "--help"],
        env={"COLUMNS": "200", "NO_COLOR": "1"},
    )
    output = _ANSI_RE.sub("", result.output or "")
    return result.exit_code == 0, output


def _probe_failure_message(skill_name: str, subcommand: str, output: str) -> str:
    """Format a help-probe failure for the skill and route being checked."""
    if output.startswith("<"):
        return f"{skill_name}: rebrew {subcommand}: probe {output.strip('<>')}, not a skill defect"
    return f"{skill_name}: rebrew {subcommand} — subcommand not found"


def _package_agents_mds() -> list[Path]:
    """``AGENTS.md`` files under ``src/rebrew``, without descending into ``__pycache__``."""
    root = _REPO_ROOT / "src" / "rebrew"
    found: list[Path] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        if "AGENTS.md" in files:
            found.append(Path(dirpath) / "AGENTS.md")
    return sorted(found)


def _current_docs() -> list[Path]:
    """Current guides/rules; dated release records and proposals are not CLI contracts."""
    docs = _REPO_ROOT / "docs"
    proposals = {"ROADMAP.md", "IDEAS-GUILD.md"}
    return [
        *(
            p
            for folder in (docs, docs / "contributing", docs / "performance", docs / "research")
            for p in sorted(folder.glob("*.md"))
            if p.name not in proposals
        ),
        *(p for p in sorted((docs / "prd").glob("*.md")) if p.name[:2] not in {"00", "09"}),
        *(
            _REPO_ROOT / name
            for name in ("README.md", "AGENTS.md", "CONTRIBUTING.md", "SECURITY.md")
        ),
        *_package_agents_mds(),
        _REPO_ROOT / "src" / "rebrew" / "AGENTS.md.template",
    ]


def validate(*, quiet: bool = False, docs: bool = False) -> bool:
    """Validate skill references, optionally including current guides and agent templates.

    Resolves each distinct route once against the composed command tree and
    checks flags against declared long options. Does not render ``--help``:
    Rich help formatting dominated wall time (~2s for ~200 routes) while
    :func:`_registered_flags` already answers existence and option names.
    """
    if not _SKILLS_DIR.is_dir():
        print(f"ERROR: agent-skills dir not found: {_SKILLS_DIR}", file=sys.stderr)
        return False

    # Dedupe per skill; share registered-flag lookups per route.
    combos: list[tuple[str, str, tuple[str, ...]]] = []
    for skill_dir in sorted(_SKILLS_DIR.iterdir()):
        if not skill_dir.is_dir():
            continue
        skill_name = skill_dir.name
        # SKILL.md plus progressive-disclosure references/*.md
        md_files = [skill_dir / "SKILL.md", *sorted((skill_dir / "references").glob("*.md"))]
        seen: set[tuple[str, tuple[str, ...]]] = set()
        for md_path in md_files:
            if not md_path.is_file():
                continue
            for subcommand, flags in _extract_commands(md_path):
                sorted_flags = tuple(sorted(flags))
                key = (subcommand, sorted_flags)
                if key in seen:
                    continue
                seen.add(key)
                combos.append((skill_name, subcommand, sorted_flags))

    if docs:
        for path in _current_docs():
            for subcommand, doc_flags in sorted(
                {(sub, tuple(sorted(fs))) for sub, fs in _extract_commands(path)}
            ):
                combos.append((str(path.relative_to(_REPO_ROOT)), subcommand, doc_flags))

    unique_subs = sorted({c[1] for c in combos})
    registered_flags = {sub: _registered_flags(sub) for sub in unique_subs}

    errors: list[str] = []
    checked = 0
    for skill_name, subcommand, combo_flags in combos:
        checked += 1
        available_flags = registered_flags[subcommand]
        if available_flags is None:
            err = f"{skill_name}: rebrew {subcommand} — subcommand not found"
            errors.append(err)
            if not quiet:
                print(f"FAIL  {err}")
            continue
        for flag in combo_flags:
            if flag not in available_flags:
                err = f"{skill_name}: rebrew {subcommand} {flag} — flag not registered"
                errors.append(err)
                if not quiet:
                    print(f"FAIL  {err}")

    if quiet:
        for error in errors:
            print(f"FAIL  {error}")
    print(
        f"\nChecked {checked} unique (subcommand, flags) combinations across "
        f"{_SKILLS_DIR.name}/{' and current docs/templates' if docs else ''}."
    )
    if errors:
        print(f"{len(errors)} failure(s).")
    else:
        print("All OK.")
    return len(errors) == 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate Rebrew command paths and flags in skills, guides, and agent templates."
    )
    parser.add_argument(
        "--quiet", "-q", action="store_true", help="Only print failures and summary."
    )
    parser.add_argument(
        "--docs", action="store_true", help="Also check current guides and agent templates."
    )
    args = parser.parse_args()

    ok = validate(quiet=args.quiet, docs=args.docs)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
