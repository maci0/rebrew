"""Docs hygiene meta-tests.

Pins the docs to the code so drift is caught in CI:

- every lint code emitted by ``src/rebrew/lint/`` is documented in
  ``docs/ANNOTATIONS.md`` (the linter reference tables);
- every component in the packaged CLI manifest has a dedicated section in
  ``docs/CLI.md`` and is covered by a bundled agent skill;
- the decision and requirement sets (``docs/adr/``, ``docs/prd/``,
  ``docs/rfc/``) keep their index, lifecycle status, and cross-links intact;
- every package whose ``AGENTS.md`` declares an ``Externals`` allowlist imports
  only the packages on it;
- no module imports another module's ``_name`` (the underscore rule, which
  the ``Externals`` allowlists above do not cover);
- every ``make <target>`` the ``AGENTS.md`` files name is a Makefile target, and
  the same for the docs that spell out the human contributor path; every
  target the Makefile defines is in ``.PHONY``;
- the architecture diagram's format pointer names a doc that exists;
- every repo path, ``rebrew <command>``, and make target a rule file cites
  resolves, in the repo's own ``AGENTS.md`` (and its ``CLAUDE.md``,
  ``.cursorrules``, and copilot-instructions forwards), each subpackage's,
  and the ``AGENTS.md.template`` that ``rebrew init`` renders into a user
  project.
"""

from __future__ import annotations

import ast
import re
from functools import cache
from pathlib import Path

from cli_json import cli_reference_text
from parse_util import package_py_files, package_py_text
from stmt_walk import iter_statements
from typer_command_cache import cached_command

from rebrew.app.builtins import BUILTIN_COMPONENTS
from rebrew.app.plugin import Panel

ROOT = Path(__file__).resolve().parent.parent
PACKAGE_ROOT = ROOT / "src" / "rebrew"

#: ``Externals (the only ... one may import): `a`, `b.sub`, and `c`.``
_EXTERNALS_RE = re.compile(r"^Externals \(the only [^\n]*?\): (.+)$", re.MULTILINE)

#: CLI reference heading: ``## `rebrew foo``` or ``### `rebrew foo bar```.
_CLI_HEADING_RE = re.compile(r"^#{2,3} `rebrew ([^`]+)`\s*$", re.MULTILINE)
#: Option-table header row in a CLI.md command section.
_CLI_OPTION_TABLE_RE = re.compile(r"^\| Argument or option \|.*$", re.MULTILINE)
#: Long-option tokens inside a documented table cell.
_LONG_OPTION_RE = re.compile(r"--[a-z0-9-]+")
#: Entry Points table row: command, surface count, purpose (one pass, not per cmd).
_ENTRY_POINTS_ROW_RE = re.compile(
    r"\| \[`rebrew ([\w-]+)`\]\(#rebrew-[\w-]+\) \| (\d+) \| ([^|]+) \|"
)
#: Backticked dotted names on an ``Externals`` allowlist line.
_EXTERNALS_NAME_RE = re.compile(r"`([a-z_][a-z_0-9]*(?:\.[a-z_][a-z_0-9]*)?)`")
#: Draw.io cell values and the CLI route tokens they may carry.
_MXCELL_VALUE_RE = re.compile(r'<mxCell\b[^>]*\bvalue="([^"]*)"')
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_SEGMENT_SPLIT_RE = re.compile(r"\n+|(?<=[.:;])\s+")
_DIAGRAM_CLI_RE = re.compile(r"rebrew ([a-z][a-z0-9-]*(?: [a-z][a-z0-9-]*)*)")
_RULE_FILE_CLI_RE = re.compile(r"rebrew ([a-z][a-z0-9-]*)((?: [a-z][a-z0-9-]*){0,2})")
#: Makefile target definitions / ``make <target>`` / ``make help`` listings.
_MAKE_TARGET_DEF_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9_.-]*):", re.MULTILINE)
_MAKE_SIMPLE_DEF_RE = re.compile(r"^([a-z][a-z0-9-]*):", re.MULTILINE)
_MAKE_TARGET_REF_RE = re.compile(r"make ([a-z][a-z0-9-]*)")
_MAKE_HELP_LISTED_RE = re.compile(r"'\s+make ([a-z][a-z0-9-]*)")
_PHONY_BLOCK_RE = re.compile(r"(?s)^\.PHONY:(.*?)(?=\n\n)", re.MULTILINE)
#: Repo-relative path citations in rule files; ALL-CAPS runs mark placeholders.
_REPO_PATH_REF_RE = re.compile(r"`([\w./-]+\.(?:md|py|toml|json|cmake))`")
_PLACEHOLDER_CAPS_RE = re.compile(r"[A-Z]{2,}")
#: Local skill-reference pointer; scanned once per markdown file.
_SKILL_REF_RE = re.compile(r"`(references/[\w./-]+\.md)`")
#: Word chars for route-boundary checks without compiling per route.
_WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_WORD_OR_HYPHEN = _WORD_CHARS | frozenset("-")

#: Rule files loaded into an agent session on every visit: the repo's own
#: (including the one-line forwards other agents read instead of
#: ``AGENTS.md``), each subpackage's, and the template ``rebrew init`` renders
#: into a user project. The template is the one that drifts furthest from the
#: CLI, because nothing in this repo runs its command table.
RULE_FILES = (
    ROOT / "AGENTS.md",
    ROOT / "CLAUDE.md",
    ROOT / ".cursorrules",
    ROOT / ".github" / "copilot-instructions.md",
    PACKAGE_ROOT / "AGENTS.md.template",
    *sorted(PACKAGE_ROOT.glob("*/AGENTS.md")),
)

#: Docs a contributor follows from clean clone to merged change. Each
#: ``make <target>`` there is a command, so a renamed target fails before work
#: starts. The rest of ``docs/`` is prose, where "make a bridge" is no invocation.
CONTRIBUTOR_DOCS = (
    ROOT / "README.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / "docs" / "contributing" / "ADDING_A_COMMAND.md",
    ROOT / "docs" / "contributing" / "CI.md",
    ROOT / "docs" / "contributing" / "DEVELOPMENT.md",
)


#: Words that follow "make" in prose without naming a target.
@cache
def _repo_text(path: Path) -> str:
    """A repo file body; rule-file gates re-read the same trees across tests."""
    return path.read_text(encoding="utf-8")


_LINT_CODE_RE = re.compile(r'\b\w+\.(?:warning|error)\(\s*[^,]+,\s*"([EW]\d{3})"')
_LINT_DOC_CODE_RE = re.compile(r"^\| ([EW]\d{3}) \|", re.MULTILINE)
_PROSE_AFTER_MAKE = frozenset(
    {"a", "an", "each", "it", "sure", "target", "targets", "that", "the", "this"}
)

#: Number words ``docs/PERFORMANCE.md`` spells out instead of using a digit.
_NUMBER_WORDS = (
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
    "twenty",
)


def test_every_lint_code_documented() -> None:
    lint_dir = ROOT / "src" / "rebrew" / "lint"
    src = "\n".join(_repo_text(p) for p in sorted(lint_dir.glob("*.py")))
    codes = set(_LINT_CODE_RE.findall(src))
    assert codes, "no lint codes found — the regex may be stale"
    doc = _repo_text(ROOT / "docs" / "ANNOTATIONS.md")
    missing = sorted(c for c in codes if c not in doc)
    assert not missing, (
        f"lint code(s) {missing} emitted by lint.py but not documented in "
        "docs/ANNOTATIONS.md — add them to the linter reference tables"
    )
    documented = set(_LINT_DOC_CODE_RE.findall(doc))
    extra = sorted(documented - codes)
    assert not extra, (
        f"lint code(s) {extra} documented in docs/ANNOTATIONS.md but no longer "
        "emitted by lint.py — delete the rows or restore the checks"
    )
    errors = sum(1 for code in codes if code.startswith("E"))
    warnings = len(codes) - errors
    cli = _cli_md()
    assert f"{errors} E-codes, {warnings} W-codes" in cli, (
        "docs/CLI.md lint section should quote the emitted code counts: "
        f"{errors} E-codes, {warnings} W-codes"
    )


def test_every_builtin_component_has_valid_panel() -> None:
    """Every packaged component names a panel Rich can render under.

    A component with an unknown (or empty) panel would render outside every
    help panel, hiding the command; the panel is declared next to the tool so
    the two cannot drift the way a separate name-keyed table allowed.
    """
    assert BUILTIN_COMPONENTS, "no built-in components found — the manifest is empty"
    bad = sorted(c.name for c in BUILTIN_COMPONENTS if c.panel not in Panel.ALL)
    assert not bad, f"components with an invalid help panel: {bad}"


def test_every_cli_command_documented() -> None:
    names = {c.name for c in BUILTIN_COMPONENTS}
    assert names, "no CLI commands found — the manifest is empty"
    cli = _cli_md()
    missing = sorted(
        n for n in names if f"### `rebrew {n}`" not in cli and f"## `rebrew {n}`" not in cli
    )
    assert not missing, (
        f"CLI command(s) {missing} registered in the manifest but without a section in docs/CLI.md"
    )


def _cli_route_documented(reference: str, route: str) -> bool:
    """True when ``rebrew <route>`` appears as a whole token in ``reference``.

    Matches the former ``\\brebrew <route>(?![\\w-])`` scan without compiling a
    fresh regex for every runtime route.
    """

    needle = f"rebrew {route}"
    start = 0
    while True:
        index = reference.find(needle, start)
        if index < 0:
            return False
        before_ok = index == 0 or reference[index - 1] not in _WORD_CHARS
        end = index + len(needle)
        after_ok = end >= len(reference) or reference[end] not in _WORD_OR_HYPHEN
        if before_ok and after_ok:
            return True
        start = index + 1


def test_every_nested_cli_route_is_documented() -> None:
    """New domain operations cannot silently escape the reference's coverage."""
    from typer._click.core import Command
    from typer.core import TyperGroup

    from rebrew.app.main import app

    root = cached_command(app)
    assert isinstance(root, TyperGroup)
    builtin_names = {component.name for component in BUILTIN_COMPONENTS}
    pending: list[tuple[tuple[str, ...], Command]] = [
        ((name,), command) for name, command in root.commands.items() if name in builtin_names
    ]
    reference = _cli_md()
    missing: list[str] = []
    while pending:
        path, command = pending.pop()
        route = " ".join(path)
        if not _cli_route_documented(reference, route):
            missing.append(route)
        if isinstance(command, TyperGroup):
            for name, child in command.commands.items():
                pending.append(((*path, name), child))
    assert not missing, f"Runtime routes missing from docs/CLI.md: {sorted(missing)}"


def test_every_cli_option_documented() -> None:
    """Option tables name every argument and long option the command accepts."""
    from typer._click.core import Command
    from typer.core import TyperGroup

    from rebrew.app.main import app

    # Read-only walk: the cached copy suffices; a fresh get_command
    # rebuilds the whole umbrella tree for no mutation this test performs.
    root = cached_command(app)
    reference = _cli_md()
    headings = list(_CLI_HEADING_RE.finditer(reference))
    global_options = {"--help", "--version", "--verbose", "--quiet", "--no-color", "--no-input"}
    problems: list[str] = []
    arg_name_res: dict[str, re.Pattern[str]] = {}
    for index, heading in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(reference)
        section = reference[heading.end() : end]
        command: Command = root
        for token in heading.group(1).split():
            if not isinstance(command, TyperGroup) or token not in command.commands:
                break
            command = command.commands[token]
        else:
            actual: set[str] = set()
            for param in command.params:
                actual.update(getattr(param, "opts", ()))
                actual.update(getattr(param, "secondary_opts", ()))
            table = _CLI_OPTION_TABLE_RE.search(section)
            if table is None:
                missing = sorted(
                    flag for flag in actual if flag.startswith("--") and flag not in global_options
                )
                if missing:
                    problems.append(f"{heading.group(1)}: no option table for {missing}")
                continue
            table_end = section.find("\n\n", table.start())
            block = section[table.start() : table_end if table_end >= 0 else len(section)]
            documented: set[str] = set()
            documented_labels: list[str] = []
            for line in block.splitlines():
                first_cell = line.strip().strip("|").split("|", 1)[0].strip()
                if not first_cell.startswith("`"):
                    continue
                documented_labels.append(first_cell)
                documented.update(_LONG_OPTION_RE.findall(first_cell))
            missing = sorted(
                flag
                for flag in actual - documented
                if flag.startswith("--") and flag not in global_options
            )
            extra = sorted(documented - actual)
            labels = "\n".join(documented_labels)
            for param in command.params:
                name = getattr(param, "name", "")
                if name and not getattr(param, "opts", None):
                    pattern = arg_name_res.get(name)
                    if pattern is None:
                        pattern = re.compile(rf"\b{re.escape(name)}\b", re.IGNORECASE)
                        arg_name_res[name] = pattern
                    if not pattern.search(labels):
                        problems.append(f"{heading.group(1)}: argument {name} not documented")
            if missing or extra:
                problems.append(f"{heading.group(1)}: missing={missing}, unknown={extra}")
    assert not problems, "CLI option tables drifted:\n" + "\n".join(problems)


def test_cli_reference_counts_match_the_registered_tree() -> None:
    """The header counts are measured against the Typer tree, not remembered."""
    from typer._click.core import Command
    from typer.core import TyperGroup

    from rebrew.app.main import app

    root = cached_command(app)
    groups = leaves = 0

    def walk(command: object) -> None:
        nonlocal groups, leaves
        if isinstance(command, TyperGroup):
            groups += 1
            for child in command.commands.values():
                walk(child)
        elif isinstance(command, Command):
            leaves += 1

    walk(root)
    cli = " ".join(_cli_md().split())
    expected = (
        f"The CLI exposes {groups + leaves} surfaces: {leaves} leaf commands "
        f"and {groups} groups, including the root."
    )
    assert expected in cli, f"docs/CLI.md header should say: {expected}"
    # The Entry Points table counts each top-level command (group plus nested
    # operations); pin each to the tree so a new subcommand cannot leave the
    # table summing short of the header.
    reference = _cli_md()

    def surface_count(command: object) -> int:
        if isinstance(command, TyperGroup):
            return 1 + sum(surface_count(child) for child in command.commands.values())
        return 1

    rows = _ENTRY_POINTS_ROW_RE.findall(reference)
    documented = {name: int(count) for name, count, _purpose in rows}
    purposes = {name: purpose.strip() for name, _count, purpose in rows}
    assert isinstance(root, TyperGroup)
    actual = {name: surface_count(command) for name, command in root.commands.items()}
    assert documented == actual, (
        f"docs/CLI.md Entry Points counts drifted: documented={documented}, actual={actual}"
    )
    # The Purpose column quotes each top-level command's help first line.
    for name, command in root.commands.items():
        paragraph = (command.help or "").strip().split("\n\n", 1)[0].replace("\n", " ")
        assert purposes.get(name) == paragraph, (
            f"docs/CLI.md Entry Points purpose for {name!r} should quote its help: {paragraph!r}"
        )


#: Commands deliberately absent from agent skills: meta/niche tooling agents
#: never drive (PE resource compare, skill discovery, the clispec document, the
#: relumea backend worker). Every other command must be named in a SKILL.md or a
#: reference under agent-skills/ (e.g. workflow references/advanced-commands.md).
_SKILL_OUT_OF_SCOPE = {"resource", "skills", "schema", "ops"}


@cache
def _agent_skills_files() -> tuple[Path, ...]:
    """Bundled skill markdown paths; reference scans re-walk the same tree."""
    return tuple(sorted((ROOT / "src" / "rebrew" / "agent-skills").rglob("*.md")))


@cache
def _agent_skills_text() -> str:
    """All bundled skill markdown; reuses the one read for every name check."""
    return "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in _agent_skills_files())


def test_every_cli_command_covered_by_agent_skills() -> None:
    """Every workflow command appears in at least one bundled agent skill."""
    names = {c.name for c in BUILTIN_COMPONENTS}
    skills_text = _agent_skills_text()
    missing = sorted(n for n in names if n not in skills_text and n not in _SKILL_OUT_OF_SCOPE)
    assert not missing, (
        f"commands {missing} are not mentioned in any agent-skills markdown — "
        "add them to the relevant skill/reference or document the carve-out"
    )


def test_architecture_diagram_format_pointer_resolves() -> None:
    """The diagram's ``format: <doc>.md`` label must name a doc that exists.

    2.16.0 renamed ``docs/DB_FORMAT.md`` to ``docs/COVERAGE_DOCUMENT.md`` and
    the diagram kept the old name, so the one place a reader is told where the
    coverage-document format is written down pointed at a file the release
    deleted.  Only the format pointer is checked: the diagram also names docs
    in a sibling ``ai-decomp`` wiki, which no file here owns.
    """
    diagram = _architecture_drawio()
    missing = [
        name
        for name in re.findall(r"format: (\S+\.md)", diagram)
        if not (ROOT / "docs" / name).is_file()
    ]
    assert missing == [], f"architecture.drawio points at missing docs: {missing}"


def test_architecture_diagram_cli_routes_resolve() -> None:
    """Resolve diagram command paths before reading leaf arguments or prose."""
    import html

    from typer._click.core import Command
    from typer.core import TyperGroup

    from rebrew.app.main import app

    root = cached_command(app)
    diagram = _architecture_drawio()
    labels = _MXCELL_VALUE_RE.findall(diagram)
    segments: list[str] = []
    for label in labels:
        text = html.unescape(_HTML_TAG_RE.sub("\n", label))
        segments.extend(part.strip() for part in _SEGMENT_SPLIT_RE.split(text))
    unresolved: list[str] = []
    for segment in segments:
        match = _DIAGRAM_CLI_RE.match(segment)
        if match is None:
            continue
        command: Command = root
        for token in match.group(1).split():
            if not isinstance(command, TyperGroup):
                break
            child = command.commands.get(token)
            if child is None:
                unresolved.append(match.group(0))
                break
            command = child
    assert not unresolved, f"architecture diagram names unknown CLI routes: {unresolved}"


def test_performance_doc_command_counts_match_the_sweeps() -> None:
    """``docs/PERFORMANCE.md`` quotes the size of the two idempotency sweeps.

    Check the counts and named mutators against ``tools/check_idempotency.py``.
    The reference once listed 17 read-only commands and nine mutators and
    still named ``catalog`` after the sweep switched to the exporter then
    called ``build-db``.
    """
    script = _repo_text(ROOT / "tools" / "check_idempotency.py")
    tree = ast.parse(script)
    sweeps: dict[str, list[str]] = {}
    for node in tree.body:
        if not (
            isinstance(node, ast.Assign)
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in ("DEFAULT_COMMANDS", "WRITE_COMMANDS")
            and isinstance(node.value, (ast.List, ast.Tuple))
        ):
            continue
        sweeps[node.targets[0].id] = [str(ast.literal_eval(e)) for e in node.value.elts]
    prose = _repo_text(ROOT / "docs" / "PERFORMANCE.md")

    idempotency = prose.partition("## Idempotency\n")[2].split("\n## ", 1)[0]
    quoted = re.findall(r"\b(\d+|\w+) (?:mutating )?commands\b", idempotency)
    assert [int(n) if n.isdigit() else _NUMBER_WORDS.index(n) for n in quoted] == [
        len(sweeps["DEFAULT_COMMANDS"]),
        len(sweeps["WRITE_COMMANDS"]),
    ], (
        f"docs/PERFORMANCE.md quotes {quoted}, the sweeps hold {len(sweeps['DEFAULT_COMMANDS'])} and {len(sweeps['WRITE_COMMANDS'])}"
    )

    named = set(re.findall(r"`([a-z][a-z0-9-]+)", prose.partition("mutating commands")[2]))
    assert {cmd.split()[0] for cmd in sweeps["WRITE_COMMANDS"]} <= named, (
        "docs/PERFORMANCE.md does not name every WRITE_COMMANDS entry"
    )


def test_skill_local_reference_paths_exist() -> None:
    """Backticked ``references/*.md`` paths must resolve inside that skill tree.

    Progressive-disclosure splits are useless if SKILL.md points at a missing
    file (e.g. a trim that forgot to add the reference). Cross-skill pointers
    must not use a local ``references/…`` backtick — name the sibling skill.
    """
    skills_dir = ROOT / "src" / "rebrew" / "agent-skills"
    assert skills_dir.is_dir(), f"skills dir missing: {skills_dir}"
    # Group the cached file walk by skill dir; no per-skill rglob repeat.
    by_skill: dict[Path, list[Path]] = {}
    for path in _agent_skills_files():
        by_skill.setdefault(skills_dir / path.relative_to(skills_dir).parts[0], []).append(path)
    missing: list[str] = []
    checked = 0
    for skill_dir in sorted(by_skill):
        for md in by_skill[skill_dir]:
            text = _repo_text(md)
            for match in _SKILL_REF_RE.finditer(text):
                checked += 1
                rel = match.group(1)
                if not (skill_dir / rel).is_file():
                    missing.append(f"{md.relative_to(ROOT)} -> {rel}")
    assert checked > 0, "no local references/… pointers found — the walk or regex is broken"
    assert missing == [], "skill markdown points at missing local references:\n  " + "\n  ".join(
        missing
    )


def test_every_component_main_has_callback_decorator() -> None:
    """Built-in components expose an entry point or declare Typer commands."""
    from rebrew.app.main import cli_components

    components = cli_components()[0]
    # Non-vacuity: with no builtin components the loop (and its decorator
    # check) never ran, so a broken registry passed silently.
    assert any(c.origin == "builtin" for c in components), "no builtin components"
    for component in components:
        if component.origin != "builtin":
            continue
        mod_file = component.module.removeprefix("rebrew.").replace(".", "/")
        mod_path = ROOT / "src" / "rebrew" / f"{mod_file}.py"
        if not mod_path.is_file():
            mod_path = ROOT / "src" / "rebrew" / mod_file / "__init__.py"
        src = _repo_text(mod_path)
        # An explicit component attribute names a callable or Typer app.
        # The implicit form declares a callback or command in the module.
        if component.attr:
            import importlib

            import typer

            exported = getattr(importlib.import_module(component.module), component.attr)
            assert isinstance(exported, typer.Typer) or callable(exported)
            continue
        if "@app.callback" in src or "@app.command" in src:
            continue
        # A module re-exporting `app` from a submodule (status -> status.cli)
        # declares nothing itself; check the app it exports.
        import importlib

        app = getattr(importlib.import_module(component.module), "app", None)
        assert app is not None and (app.registered_callback or app.registered_commands), (
            f"{mod_file}.py wires no callback and no subcommands — "
            "direct module execution fails at runtime"
        )


def test_every_project_script_resolves() -> None:
    """Every ``[project.scripts]`` entry resolves to a live module attribute.

    This checks the single installed CLI; a missing
    module or attribute would leave an installed executable that cannot run.
    """
    import importlib

    toml = _repo_text(ROOT / "pyproject.toml")
    entries = re.findall(r'^(rebrew(?:-[\w-]+)?) = "rebrew\.([\w.]+):([\w]+)"$', toml, re.MULTILINE)
    assert entries, "no [project.scripts] entries found"
    for script, mod_path, attr in entries:
        mod = importlib.import_module(f"rebrew.{mod_path}")
        assert hasattr(mod, attr), (
            f"{script} points at rebrew.{mod_path}:{attr} "
            "which does not exist — update pyproject.toml"
        )


def test_every_component_module_resolves() -> None:
    """Every ``BUILTIN_COMPONENTS`` module imports and exposes its entry point.

    A single-command component must expose a ``main`` callback and a Typer
    ``app``; a group component must expose a Typer ``app`` for ``add_typer``.
    """
    import importlib

    # Non-vacuity: an emptied BUILTIN_COMPONENTS passed the loop without
    # importing a single component module.
    assert BUILTIN_COMPONENTS, "BUILTIN_COMPONENTS is empty"
    for component in BUILTIN_COMPONENTS:
        mod = importlib.import_module(component.module)
        if component.is_group:
            assert hasattr(mod, component.attr or "app"), (
                f"group component {component.name!r} module {component.module} has no app"
            )
        elif component.attr:
            assert callable(getattr(mod, component.attr, None))
        else:
            assert hasattr(mod, "main") and hasattr(mod, "app"), (
                f"component {component.name!r} module {component.module} has neither "
                "a main callback nor an app"
            )


def test_option_help_survives_rich_markup() -> None:
    """Literal ``[section]`` spans in ``help=`` must render in ``--help``.

    Rich treats ``[link]`` / ``[compiler]`` as markup tags and silently drops
    them from help text unless escaped as ``\\[…]``. Pin the build-layout
    options that previously vanished.
    """
    from typer.testing import CliRunner

    from rebrew.app.main import app

    result = CliRunner().invoke(app, ["build", "layout", "--help"])
    assert result.exit_code == 0, result.output
    assert "[link]" in result.stdout
    assert "standalone layout TOML" in result.stdout
    assert "rebrew-layout.toml" in result.stdout
    assert "[targets.<t>.layout]" not in result.stdout


#: Status values defined by the ADR convention in ``docs/adr/README.md``. A record
#: outside them has an unresolvable lifecycle state, worse than no record.
_ADR_STATUS = r"(?:Accepted|Amended by|Superseded by)"
_ADR_STATUS_LINE_RE = re.compile(rf"^- \*\*Status\*\*:.*{_ADR_STATUS}", re.MULTILINE)
_ADR_DATE_LINE_RE = re.compile(r"^- \*\*Date\*\*: *\d{4}-\d{2}", re.MULTILINE)
_ADR_HEADER_FIELD_RE = re.compile(r"^- \*\*([^*]+)\*\*:", re.MULTILINE)
_ADR_LINK_RE = re.compile(r"\((\d{3}-[\w-]+\.md)\)")
_ADR_INDEX_ROW_RE = re.compile(r"^\| (\d{3}) \|", re.MULTILINE)
_ADR_INDEX_CLAIM_RE = re.compile(r"\[(\d{3})\]\(")
_ADR_RECORD_RE = re.compile(r"\[ADR-(\d{3})\]\(")

_ADR_REQUIRED_SECTIONS = ("## Context", "## Decision", "## Consequences")


@cache
def _adr_files() -> tuple[Path, ...]:
    """ADR paths on disk; cached because several tests re-glob the same tree."""
    return tuple(sorted(p for p in (ROOT / "docs" / "adr").glob("[0-9]*.md")))


@cache
def _prd_files() -> tuple[Path, ...]:
    d = ROOT / "docs" / "prd"
    return tuple(sorted(p for p in d.glob("[0-9]*.md")))


@cache
def _rfc_files() -> tuple[Path, ...]:
    """RFC paths on disk; cached because several tests re-glob the same tree."""
    return tuple(sorted(p for p in (ROOT / "docs" / "rfc").glob("[0-9]*.md")))


@cache
def _adr_texts() -> dict[str, str]:
    """ADR bodies by filename; several ADR tests re-read every record."""
    return {p.name: p.read_text(encoding="utf-8") for p in _adr_files()}


@cache
def _prd_texts() -> dict[str, str]:
    """PRD bodies by filename; the listing/status check re-reads each once."""
    return {p.name: p.read_text(encoding="utf-8") for p in _prd_files()}


@cache
def _adr_index_text() -> str:
    return (ROOT / "docs" / "adr" / "README.md").read_text(encoding="utf-8")


@cache
def _prd_index_text() -> str:
    return (ROOT / "docs" / "prd" / "README.md").read_text(encoding="utf-8")


@cache
def _rfc_texts() -> dict[str, str]:
    """RFC bodies by filename; the listing/status check re-reads each once."""
    return {p.name: p.read_text(encoding="utf-8") for p in _rfc_files()}


@cache
def _rfc_index_text() -> str:
    return (ROOT / "docs" / "rfc" / "README.md").read_text(encoding="utf-8")


def _cli_md() -> str:
    """``docs/CLI.md``; half a dozen CLI hygiene tests share the process cache."""
    return cli_reference_text()


@cache
def _makefile_text() -> str:
    """Makefile body; phony/help/target checks each re-read it."""
    return (ROOT / "Makefile").read_text(encoding="utf-8")


@cache
def _architecture_drawio() -> str:
    return (ROOT / "docs" / "architecture.drawio").read_text(encoding="utf-8")


@cache
def _coverage_doc() -> str:
    """``COVERAGE_DOCUMENT.md`` body; cell-state gate reads it once."""
    return (ROOT / "docs" / "COVERAGE_DOCUMENT.md").read_text(encoding="utf-8")


def test_every_adr_has_lifecycle_fields() -> None:
    """Every ADR carries a Status from the convention and a dated header.

    An accepted record that is silently reversed by the code is worse than a
    missing one, because readers trust the status and build on it.
    """
    texts = _adr_texts()
    assert texts, "no ADR files found — the glob may be stale"
    bad: list[str] = []
    for name, text in texts.items():
        if not _ADR_STATUS_LINE_RE.search(text):
            bad.append(f"{name}: no Status ({_ADR_STATUS})")
        if not _ADR_DATE_LINE_RE.search(text):
            bad.append(f"{name}: no `YYYY-MM` Date line")
        missing = [s for s in _ADR_REQUIRED_SECTIONS if s not in text]
        if missing:
            bad.append(f"{name}: missing section(s) {missing}")
    assert not bad, "ADR lifecycle/structure problems:\n  " + "\n  ".join(bad)


def test_every_adr_header_is_exactly_status_and_date() -> None:
    """The preamble before ``## Context`` is the title plus Status and Date.

    The convention in ``docs/adr/README.md`` names those two fields, and every
    amendment explanation belongs inside the Status line.  A parallel field
    (``- **Amended by (detail)**:``) is how a record ends up with two status
    blocks that disagree, because only one of them is the convention's.
    """
    bad: list[str] = []
    for name, text in _adr_texts().items():
        preamble = text.split("## Context", 1)[0]
        fields = _ADR_HEADER_FIELD_RE.findall(preamble)
        if fields != ["Status", "Date"]:
            bad.append(f"{name}: header fields {fields} (expected ['Status', 'Date'])")
    assert not bad, "ADR header drift from the convention:\n  " + "\n  ".join(bad)


def test_adr_index_lists_every_record() -> None:
    """The ADR index carries a row for each record in the directory, and back.

    An index that lags the directory is how a superseded record stays
    readable as current.
    """
    index = _adr_index_text()
    on_disk = {name[:3] for name in _adr_texts()}
    listed = set(_ADR_INDEX_ROW_RE.findall(index))
    missing = sorted(on_disk - listed)
    stale = sorted(listed - on_disk)
    assert not missing and not stale, (
        f"docs/adr/README.md index drift — records on disk but unlisted: {missing}; "
        f"rows with no file: {stale}"
    )


def test_adr_cross_references_resolve() -> None:
    """Every ``NNN-short-title.md`` link in an ADR or its index names a real record."""
    targets = set(_adr_texts())
    dangling: list[str] = []
    for name, text in (*_adr_texts().items(), ("README.md", _adr_index_text())):
        for link in _ADR_LINK_RE.findall(text):
            if link not in targets:
                dangling.append(f"{name} -> {link}")
    assert not dangling, "ADR links to a record that does not exist:\n  " + "\n  ".join(dangling)


def test_adr_lifecycle_links_are_bidirectional() -> None:
    """Amends/Amended-by (and the supersede pair) agree on both records.

    A record that claims an amender the amender never names back — or
    vice versa — sends a reader of one record to a story the other
    record does not tell. The index row and the record must agree too.
    """

    def status_block(text: str) -> str:
        block: list[str] = []
        for line in text.splitlines()[1:]:
            if line.startswith("- **Date**"):
                break
            block.append(line)
        return " ".join(block)

    def linked(block: str, verb: str) -> set[str]:
        # Only the first entry in a comma list carries the verb; later
        # entries are bare links in the same sentence.
        start = block.find(verb)
        if start < 0:
            return set()
        tail = block[start + len(verb) :]
        end = tail.find(". ")
        return set(_ADR_RECORD_RE.findall(tail[:end] if end >= 0 else tail))

    status = {name[:3]: status_block(text) for name, text in _adr_texts().items()}
    bad: list[str] = []
    for num, block in status.items():
        for other in linked(block, "Amended by"):
            if num not in linked(status.get(other, ""), "Amends"):
                bad.append(f"ADR-{num} amended by ADR-{other}, ADR-{other} lacks Amends")
        for other in linked(block, "Amends"):
            if num not in linked(status.get(other, ""), "Amended by"):
                bad.append(f"ADR-{num} amends ADR-{other}, ADR-{other} lacks Amended by")
        for other in linked(block, "Superseded by"):
            if num not in linked(status.get(other, ""), "Supersedes"):
                bad.append(f"ADR-{num} superseded by ADR-{other}, no Supersedes back")
        for other in linked(block, "Supersedes"):
            if num not in linked(status.get(other, ""), "Superseded by"):
                bad.append(f"ADR-{num} supersedes ADR-{other}, no Superseded by back")
    index = _adr_index_text()
    for line in index.splitlines():
        row = _ADR_INDEX_ROW_RE.match(line)
        if row is None:
            continue
        num = row.group(1)
        claimed = set(_ADR_INDEX_CLAIM_RE.findall(line))
        actual = linked(status.get(num, ""), "Amended by") | linked(
            status.get(num, ""), "Superseded by"
        )
        if claimed != actual:
            bad.append(f"index ADR-{num}: lists {sorted(claimed)}, status says {sorted(actual)}")
    assert not bad, "ADR lifecycle link asymmetry:\n  " + "\n  ".join(bad)


def test_adr_dead_command_names_are_gone() -> None:
    """ADR-028 renames must not reappear as current commands.

    ADR-001/007/009/025 still quoted `match --flag-sweep-only`,
    `match --flag-sweep-toolchains`, `rebrew similar`, and
    `rebrew analyze` as if runnable long after the umbrella split;
    `rebrew cross-import`/`lib-match` survive only inside rename notes.
    """
    dead = (
        "match --flag-sweep-only",
        "match --flag-sweep-toolchains",
        "rebrew similar",
        "rebrew analyze",
        "rebrew imports",
        "rebrew flirt",
        "rebrew crt-match",
    )
    bad: list[str] = []
    for name, text in _adr_texts().items():
        for token in dead:
            if f"`{token}`" in text:
                bad.append(f"{name}: dead command `{token}`")
        for line in text.splitlines():
            for token in ("rebrew cross-import", "rebrew lib-match"):
                if f"`{token}`" in line and not any(
                    word in line for word in ("became", "renamed", "was", "landed as")
                ):
                    bad.append(f"{name}: `{token}` outside a rename note")
    assert not bad, "ADR dead command names:\n  " + "\n  ".join(bad)


def test_every_prd_is_listed_and_carries_status() -> None:
    """Each PRD is in the directory index and declares Status, Date, Owner.

    The PRDs are the record of what ships; a PRD missing from the index or
    missing a status is a requirement set nobody can date or trust.
    """
    texts = _prd_texts()
    assert texts, "no PRD files found — the glob may be stale"
    index = _prd_index_text()
    unlisted = [name for name in texts if name not in index]
    assert not unlisted, f"PRD(s) absent from docs/prd/README.md: {unlisted}"
    bad = [
        f"{name}: missing {line}"
        for name, text in texts.items()
        for line in ("- **Status**:", "- **Date**:", "- **Owner**:")
        if line not in text
    ]
    assert not bad, "PRD header problems:\n  " + "\n  ".join(bad)


def test_every_rfc_is_listed_and_carries_status() -> None:
    """Each RFC is in the directory index and declares Status and Date.

    An RFC left undecided (or decided with no ADR) is worse than no RFC,
    because readers cannot tell a live proposal from a settled decision.
    """
    texts = _rfc_texts()
    assert texts, "no RFC files found — the glob may be stale"
    index = _rfc_index_text()
    unlisted = [name for name in texts if name not in index]
    assert not unlisted, f"RFC(s) absent from docs/rfc/README.md: {unlisted}"
    stale = [
        num
        for num in re.findall(r"^\| (\d{3}) \|", index, re.MULTILINE)
        if not any(name.startswith(num + "-") for name in texts)
    ]
    assert not stale, f"RFC index rows with no file: {stale}"
    bad = [
        f"{name}: missing {line}"
        for name, text in texts.items()
        for line in ("- **Status**:", "- **Date**:")
        if line not in text
    ]
    assert not bad, "RFC header problems:\n  " + "\n  ".join(bad)


@cache
def _external_allowlist(pkg: Path) -> set[str] | None:
    """The ``rebrew.*`` modules a package's ``AGENTS.md`` permits, or None.

    An entry may name a whole package (``utils``) or a single submodule
    (``binsync.export``); a submodule entry grants that module and nothing
    beneath its siblings. Every backticked name on the line counts as allowed,
    so trailing prose keeps its backticks off.
    """
    doc = pkg / "AGENTS.md"
    if not doc.is_file():
        return None
    match = _EXTERNALS_RE.search(doc.read_text(encoding="utf-8"))
    if match is None:
        return None
    return set(_EXTERNALS_NAME_RE.findall(match.group(1)))


@cache
def _import_statements(path: Path) -> tuple[ast.Import | ast.ImportFrom, ...]:
    """The import statements of one module, at any nesting depth, parsed once per process."""
    text = package_py_text(path)
    if "import" not in text:
        return ()
    tree = ast.parse(text)
    return tuple(n for n in iter_statements(tree) if isinstance(n, ast.Import | ast.ImportFrom))


@cache
def _package_py_files() -> tuple[Path, ...]:
    """Packaged ``*.py`` paths under ``src/rebrew``; import gates re-walk once."""
    return package_py_files(PACKAGE_ROOT)


@cache
def _files_by_top_package() -> dict[str, tuple[Path, ...]]:
    """Packaged ``*.py`` grouped by top package; grouping once beats rescans."""
    grouped: dict[str, list[Path]] = {}
    for path in _package_py_files():
        grouped.setdefault(path.relative_to(PACKAGE_ROOT).parts[0], []).append(path)
    return {name: tuple(paths) for name, paths in grouped.items()}


@cache
def _file_imported_modules(path: Path) -> frozenset[str]:
    """``rebrew.*`` modules one file imports, at any call depth."""
    found: set[str] = set()
    for node in _import_statements(path):
        if isinstance(node, ast.ImportFrom):
            if node.module == "rebrew":
                # `from rebrew import utils` names rebrew.utils; a dunder
                # (`__version__`) is a root-package attribute, not a module.
                found.update(f"rebrew.{a.name}" for a in node.names if not a.name.startswith("__"))
            elif node.module and node.module.startswith("rebrew."):
                found.add(node.module)
        elif isinstance(node, ast.Import):
            found.update(a.name for a in node.names if a.name.startswith("rebrew."))
    return frozenset(found)


@cache
def _imported_modules(pkg_name: str) -> frozenset[str]:
    """Every ``rebrew.*`` module imported under the named top package.

    A deferred import is still a dependency: ``catalog`` may pull in
    ``binary_loader`` inside a function, and the allowlist says so.
    """
    found: set[str] = set()
    for path in _files_by_top_package().get(pkg_name, ()):
        found.update(_file_imported_modules(path))
    return frozenset(found)


def test_package_imports_stay_inside_their_allowlist() -> None:
    """Each package imports only what its ``AGENTS.md`` ``Externals`` line lists.

    The allowlist is the dependency direction between the subpackages: a leaf
    like ``workspace`` may reach for ``errors`` and ``utils`` and nothing else,
    which is what keeps a lower layer from importing an application one. Left
    unenforced the line is documentation in name only, and the first convenient
    import widens it silently.
    """
    violations: list[str] = []
    gated: list[str] = []
    packages = sorted(p for p in PACKAGE_ROOT.iterdir() if (p / "__init__.py").is_file())
    for pkg in packages:
        allowlist = _external_allowlist(pkg)
        if allowlist is None:
            continue
        gated.append(pkg.name)
        modules = sorted(_imported_modules(pkg.name))
        prefix = pkg.name + "."
        for module in modules:
            target = module.removeprefix("rebrew.")
            if target == pkg.name or target.startswith(prefix):
                continue
            if not any(target == a or target.startswith(a + ".") for a in allowlist):
                violations.append(f"{pkg.name}: {target}")

    assert gated, "no package declares an Externals allowlist — the regex may be stale"
    assert not violations, (
        "import outside the package's declared Externals allowlist "
        "(add the dependency to its AGENTS.md, or drop the import):\n  " + "\n  ".join(violations)
    )


#: The one family the underscore rule exempts, so its modules may reach into
#: each other's privates.  The root rule scopes that exemption to the family
#: itself: the module above it does not inherit it.
_PRIVATE_IMPORT_EXEMPT = "rebrew.matcher.mutations"


def test_no_module_imports_another_modules_private_name() -> None:
    """No module reaches into a sibling's ``_name``; the exemption is narrow.

    An underscore marks a name its own module may change or drop, so a caller
    built on it couples to an implementation detail with no public interface
    to migrate through.  ``rebrew/matcher/mutator.py`` held three such edges
    into ``mutations/``; the accessors those three needed are public now.

    Walked across the whole package rather than per package, so a new
    subpackage is covered the day it lands.
    """
    violations: list[str] = []
    scanned = 0
    for path in _package_py_files():
        module = "rebrew." + ".".join(path.relative_to(PACKAGE_ROOT).with_suffix("").parts)
        if module == "rebrew.__init__":
            continue
        scanned += 1
        if module.startswith(_PRIVATE_IMPORT_EXEMPT):
            continue
        for node in _import_statements(path):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.module.startswith("rebrew")
            ):
                for alias in node.names:
                    if alias.name.startswith("_") and not alias.name.startswith("__"):
                        violations.append(
                            f"{path.relative_to(ROOT)}:{node.lineno} -> {node.module}.{alias.name}"
                        )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    tail = alias.name.rsplit(".", 1)[-1]
                    if alias.name.startswith("rebrew.") and tail.startswith("_"):
                        violations.append(f"{path.relative_to(ROOT)}:{node.lineno} -> {alias.name}")

    assert scanned > 100, f"scanned only {scanned} modules — the walk is broken"
    assert not violations, (
        "module-private name imported across a module boundary "
        "(promote it to a public name and list it in the owning module's __all__):\n  "
        + "\n  ".join(violations)
    )


@cache
def _defined_make_targets() -> frozenset[str]:
    """Targets the Makefile defines; two doc gates re-scan the same 316KB body."""
    return frozenset(_MAKE_TARGET_DEF_RE.findall(_makefile_text()))


@cache
def _simple_make_targets() -> frozenset[str]:
    """Lowercase targets; .PHONY and help gates re-scan the same Makefile."""
    return frozenset(_MAKE_SIMPLE_DEF_RE.findall(_makefile_text()))


@cache
def _help_listed_targets() -> frozenset[str]:
    """Targets ``make help`` lists; scanned once beside the simple-def set above."""
    return frozenset(_MAKE_HELP_LISTED_RE.findall(_makefile_text()))


def _unknown_make_targets(docs: tuple[Path, ...]) -> tuple[list[str], int]:
    """Make targets ``docs`` name that the Makefile does not define, and how
    many target references were seen (so a stale regex cannot pass silently)."""
    defined = _defined_make_targets()
    unknown: list[str] = []
    named = 0
    for doc in docs:
        where = doc.relative_to(ROOT)
        for target in _MAKE_TARGET_REF_RE.findall(_repo_text(doc)):
            if target in _PROSE_AFTER_MAKE:
                continue
            named += 1
            if target not in defined:
                unknown.append(f"{where}: make {target}")
    return unknown, named


def test_rule_files_name_real_make_targets() -> None:
    """Every ``make <target>`` an ``AGENTS.md`` names is defined in the Makefile.

    The rule files are loaded into every session, so a target that was renamed
    or dropped sends the next agent to a command that fails before any work
    starts. ``T=`` and ``FLAGS=`` arguments are not part of the target name.
    """
    unknown, named = _unknown_make_targets(RULE_FILES)

    assert named, f"no make target found in {len(RULE_FILES)} rule files; the regex is stale"
    assert not unknown, (
        "rule file names a make target the Makefile does not define "
        "(rename the target or the reference):\n  " + "\n  ".join(unknown)
    )


def test_contributor_docs_name_real_make_targets() -> None:
    """Every ``make <target>`` the contributor path names is a real target.

    The same drift the rule-file check above covers, on the files a human
    follows from a clean clone: the command a renamed target leaves behind is
    the first one a new contributor runs, so it fails before any work starts.
    """
    unknown, named = _unknown_make_targets(CONTRIBUTOR_DOCS)

    assert named, f"no make target found in {len(CONTRIBUTOR_DOCS)} docs; the regex is stale"
    assert not unknown, (
        "contributor doc names a make target the Makefile does not define "
        "(rename the target or the reference):\n  " + "\n  ".join(unknown)
    )


def test_every_makefile_target_is_phony() -> None:
    """Every target the Makefile defines is listed in ``.PHONY``.

    A target left out of ``.PHONY`` runs only while no file or directory of
    that name sits in the repo root; the moment one appears, make treats the
    file as up to date and the target silently stops doing its job.  The
    ``ensure-*`` / ``warn-*`` preflights are the worst case: they are named
    only from another target's prerequisites, so the skipped check is a
    missing-prerequisite message that never prints.  ``layering-check`` sat
    outside the list for exactly this long.
    """
    makefile = _makefile_text()
    block = _PHONY_BLOCK_RE.search(makefile)
    assert block is not None, "no .PHONY declaration in the Makefile"
    declared = set(block.group(1).replace("\\", " ").split())
    defined = set(_simple_make_targets())
    defined.discard("phony")

    missing = sorted(defined - declared)
    stale = sorted(declared - defined)
    assert not missing and not stale, (
        f"targets missing from .PHONY: {missing}; .PHONY names no target: {stale}"
    )


#: Targets that are prerequisites of other targets, not entry points a
#: contributor runs; ``ensure-*`` / ``warn-*`` preflights are exempt by prefix.
_MAKE_HELP_INTERNAL = frozenset({"help", "require-dist"})


def test_every_contributor_target_is_in_make_help() -> None:
    """``make help`` is the one target list CONTRIBUTING and README defer to.

    Check that every contributor target appears in that list.
    """
    defined = _simple_make_targets()
    listed = _help_listed_targets()
    public = {
        name
        for name in defined
        if name not in _MAKE_HELP_INTERNAL and not name.startswith(("ensure-", "warn-", "phony"))
    }
    missing = sorted(public - listed)
    assert not missing, f"targets missing from make help: {missing}"


#: Repo-relative file references a rule file may cite. Only trees this repo
#: owns are checked: ``rebrew-project.toml`` and friends are files of a user's
#: workspace, not of this package.
_PATH_PREFIXES = ("docs/", "tests/", "tools/", "src/")


def test_rule_files_cite_real_repo_paths() -> None:
    """Every repo-relative file a rule file cites exists.

    A moved or renamed doc is cited by every future session and resolves to
    nothing. Globs and placeholders (``tests/test_mutator*.py``,
    ``docs/adr/NNN-short-title.md``, ``src/<target>/function_structure.json``)
    name a pattern, not a file, and are exempt.
    """
    missing: list[str] = []
    cited = 0
    for doc in RULE_FILES:
        where = doc.relative_to(ROOT)
        text = _repo_text(doc)
        for ref in _REPO_PATH_REF_RE.findall(text):
            placeholder = any(c in ref for c in "*{}<>") or _PLACEHOLDER_CAPS_RE.search(ref)
            if not ref.startswith(_PATH_PREFIXES) or placeholder:
                continue
            cited += 1
            if not (ROOT / ref).exists():
                missing.append(f"{where}: {ref}")

    assert cited, "no repo path found in the rule files; the regex is stale"
    assert not missing, "rule file cites a path that does not exist:\n  " + "\n  ".join(missing)


def test_rule_files_name_real_cli_commands() -> None:
    """Every ``rebrew <command>`` a rule file names is registered.

    Rule files are where an agent learns the CLI, so a command renamed or
    dropped here sends it to a failing invocation. A second word is checked
    against that command's subcommands. Bare ``rebrew <word>`` prose (outside
    backticks) is checked the same way: an agent cannot tell prose from a
    command there either, so rule-file prose must say "Rebrew" (capitalised)
    when it means the product, never "rebrew <word>".
    """
    import typer

    from rebrew.app.main import app

    groups = {
        g.name: g.typer_instance for g in app.registered_groups if g.name and g.typer_instance
    }
    top = {c.name for c in app.registered_commands if c.name} | set(groups)

    def subs_of(group: typer.Typer) -> set[str]:
        subs = {c.name for c in group.registered_commands if c.name}
        subs |= {g.name for g in group.registered_groups if g.name}
        # A callback-declared subcommand reports no name; its function
        # name is the command word.
        subs |= {
            vars(c.callback).get("__name__", getattr(c.callback, "__name__", "")).replace("_", "-")
            for c in group.registered_commands
            if c.callback is not None
        }
        return subs

    sub_groups = {
        name: {
            g.name: g.typer_instance for g in group.registered_groups if g.name and g.typer_instance
        }
        for name, group in groups.items()
    }
    # Subcommand sets are fixed for the test; build once instead of
    # rescanning every registered command per ``rebrew ...`` match.
    subs_by_group = {name: subs_of(group) for name, group in groups.items()}
    subs_by_nested: dict[tuple[str, str], set[str]] = {
        (name, sub_name): subs_of(nested)
        for name, nested_groups in sub_groups.items()
        for sub_name, nested in nested_groups.items()
    }
    unknown: list[str] = []
    named = 0
    for doc in RULE_FILES:
        where = doc.relative_to(ROOT)
        text = _repo_text(doc)
        # Backticked and bare prose alike: ``rebrew`` + up to two words.
        for match in _RULE_FILE_CLI_RE.finditer(text):
            cmd = match.group(1)
            words = match.group(2).split()
            named += 1
            if cmd not in top:
                unknown.append(f"{where}: rebrew {cmd}")
            elif words and cmd in groups:
                if words[0] not in subs_by_group[cmd]:
                    unknown.append(f"{where}: rebrew {cmd} {words[0]}")
                elif (
                    len(words) > 1
                    and (cmd, words[0]) in subs_by_nested
                    and words[1] not in subs_by_nested[(cmd, words[0])]
                ):
                    unknown.append(f"{where}: rebrew {cmd} {words[0]} {words[1]}")

    assert named, f"no rebrew command found in {len(RULE_FILES)} rule files; the regex is stale"
    assert not unknown, (
        "rule file names a command the CLI does not register "
        "(rename the command or the reference):\n  " + "\n  ".join(unknown)
    )


class TestStatusReferenceLines:
    """``status_style.STATUS_SUMMARIES`` condenses ``docs/MATCH_TYPES.md``.

    The report's "What the states mean" disclosure ships the one-liners, so a
    status added to the vocabulary without a line there, or a line for a
    status the vocabulary dropped, is a reference that is wrong in one of the
    two places.  Pin the overlap: the human-classification statuses have their
    own section in the reference, the machine verdicts are named in the
    classification table above it.
    """

    _SECTION_RE = re.compile(r"^## (?P<title>\S+)$", re.MULTILINE)

    def test_every_summary_status_is_documented(self) -> None:
        from rebrew.status_style import STATUS_SUMMARIES

        doc = _repo_text(ROOT / "docs" / "MATCH_TYPES.md")
        sections = {m["title"] for m in self._SECTION_RE.finditer(doc)}
        # A parser matching no section would let the loop below pass on the
        # backtick fallback alone; pin the section shape it must find.
        assert {"EXACT", "RELOC", "PROVEN"} <= sections, sections
        for status in STATUS_SUMMARIES:
            assert status in sections or f"`{status}`" in doc, (
                f"{status} has a report reference line but no entry in MATCH_TYPES.md"
            )


class TestArchitectureLists:
    """Arch enumerations name every ``ARCH_PRESETS`` key.

    The Thumb presets (``arm32-thumb``, ``thumb``) shipped without updating
    the prose lists, which kept naming fourteen arches. Pin each list to
    the preset keys so the next preset cannot drift silently.
    """

    def test_documented_arch_lists_name_every_preset(self) -> None:
        from rebrew.config.constants import ARCH_PRESETS

        config = _repo_text(ROOT / "docs" / "CONFIG.md")
        cli = _repo_text(ROOT / "docs" / "CLI.md")
        for name in ARCH_PRESETS:
            assert f"`{name}`" in config, f"CONFIG.md arch lists omit {name}"
            assert name in cli, f"CLI.md arch lists omit {name}"
        example = _repo_text(ROOT / "docs/examples/rebrew-project.toml.example")
        template = _repo_text(ROOT / "src" / "rebrew" / "init_profiles.py")
        for name in ARCH_PRESETS:
            assert f'"{name}"' in example, f"example arch list omits {name}"
            assert name in template, f"init template arch list omits {name}"


class TestCellStateMarks:
    """``docs/COVERAGE_DOCUMENT.md`` names the marks the surfaces actually paint.

    The table once described a colour per cell state (Silver, Purple, Orange)
    that no renderer had: only a function STATUS is painted, from
    ``status_style.STATUS_HEX``.  Pin the hexes so the doc cannot drift back.
    """

    _TABLE_RE = re.compile(r"^\| `(?P<state>\w+)` .*?\| (?P<mark>[^|]+) \|$", re.MULTILINE)

    def test_documented_marks_are_the_status_marks(self) -> None:
        from rebrew.status_style import STATUS_HEX

        doc = _coverage_doc()
        # The cell-state table only: the schema tables above it share its shape.
        table = doc[doc.index("#### Cell states") : doc.index("`other_count` is a catch-all")]
        rows = {m["state"]: m["mark"] for m in self._TABLE_RE.finditer(table)}
        assert "exact" in rows, "the cell-state table no longer parses"
        for state, status in (
            ("exact", "EXACT"),
            ("reloc", "RELOC"),
            ("near_matching", "NEAR_MATCHING"),
            ("proven", "PROVEN"),
            ("size_mismatch", "SIZE_MISMATCH"),
            ("stub", "STUB"),
            ("skip", "SKIP"),
            ("unknown", "UNKNOWN"),
            ("compile_error", "COMPILE_ERROR"),
            ("extract_error", "EXTRACT_ERROR"),
            ("missing_size", "MISSING_SIZE"),
            ("missing_file", "MISSING_FILE"),
            ("invalid_va", "INVALID_VA"),
        ):
            assert f"`{STATUS_HEX[status]}`" in rows[state], (state, rows[state])
        for state in (
            "none",
            "verified",
            "padding",
            "data",
            "thunk",
            "drift",
            "displaced",
            "unchecked",
        ):
            assert "count only" in rows[state], (state, rows[state])
