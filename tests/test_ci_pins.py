"""CI pin contract — workflow pins stay aligned with Makefile / uv.lock.

The uv / Python / resembl pins live once, as the input defaults of the local
composite action ``.github/actions/uv-env``; the Makefile mirrors them for the
contributor path. Duplicating the pins in each workflow previously let
resembl v1.0.0 and v2.0.0 coexist and let CI's uv 0.12.2 diverge from the local
pin. These tests reject workflow redeclarations. Third-party actions use
commit SHAs so retargeting a tag cannot change CI.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import tomllib
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from tools import require_extras

ROOT = Path(__file__).resolve().parents[1]
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"
SYNC_YML = ROOT / ".github" / "workflows" / "toolchain-sync.yml"
UV_ENV_ACTION = ROOT / ".github" / "actions" / "uv-env" / "action.yml"
UV_ENV_USES = "./.github/actions/uv-env"
DEPENDABOT_YML = ROOT / ".github" / "dependabot.yml"
PRE_COMMIT_YML = ROOT / ".pre-commit-config.yaml"
MAKEFILE = ROOT / "Makefile"
UV_LOCK = ROOT / "uv.lock"

_ENV_RE = re.compile(r'(?m)^\s*(?P<key>[A-Z][A-Z0-9_]+):\s*"(?P<val>[^"]+)"\s*$')
_USES_RE = re.compile(r"(?m)^\s+uses:\s+(?P<uses>\S+)\s*(?:#.*)?$")
_SHA_REF_RE = re.compile(r"^[0-9a-f]{40}$")
_RESEMBL_TAG_RE = re.compile(r"v\d+\.\d+\.\d+")
#: Command-separator / CI job-block splits applied once per line/body.
_SEGMENTS_RE = re.compile(r"[;&|]")
_JOB_BLOCKS_RE = re.compile(r"\n(?=  [a-z][a-z-]*:\n)")
#: Per-line env/assignment shapes in the timed-compile scan (``_offenders``).
_ENV_CFLAGS_RE = re.compile(r"\benv\b[^|;&]*?\b(?:CFLAGS|CXXFLAGS|CPPFLAGS)\s*=")
_MAKE_NINJA_CFLAGS_RE = re.compile(
    r"\b(?:ninja|samu|nmake|jom)\b[^|;&]*\b(?:CFLAGS|CXXFLAGS|CPPFLAGS)\s*="
)
#: Makefile target-line shapes; the deps map derives once for many checks.
_MAKE_TARGET_LINE_RE = re.compile(r"(?m)^(?P<name>[A-Za-z][A-Za-z0-9_.-]*):(?P<deps>[^\n]*)$")
_TARGET_VAR_ASSIGN_RE = re.compile(r"\s*[A-Za-z_][A-Za-z0-9_]*\s*[:+]?=")
_WRAPPED_FIGURE_RE = re.compile(r"(?:perf\s+(?:stat|record)|hyperfine)\b")
_PROFILER_FIGURE_RE = re.compile(
    r"(?:py[-_]spy|memray|scalene|line_profiler|pyinstrument|viztracer|valgrind|austin|samply|perf\s+(?:stat|record)|hyperfine)\b"
)
_PROFILER_CMD_RE = re.compile(
    r"(?:py[-_]spy|memray|scalene|line_profiler|pyinstrument|viztracer|valgrind|austin|samply|coverage\s+run)\b"
)
_XARGS_RE = re.compile(r"\bxargs\b")
#: Recipe / workflow shapes scanned once per target or line, not recompiled.
_MAKEFILE_TARGET_RE = re.compile(
    r"(?m)^(?P<name>[A-Za-z][A-Za-z0-9_.-]*):(?P<deps>[^\n]*)\n(?P<recipe>(?:[ \t].*\n|\n)*)"
)
_UV_IN_RECIPE_RE = re.compile(r"(?m)(?:^[ \t]*|[;&|(`]\s*|\$\(\s*)uv\s")
_RUN_PIPE_RE = re.compile(r"^\s*run: \|$")
_ENV_UNSET_FLAG_RE = re.compile(r"-u ([A-Z_]+)")
_ENV_NAME_TOKEN_RE = re.compile(r"[A-Z_]{2,}")
#: Hot helpers walk every recipe line; compile once, not per line.
_PYTHONOPTIMIZE_ASSIGN_RE = re.compile(r"PYTHONOPTIMIZE\s*=\s*")
_SHELL_TOKEN_SPLIT_RE = re.compile(r"[\s\x27\x22;|&]")
_CMAKE_WORD_RE = re.compile(r"\bcmake\b")
#: Ambient CFLAGS-family mode carriers: a split ``CFLAGS=-O0`` (or
#: ``export``/``env``/``make CFLAGS=...``) above a timed bare
#: ``ninja``/``cmake --build`` priced that wrong-mode tree as shipped
#: Release while only the cmake ``-D`` flags posture was tracked.
_C_FLAGS_ENV_RE = re.compile(r"\b(CFLAGS|CXXFLAGS|CPPFLAGS)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s;&|]*)")
_C_ASSIGN_CMD_RE = re.compile(
    r"^(?:(?:time|nice|command|sudo|env|export|make)\s+(?:-\S+\s+)*)*"
    r"(?:[\w.]+\s*=\s*\S*\s+)*(?:CFLAGS|CXXFLAGS|CPPFLAGS)\s*="
)
_MAKE_CFLAG_RE = re.compile(
    r"\bmake\s+(?:-\S+\s+)*?(?:CFLAGS|CXXFLAGS|CPPFLAGS)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s;&|]*)"
)
_MESON_WORD_RE = re.compile(r"\bmeson\b")
_MESON_BUILDTYPE_RE = re.compile(r"--buildtype(?:=|\s+)['\"]?([A-Za-z]+)")

#: Profiling-recipe gate shapes: shared by the surface scan and its probe
#: tests so neither recompiles, and the probe cannot drift from the gate.
_PROFILING_OPTIMIZED_RECIPE_RE = re.compile(
    r"(?:python3?(?:\.\d+)*|uv\s+run\b[^|;&]*?\bpython3?(?:\.\d+)*)\s+-\S*O\S*"
    r"\s+(?:-m\s+(?:cProfile|py_spy|memray|scalene|line_profiler|pyinstrument|viztracer|profile)"
    r"|.*(?:bench_|cProfile|py[-_]spy|memray|scalene|line_profiler|pyinstrument|viztracer|valgrind|slipcover|coverage\s+run|\.venv/bin/rebrew|--benchmark))"
    r"|PYTHONOPTIMIZE\s*=\s*[12]\s+(?:uv\s+run\b[^|;&]*?\b)?(?:python3?(?:\.\d+)*|py[-_]spy|memray|scalene|line_profiler|pyinstrument|viztracer|valgrind|coverage)\s+"
    r".*(?:cProfile|bench_|py[-_]spy|memray|scalene|line_profiler|pyinstrument|viztracer|valgrind|slipcover|coverage\s+run|\.venv/bin/rebrew|--benchmark)"
)
_PROFILING_TIMED_RE = re.compile(
    # A bare ``perf stat``/``record`` or ``hyperfine`` invocation fragment
    # naming no timed command still prescribes the tool: copied with its
    # flags it inherits an ambient ``PYTHONOPTIMIZE=1`` with no bench
    # refusal in between, so the fragment line itself must pin standard.
    r"\bperf\s+(?:stat|record)\b|\bhyperfine\b(?!\s+\d)"
    r"|perf\s+(?:stat|record)\b[^`]*?"
    r"(?:--\s*|(?<=\s)(?:-\S+\s+)*?(?:taskset\s+(?:-\S+\s+)*\S+\s+)?"
    r"(?:\S*/(?:python3?(?:\.\d+)*|pytest|rebrew)\b|rebrew\b|python3?(?:\.\d+)*\b|uv\b))"
    r"|`?perf\s+(?:stat|record)\b[^\n]*?\bon\s+`?rebrew\b"
    r"|`?perf\s+(?:stat|record)\s+-[A-Za-z]*r\s+\d+`?[^\n]*,\s*same\s+host:"
    r"|\bhyperfine\b[^`]*?(?:rebrew|python|pytest)"
    r"|-m\s+(?:cProfile|py_spy|memray|scalene|line_profiler|pyinstrument|viztracer|profile)\b"
    r"|\bperf\s+(?:bench|trace|kmem|sched|lock)\b[^`\n]*?(?:rebrew|python)"
    r"|\b(?:py[-_]spy|viztracer|memray|scalene|line_profiler|pyinstrument|valgrind|austin|samply)\b[^`\n]*?(?:rebrew|python)"
    r"|\b(?:python3?(?:\.\d+)*\s+-m\s+pytest|uv\s+run\b[^|;&]*?\bpython3?(?:\.\d+)*\s+-m\s+pytest|pytest)\b[^`\n]*?--benchmark(?:-only)?\b"
    r"|-m\s+slipcover\b"
    r"|-m\s+coverage\s+run\b|\bcoverage\s+run\b[^`\n]*?(?:rebrew|python|pytest|-m\b)"
    r"|(?:^|[`;(]|[*+\-|]\s*|\$\()\s*(?:(?:[\w]+=(?:\"[^\"]*\"|'[^']*'|\S+)\s+)*)"
    r"(?:(?:command|nice)\s+(?![-]\S+\s+)(?:(?:[\w]+=(?:\"[^\"]*\"|'[^']*'|\S+)\s+)*)"
    r"|env\s+(?:(?:-\S+|[\w.=]+)\s+)*?(?:(?:[\w]+=(?:\"[^\"]*\"|'[^']*'|\S+)\s+)*))?"
    # GNU time options with a separate argument (``-o FILE``, ``-f FMT``)
    # bridge to the operand like flag-only options do; ``-oFILE`` and
    # ``--output=FILE`` already match as one ``-\S+`` token.
    r"(?:(?<![\w.-])time\s+(?:-p\s+)?|(?:\S*/)?(?<![\w.-])time\s+(?:(?:-\S+\s+|-[of]\s+\S+\s+)*?)?)"
    r"(?:(?:\S*/)?(?<![\w.-])time\s+(?:(?:-\S+\s+|-[of]\s+\S+\s+)*?)?)?"
    r"(?:timeout\s+(?:(?:-\S+(?:\s+\S+)?\s+)*?)?\S+\s+)?"
    # Env assignments between ``time`` and its operand
    # (``time PYTHONOPTIMIZE=1 python …``) price the timed command
    # optimized; the pre-``time`` assignment chain above never saw
    # them, so the bare timed form read clean while its
    # ``PYTHONOPTIMIZE=1 time …`` twin failed.
    r"(?:[\w]+=(?:\"[^\"]*\"|'[^']*'|\S+)\s+)*"
    r"(?:(?:\S*/)?(?:python3?(?:\.\d+)*|pytest|rebrew)\b"
    r"|(?:uv\s+run\b|env\b|taskset\b|nice\b|command\b)[^|;&]*?"
    r"\b(?:python3?(?:\.\d+)*|pytest|rebrew)\b)"
    r"|\b(?:python3?(?:\.\d+)*\s+-m\s+timeit|uv\s+run\b[^|;&]*?\bpython3?(?:\.\d+)*\s+-m\s+timeit)\b"
    r"|\btimeit\b[^`\n]*?(?:rebrew|python)"
)
_PROFILING_STANDARD_PIN_RE = re.compile(
    r"env\s+(?:(?:-\S+|[\w.=]+)\s+)*?(?:-u\s+PYTHONOPTIMIZE\b|--ignore-environment\b|-\S*i\S*(?:\s|$)|-(?:\s|$))"
)
_PROFILING_TIMED_HINT_RE = re.compile(
    r"perf|hyperfine|cProfile|py[-_]spy|viztracer|memray|scalene|line_profiler"
    r"|pyinstrument|valgrind|benchmark|slipcover|coverage|(?<![\w.-])time(?![\w.-])|profile"
)
_PROFILING_EXPORT_RE = re.compile(r"^\s*export\b")
_SET_ALLEXPORT_RE = re.compile(r"\bset\s+(?:-[A-Za-z]*a[A-Za-z]*\b|-o\s+allexport\b)")
_SET_NOALLEXPORT_RE = re.compile(r"\bset\s+(?:\+[A-Za-z]*a[A-Za-z]*\b|\+o\s+allexport\b)")
#: ``uv run``/``export``/``sync``/``lock`` without a frozen/no-project pin.
_UV_RESOLVING_RE = re.compile(
    r"(?:^\s*(?:[A-Z_]+=\S*\s+)*|run:\s*|[;&|]\s*)"
    r"uv\s+(?:(?:run|export)\b(?!\s+--(?:frozen|no-project)\b)|(?:sync|lock)\b)"
)

# Files whose prose tells a contributor which sibling resembl tag to clone.
_RESEMBL_TAG_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "docs/contributing/CI.md",
    "docs/contributing/DEVELOPMENT.md",
)
# The tag can sit a few lines below the line naming resembl, since the prose
# wraps mid-sentence ("a sibling `resembl` checkout at" / "`../resembl` (tag
# `v3.1.0`, matching CI ...)").
_RESEMBL_TAG_CONTEXT_LINES = 3


@cache
def _makefile_text() -> str:
    """Makefile body; dozens of pin checks re-read the same file."""
    return MAKEFILE.read_text(encoding="utf-8")


@cache
def _ci_yml_text() -> str:
    return CI_YML.read_text(encoding="utf-8")


@cache
def _sync_yml_text() -> str:
    return SYNC_YML.read_text(encoding="utf-8")


@cache
def _uv_env_action_text() -> str:
    return UV_ENV_ACTION.read_text(encoding="utf-8")


@cache
def _uv_env_action() -> Any:
    """Parsed uv-env composite action; pin checks re-parse the same document."""
    import yaml

    return yaml.safe_load(_uv_env_action_text())


@cache
def _ci_yml() -> Any:
    """Parsed ``ci.yml``; pin checks re-load the same workflow document."""
    import yaml

    return yaml.safe_load(_ci_yml_text())


@cache
def _sync_yml() -> Any:
    """Parsed toolchain-sync workflow; shared with the ci.yml document cache."""
    import yaml

    return yaml.safe_load(_sync_yml_text())


@cache
def _pre_commit_config_text() -> str:
    """``.pre-commit-config.yaml`` body; hook gates re-read the same file."""
    return PRE_COMMIT_YML.read_text(encoding="utf-8")


@cache
def _pre_commit_config() -> Any:
    """Parsed pre-commit config; hook-id gates re-parse the same document."""
    import yaml

    return yaml.safe_load(_pre_commit_config_text())


@cache
def _parsed_yaml_text(text: str) -> Any:
    """Parsed YAML for one static body; parametrized gates re-parse the same file."""
    import yaml

    return yaml.safe_load(text)


def _workflow_yaml(path: Path) -> Any:
    """Parsed workflow/action YAML; CI and sync reuse the module-level caches."""
    if path == CI_YML:
        return _ci_yml()
    if path == SYNC_YML:
        return _sync_yml()
    if path == UV_ENV_ACTION:
        return _uv_env_action()
    return _parsed_yaml_text(_repo_text(path))


@cache
def _uv_lock_text() -> str:
    """``uv.lock`` body; pin checks re-parse the same lock file."""
    return UV_LOCK.read_text(encoding="utf-8")


@cache
def _pyproject_text() -> str:
    return (ROOT / "pyproject.toml").read_text(encoding="utf-8")


@cache
def _pyproject() -> Any:
    """Parsed ``pyproject.toml``; pin checks re-parse the same manifest."""
    import tomllib

    return tomllib.loads(_pyproject_text())


@cache
def _python_version_text() -> str:
    return (ROOT / ".python-version").read_text(encoding="utf-8")


@cache
def _ci_uv_sync_text() -> str:
    return (ROOT / "tools" / "ci_uv_sync.sh").read_text(encoding="utf-8")


@cache
def _ci_apt_install_text() -> str:
    return (ROOT / "tools" / "ci_apt_install.sh").read_text(encoding="utf-8")


@cache
def _coverage_shards_text() -> str:
    return (ROOT / "tools" / "coverage_shards.py").read_text(encoding="utf-8")


@cache
def _static_repo_text(resolved: str) -> str:
    """UTF-8 body of a repo-root file; multi-surface gates re-read the same trees."""
    return Path(resolved).read_text(encoding="utf-8")


@cache
def _root_resolved() -> Path:
    return ROOT.resolve()


def _repo_text(path: Path) -> str:
    """Read *path*, caching when it lives under the repository root.

    Probe files under ``tmp_path`` stay uncached so each write is visible.
    Known pin sites reuse the dedicated readers so one load serves every check.
    """
    if path == MAKEFILE:
        return _makefile_text()
    if path == CI_YML:
        return _ci_yml_text()
    if path == SYNC_YML:
        return _sync_yml_text()
    if path == UV_ENV_ACTION:
        return _uv_env_action_text()
    if path == UV_LOCK:
        return _uv_lock_text()
    if path == PRE_COMMIT_YML:
        return _pre_commit_config_text()
    if path == ROOT / "pyproject.toml":
        return _pyproject_text()
    if path == ROOT / ".python-version":
        return _python_version_text()
    if path == ROOT / "tools" / "ci_uv_sync.sh":
        return _ci_uv_sync_text()
    if path == ROOT / "tools" / "ci_apt_install.sh":
        return _ci_apt_install_text()
    if path == ROOT / "tools" / "coverage_shards.py":
        return _coverage_shards_text()
    # ROOT is already resolve()d at import (Path(__file__).resolve()), so a
    # path under it needs no second resolve() syscall; only the fallthrough
    # (tmp_path probes, usually with symlinks) resolves.
    try:
        path.relative_to(ROOT)
    except ValueError:
        resolved = path.resolve()
        try:
            resolved.relative_to(_root_resolved())
        except ValueError:
            return path.read_text(encoding="utf-8")
        return _static_repo_text(str(resolved))
    return _static_repo_text(str(path))


@cache
def _docs_md_files() -> tuple[Path, ...]:
    """``docs/**/*.md``; profiling and figure gates re-walk the same tree."""
    return tuple(sorted((ROOT / "docs").rglob("*.md")))


@cache
def _agent_skills_md_files() -> tuple[Path, ...]:
    """Packaged skill markdown; two mode gates scan the same surfaces."""
    return tuple(sorted((ROOT / "src/rebrew/agent-skills").rglob("*.md")))


@cache
def _package_agents_md_files() -> tuple[Path, ...]:
    """Per-package instruction markdown under ``src/rebrew`` (``AGENTS.md`` files).

    These files ship no recipes today, but they are the instruction surface
    a contributor edits next: a timed/profile recipe copied into one would
    escape both mode gates whole while the root ``AGENTS.md`` is pinned,
    like the promo/root-doc gap before it. Globbed, not hand-named.
    """
    return tuple(sorted((ROOT / "src/rebrew").rglob("AGENTS.md")))


@cache
def _github_workflow_files() -> tuple[Path, ...]:
    return tuple(sorted((ROOT / ".github" / "workflows").glob("*.y*ml")))


@cache
def _github_action_files() -> tuple[Path, ...]:
    return tuple(sorted((ROOT / ".github" / "actions").glob("*/action.y*ml")))


@cache
def _github_other_files() -> tuple[Path, ...]:
    """``.github/`` recipes outside workflows/actions (dependabot, copilot).

    Dependabot carries no ``run:`` today, but its files sit beside the
    workflows and a future recipe-shaped line there would escape
    both mode gates whole without this glob, like a new workflow once
    did.
    """
    base = ROOT / ".github"
    return tuple(
        sorted(
            p
            for p in base.rglob("*")
            if p.is_file()
            and not p.is_relative_to(base / "workflows")
            and not p.is_relative_to(base / "actions")
        )
    )


@cache
def _shipped_c_names() -> frozenset[str]:
    """Shipped ``*.c`` basenames; C gates re-walk the same one-file tree."""
    return frozenset(p.name for p in (ROOT / "src").rglob("*.c"))


@cache
def _tools_sh_files() -> tuple[Path, ...]:
    return tuple(sorted((ROOT / "tools").glob("*.sh")))


@cache
def _tools_py_files() -> tuple[Path, ...]:
    return tuple(sorted((ROOT / "tools").glob("*.py")))


@cache
def _tools_ci_sh_files() -> tuple[Path, ...]:
    return tuple(sorted((ROOT / "tools").glob("ci_*.sh")))


@cache
def _promo_sh_files() -> tuple[Path, ...]:
    """Tracked shell scripts outside ``tools/`` the shell gates cover:
    ``promo/*.sh|bash`` and ``tests/*.sh|bash`` (recursive, like the
    shell-syntax hook). ``promo/encode.sh`` encodes shipped promo
    media; a timed/profile recipe there takes a figure over shipped
    artefacts with no bench-runner refusal in between, and a new
    tests/ helper must not prescribe an optimized-mode figure
    unscanned, so both mode gates glob these like ``tools/``."""
    return tuple(
        sorted(
            [
                *(ROOT / "promo").rglob("*.sh"),
                *(ROOT / "promo").rglob("*.bash"),
                *(ROOT / "tests").rglob("*.sh"),
                *(ROOT / "tests").rglob("*.bash"),
            ]
        )
    )


@cache
def _makefile_target_deps() -> dict[str, set[str]]:
    """First-rule deps for every Makefile target; pin checks reuse the map."""
    deps: dict[str, set[str]] = {}
    for match in _MAKE_TARGET_LINE_RE.finditer(_makefile_text()):
        # A target-specific variable assignment (`all: VAR := 1`) names no
        # prerequisites; skipping it keeps the real rule below authoritative
        # instead of shadowing it with the assignment's tokens.
        if _TARGET_VAR_ASSIGN_RE.match(match.group("deps")):
            continue
        deps.setdefault(match.group("name"), set(match.group("deps").split()))
    return deps


def _makefile_prereqs(target: str) -> set[str]:
    """Prerequisites of a Makefile target (order-independent, no recipe lines)."""
    deps = _makefile_target_deps().get(target)
    assert deps is not None, f"no {target} target in the Makefile"
    return deps


# Prereqs that transitively reach ensure-uv.  setup/build/sbom/add-dep pin
# the uv version as well, so they route through warn-uv-version instead.
_UV_PREFLIGHTS = {"ensure-uv", "warn-uv-version", "ensure-resembl", "warn-resembl"}


def _pythonoptimize_mode(line: str) -> str | None:
    """Mode a PYTHONOPTIMIZE assignment on *line* selects, CPython rules.

    The interpreter reads the value with atoi: leading C whitespace
    and one optional sign are skipped, then digits are consumed; the
    flag is set (sys.flags.optimize nonzero) unless the value is empty
    or consists solely of that prefix plus zeros with no trailing
    character. Verified under the pinned interpreter: 00/+0/" 0" = 0,
    yes/false/0junk/0.5/0x0/1/2/-1/"0 " = 1 (2 for 2). A shell
    VAR= cmd assigns empty (standard). Returns "standard" /
    "optimized" for the last assignment on the line (shell applies
    left to right), else None. The old =[1-9] / =0 shapes read every
    non-numeric spelling as standard, so an ambient PYTHONOPTIMIZE=yes
    timed shipped code optimized unseen.
    """
    mode: str | None = None
    for match in _PYTHONOPTIMIZE_ASSIGN_RE.finditer(line):
        end = line.index("=", match.start()) + 1
        if end < len(line) and line[end] in " \t":
            mode = "standard"  # VAR= cmd: empty value
            continue
        tail = line[match.end() :]
        if tail[:1] in (chr(34), chr(39)):
            close = tail.find(tail[0], 1)
            value = tail[1:] if close < 0 else tail[1:close]
        else:
            value = _SHELL_TOKEN_SPLIT_RE.split(tail, maxsplit=1)[0]
        text = value.lstrip(" \t\n\v\f\r")
        if text[:1] in ("+", "-"):
            text = text[1:]
        standard = value == "" or (
            text.isdigit() and set(text) == {"0"} and value[-1:] not in " \t\n\v\f\r"
        )
        mode = "standard" if standard else "optimized"
    return mode


def _cmake_bool_last(line: str, name: str) -> bool | None:
    """True/False for the last ``-D<name>[:TYPE]=<v>`` on *line*, else None.

    CMake booleans accept ``1/ON/YES/TRUE/Y`` (case-insensitive) as
    true and ``0/OFF/NO/FALSE/N/IGNORE/NOTFOUND``/``*-NOTFOUND`` as
    false; any other value is true unless it ends in ``-NOTFOUND``.
    The ``(ON|OFF)``-only shape read ``=on``/``=true``/typed
    ``:BOOL=ON`` as absent, so a timed configure enabling debug info
    priced an unshipped build unseen.
    """
    values = _cmake_define_values_re(name).findall(line)
    if not values:
        return None
    value = values[-1].strip("'\"").upper()
    if value in {"0", "OFF", "NO", "FALSE", "N", "IGNORE", "NOTFOUND"}:
        return False
    return not value.endswith("-NOTFOUND")


@cache
def _cmake_define_values_re(name: str) -> re.Pattern[str]:
    """``-D<name>`` value finder; cached so surface scans do not recompile."""
    return re.compile(r"-D\s*" + re.escape(name) + r"(?::[A-Za-z_]+)?\s*=\s*['\"]?([^\s'\"]+)")


@cache
def _shell_assign_value_re(name: str) -> re.Pattern[str]:
    """``NAME=digits`` finder; retry-policy gates re-scan the same two names."""
    return re.compile(rf"(?m)^{re.escape(name)}=(\d+)$")


@cache
def _makefile_uv_targets() -> set[str]:
    """Targets whose recipe actually executes ``uv``, read from the Makefile.

    Derived from the recipes rather than a hand-listed set of names: the
    hand-listed version went stale, and `release-check` and `sdist-check` ran
    uv with no preflight at all, so a host without uv read their failure as a
    bug in the target instead of a missing toolchain. Cached: collection and
    several tests re-scan the same Makefile.
    """
    # `help` prints "uv sync" and "uv $(UV_VERSION)" inside quoted prose and
    # never runs either; nothing else in the file has uv inside a string.
    skipped = {"help"}
    text = _makefile_text()
    found: set[str] = set()
    for match in _MAKEFILE_TARGET_RE.finditer(text):
        name = match.group("name")
        if name in skipped or ".PHONY" in match.group("deps"):
            continue
        if _UV_IN_RECIPE_RE.search(match.group("recipe")):
            found.add(name)
    return found


@cache
def _workflow_env(path: Path) -> dict[str, str]:
    """Top-level workflow ``env:`` map; pin checks re-parse the same workflows."""
    if path == CI_YML:
        text = _ci_yml_text()
    elif path == SYNC_YML:
        text = _sync_yml_text()
    else:
        text = path.read_text(encoding="utf-8")
    # Only the top-level workflow ``env:`` block (before ``jobs:``).
    head = text.split("\njobs:", 1)[0]
    return {m.group("key"): m.group("val") for m in _ENV_RE.finditer(head)}


@cache
def _uv_env_defaults() -> dict[str, str]:
    """Input-name -> default for the shared composite action (the pin site)."""
    action = _uv_env_action()
    return {name: spec["default"] for name, spec in action["inputs"].items()}


@cache
def _makefile_resembl_ref() -> str:
    text = _makefile_text()
    m = re.search(r"(?m)^RESEMBL_REF\s*=\s*(\S+)\s*$", text)
    assert m is not None, "RESEMBL_REF missing from Makefile"
    return m.group(1)


@cache
def _makefile_uv_version() -> str:
    text = _makefile_text()
    m = re.search(r"(?m)^UV_VERSION\s*=\s*(\S+)\s*$", text)
    assert m is not None, "UV_VERSION missing from Makefile"
    return m.group(1)


@cache
def _makefile_resembl_sha() -> str:
    text = _makefile_text()
    m = re.search(r"(?m)^RESEMBL_SHA\s*=\s*(\S+)\s*$", text)
    assert m is not None, "RESEMBL_SHA missing from Makefile"
    return m.group(1)


@cache
def _lock_resembl_version() -> str:
    text = _uv_lock_text()
    m = re.search(
        r'(?m)^name = "resembl"\nversion = "([^"]+)"\nsource = \{ directory = "\.\./resembl" \}',
        text,
    )
    assert m is not None, "resembl path dep missing from uv.lock"
    return m.group(1)


class TestCiPins:
    def test_nul_bearing_fixtures_are_pinned_binary_in_gitattributes(self) -> None:
        """A NUL-bearing fixture must not rely on the ``text=auto`` sniff.

        Git sniffs text vs binary from the first 8000 bytes; a CRLF checkout
        (``core.autocrlf=true`` on Windows) expands bare LF bytes in any file
        it reads as text, corrupting byte-exact seeds. Three committed
        fixtures carry NULs plus LFs (the .eh_frame section dump, the
        qualified-name NUL Pascal seed, the garbage-YAML seed) and were
        pinned ``binary`` individually. This scan keeps the next such
        fixture from regressing to sniff-only coverage: every tracked file
        with a NUL in its first 8000 bytes must match a ``binary`` pattern.
        """
        attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
        patterns = [
            line.split()[0]
            for line in attributes.splitlines()
            if line.strip() and not line.lstrip().startswith("#") and " binary" in line
        ]
        assert patterns, ".gitattributes must pin binary fixtures explicitly"
        tracked = subprocess.run(
            ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.split("\0")
        unpinned: list[str] = []
        for rel in tracked:
            if not rel:
                continue
            path = ROOT / rel
            try:
                head = path.read_bytes()[:8000]
            except OSError:
                continue
            if b"\x00" not in head:
                continue
            name = Path(rel).name
            covered = any(
                Path(rel).match(pattern) or name == pattern or rel.endswith("/" + pattern)
                for pattern in patterns
            )
            # Directory patterns (``tests/fixtures/http_body/*``) match via
            # Path.match above; extension patterns (``*.exe``) via name.
            if not covered:
                unpinned.append(rel)
        assert unpinned == [], (
            f"NUL-bearing tracked files not pinned binary in .gitattributes: {unpinned}"
        )

    def test_uv_version_pinned_once(self) -> None:
        """One pin site (the composite action), mirrored by the Makefile."""
        assert _uv_env_defaults()["uv-version"] == _makefile_uv_version()
        # pyproject `[tool.uv] required-version` is the enforcement for bare
        # `uv sync`/`uv run` outside `make` (which only warns via warn-uv-version
        # on setup/build/sbom/add-dep); it must name the same exact version.

        uv_cfg = _pyproject()["tool"]["uv"]
        assert uv_cfg["required-version"] == f"=={_makefile_uv_version()}"
        for path in (CI_YML, SYNC_YML):
            assert "UV_VERSION" not in _workflow_env(path), (
                f"{path.name}: uv is pinned in {UV_ENV_ACTION.name}; a workflow copy drifts"
            )

    def test_ruff_per_file_ignores_name_existing_files(self) -> None:
        """A waiver for a deleted file is dead text that reads as a live exception."""

        ruff = _pyproject()["tool"]["ruff"]
        # Literal keys need one stat, not a tree glob each; only glob
        # patterns (e.g. ``tests/**``) fall through to ROOT.glob.

        def _exists(key: str) -> bool:
            return any(ROOT.glob(key)) if any(c in key for c in "*?[") else (ROOT / key).is_file()

        stale = [key for key in ruff["lint"]["per-file-ignores"] if not _exists(key)]
        assert stale == []

    def test_readme_names_the_exact_uv_release(self) -> None:
        """README must not send a clean clone to the floating latest installer.

        The Quick Start said "Install uv" via the latest-installer docs;
        following it installs whatever uv is current, which `warn-uv-version`
        then rejects, so the documented bootstrap failed on first `make setup`.
        The README names the exact release the Makefile pin enforces.
        """
        readme = _repo_text(ROOT / "README.md")
        assert "docs.astral.sh/uv/getting-started/installation" not in readme
        assert f"releases/tag/{_makefile_uv_version()}" in readme

    def test_threat_model_names_the_exact_uv_required_version(self) -> None:
        """Threat-model CI row must name the live `[tool.uv] required-version`.

        The row once claimed ``>=0.11,<0.12`` after the pin moved to an exact
        ``==UV_VERSION`` match with the Makefile and uv-env action.  A stale
        range reads as a second source of truth and tells operators the wrong
        uv is accepted.  Keep the documented pin identical to pyproject.toml.
        """
        threat = _repo_text(ROOT / "docs" / "THREAT_MODEL.md")
        pin = f'required-version = "=={_makefile_uv_version()}"'
        assert pin in threat
        assert 'required-version = ">=0.11,<0.12"' not in threat

    def test_threat_model_drill_writes_no_receipt(self) -> None:
        """Threat-model backup row must not claim the drill mints a receipt.

        `verify_backup_bundle` is read-only: only a successful `backup`
        publish mints `.rebrew/backup-receipt.json`. The row once said a
        passed drill "credits the enclosing live tree with a fresh
        backup receipt", which would forge doctor's fresh-backup
        evidence for a store changed since the bundle.
        """
        threat = _repo_text(ROOT / "docs" / "THREAT_MODEL.md")
        assert "credits the enclosing live tree with a fresh backup receipt" not in threat
        assert "A passed restore drill writes no receipt" in threat

    def test_makefile_pins_rustup_selection_for_every_recipe(self) -> None:
        """Ambient RUSTUP_TOOLCHAIN must not reach `make check` hook children.

        `tools/ci_uv_sync.sh` pins the channel for `make setup`'s sync, but
        `make check` runs `pre-commit run` directly: an exported
        RUSTUP_TOOLCHAIN=1.83.0 outranked rust-toolchain.toml there, and
        rustup auto-installed a missing channel mid-gate. The Makefile
        export pins the selection beside the RUSTFLAGS pin it already owns.
        """
        text = _makefile_text()
        assert "export RUSTUP_TOOLCHAIN := $(RUST_VERSION)" in text
        assert "export RUSTUP_AUTO_INSTALL := 0" in text

    def test_makefile_pins_zero_ar_date_for_every_recipe(self) -> None:
        """``make build`` / ``sdist-check`` must pin Darwin ``ar`` dates too.

        ``tools/ci_uv_sync.sh`` and the C gates already set ``ZERO_AR_DATE=1``,
        but ``uv build`` under ``make build`` / ``sdist-check`` inherited the
        caller's value (or none): on Darwin, ``ar`` then stamped member mtimes
        from the wall clock under one uv cache key while buildinfo recorded
        only the sync helper's pin. Export it beside ``UV_NO_CONFIG`` /
        ``RUSTFLAGS`` so every recipe shell carries the same clock posture,
        and record it in ``dist/rebrew.buildinfo``. The same export block
        forces ``CCACHE_DISABLE`` / ``SCCACHE_DISABLE`` so a cache wrapper
        on ``PATH`` cannot serve hits; those pins stay out of the scrub
        lists (like ``UV_NO_CONFIG``) so ``env -u`` cannot drop them.
        """
        text = _makefile_text()
        assert "export ZERO_AR_DATE := 1" in text
        assert "export CCACHE_DISABLE := 1" in text
        assert "export SCCACHE_DISABLE := 1" in text
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        assert 'echo "ZERO_AR_DATE=1"' in build
        helper = _ci_uv_sync_text()
        assert "export ZERO_AR_DATE=1" in helper
        assert "export CCACHE_DISABLE=1 SCCACHE_DISABLE=1" in helper

    def test_makefile_pins_python_repro_env_for_every_recipe(self) -> None:
        """Every recipe shell must pin hash seed, bytecode, and user-site.

        Artifact recipes already pass ``PYTHONHASHSEED=0`` /
        ``PYTHONDONTWRITEBYTECODE=1`` / ``PYTHONNOUSERSITE=1`` caller-side,
        but a forgotten gate (``c-compile-cost`` once did) inherited the
        caller's values while buildinfo claimed the pins. Export them
        beside ``ZERO_AR_DATE`` so every recipe carries the same posture;
        TZ/LC_ALL stay per-recipe because ``build-repro`` varies them.
        """
        text = _makefile_text()
        assert "export PYTHONHASHSEED := 0" in text
        assert "export PYTHONDONTWRITEBYTECODE := 1" in text
        assert "export PYTHONNOUSERSITE := 1" in text
        # Recursive make under a varied TZ/locale must not be cancelled
        # by a Make-level export (comments may mention the idea).
        assert not any(
            line.startswith(("export TZ ", "export LC_ALL ")) for line in text.splitlines()
        )
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        assert 'echo "PYTHONHASHSEED=0"' in build
        assert 'echo "PYTHONDONTWRITEBYTECODE=1"' in build
        assert 'echo "PYTHONNOUSERSITE=1"' in build

    def test_uv_cache_key_covers_the_rust_pin(self) -> None:
        """``python-flirt`` compiles from its sdist with cargo during sync.

        setup-uv's cache key covers uv.lock/pyproject.toml but not the Rust
        toolchain, so bumping RUST_VERSION (tools/ci_install_rust.sh,
        rust-toolchain.toml, Makefile) would restore the previous flirt
        build from cache under the new pin. The composite action folds the
        pin files into ``cache-suffix``, the only free-form key input
        setup-uv reads (it ignores unknown inputs with a warning); the
        suffix split between dependency sets must survive.
        """

        steps = _uv_env_action()["runs"]["steps"]
        step = next(s for s in steps if str(s.get("uses", "")).startswith("astral-sh/setup-uv@"))
        with_ = step["with"]
        assert "cache-credential-key" not in with_
        credential = with_["cache-suffix"]
        assert credential.startswith("${{ inputs.cache-suffix }}-")
        assert "tools/ci_install_rust.sh" in credential
        # The flirt cargo link shells out to cc; its payload pin (gcc-13)
        # lives only in ci_apt_install.sh, so a bump there must miss too.
        assert "tools/ci_apt_install.sh" in credential
        assert "build-constraints.txt" in credential
        assert "rust-toolchain.toml" in credential
        # Makefile carries the third RUST_VERSION pin site (see the
        # rust-pin alignment test); a bump there alone must miss too.
        assert "'Makefile'" in credential
        # Interpreter and uv binaries are inputs too: a .python-version
        # bump or uv-version bump must miss the source-built cache.
        assert "inputs.python-version" in credential
        assert "inputs.uv-version" in credential
        assert ".python-version" in credential
        # The resembl path dependency builds from the sibling checkout uv
        # syncs; its pin lives only in this action's inputs (mirrored by the
        # Makefile, aligned in test_resembl_ref_aligned), invisible to
        # setup-uv's key. A ref/sha bump must miss too, or the old build is
        # restored under the new pin.
        assert "inputs.resembl-ref" in credential
        assert "inputs.resembl-sha" in credential

    def test_python_version_pinned_once(self) -> None:
        """`.python-version` is the pin site; the composite action mirrors it.

        uv-version has this guard; python-version did not, so the action's
        default could drift from .python-version (and the Makefile's
        PYTHON_PIN, read from the same file) with every gate green.

        The pre-commit hooks spell `--python <pin>` eight times (YAML has
        no variable to share), so a `.python-version` bump that missed
        them ran local `make check` on the old interpreter while CI
        built and tested on the new one — green locally, red after push.
        """
        pin = _python_version_text().strip()
        assert _uv_env_defaults()["python-version"] == pin
        # Pre-commit entries carry the pin literally (eight sites), running
        # gate tools outside the Makefile's PYTHON_PIN. Bumping only
        # .python-version left them on the old patch: the interpreter drift
        # the uv-env guard stops, unnoticed.
        hooks = _pre_commit_config_text()
        spelled = re.findall(r"--python (\S+)", hooks)
        assert spelled, "pre-commit hooks lost their --python pin"
        assert set(spelled) == {pin}, (
            f".pre-commit-config.yaml pins --python {sorted(set(spelled))}, "
            f".python-version pins {pin}"
        )
        pins = re.findall(r"--managed-python\s+--python\s+(\S+)", hooks)
        assert pins, "no managed-python pins scanned in .pre-commit-config.yaml"
        assert set(pins) == {pin}, (
            f".pre-commit-config.yaml pins {sorted(set(pins))}, .python-version is {pin}"
        )
        # toolchain-sync.yml reads the pin from .python-version at run time
        # (as tools/ci_uv_sync.sh does); a literal would drift silently on a
        # bump, so forbid it and require the read-back.
        sync = _sync_yml_text()
        assert 'python_pin="$(cat .python-version)"' in sync
        assert "3.15" not in sync, "toolchain-sync.yml spells a Python literal"

    def test_resembl_ref_aligned(self) -> None:
        make_ref = _makefile_resembl_ref()
        assert _uv_env_defaults()["resembl-ref"] == make_ref
        assert make_ref.lstrip("v") == _lock_resembl_version()
        # Tags are mutable: the clone verifies the tag against this commit,
        # and `make setup` refuses a checkout whose HEAD is not that commit.
        sha = _uv_env_defaults()["resembl-sha"]
        assert _SHA_REF_RE.match(sha)
        assert _makefile_resembl_sha() == sha
        recipe = _makefile_text().split("ensure-resembl: ensure-uv\n", 1)[1]
        recipe = recipe.split("\nensure-nasm:", 1)[0]
        assert "rev-parse HEAD" in recipe
        assert "RESEMBL_SHA" in recipe
        assert "RESEMBL_SHA" in _repo_text(ROOT / "tools" / "ci_clone_resembl.sh")
        # RESEMBL_DIR must bridge to the pyproject-pinned sibling: uv resolves
        # ../resembl regardless, so validating without linking let `make setup
        # RESEMBL_DIR=<path>` pass ensure-resembl then fail inside uv.
        makefile = _makefile_text()
        assert "RESEMBL_LINK := $(abspath $(CURDIR)/../resembl)" in makefile
        assert 'ln -s "$(RESEMBL_DIR)" "$(RESEMBL_LINK)"' in recipe
        assert "conflicts with existing" in recipe
        # Linked worktrees default ../resembl beside the worktree, not the
        # primary clone. When that path is empty but the primary sibling
        # already holds the CI pin, name `make setup RESEMBL_DIR=…` and the
        # documented `make clone-resembl` link path (not a second clone).
        assert "primary-checkout sibling" in recipe
        assert "make setup RESEMBL_DIR=" in recipe
        assert "Or link that pin beside this checkout: make clone-resembl" in recipe
        assert "does not fetch a second copy" in recipe
        assert "clone a second copy beside this checkout" not in recipe
        warn_recipe = makefile.split("warn-resembl: ensure-uv\n", 1)[1].split("\nensure-nasm:", 1)[
            0
        ]
        assert "primary-checkout sibling" in warn_recipe
        assert "make setup RESEMBL_DIR=" in warn_recipe
        assert "Or link that pin beside this checkout: make clone-resembl" in warn_recipe
        for path in (CI_YML, SYNC_YML):
            assert "RESEMBL_REF" not in _workflow_env(path), (
                f"{path.name}: resembl is pinned in {UV_ENV_ACTION.name}; a workflow copy drifts"
            )

    def test_resembl_tag_documented_at_the_pin(self) -> None:
        """The bootstrap prose names the sibling tag; it must be the pinned one.

        The four files below tell a contributor which tag to clone. They were
        written against v3.0.0 and left behind when the pin moved to v3.1.0,
        and nothing else in the tree compares them, so a stale tag reads as
        current until the clone fails on the SHA check.
        """
        ref = _makefile_resembl_ref()
        for name in _RESEMBL_TAG_DOCS:
            # ``_repo_text`` serves the same four docs from the process cache
            # other pin gates already paid to read; a direct read re-read them.
            lines = _repo_text(ROOT / name).splitlines()
            named: set[str] = set()
            for index, line in enumerate(lines):
                if "resembl" not in line.lower():
                    continue
                window = "\n".join(lines[index : index + _RESEMBL_TAG_CONTEXT_LINES])
                named.update(_RESEMBL_TAG_RE.findall(window))
            assert named == {ref}, (
                f"{name}: names resembl tag(s) {sorted(named) or ['none']}, pin is {ref}"
            )

    def test_documented_required_checks_match_the_workflow(self) -> None:
        """The merge-gate table in docs/contributing/CI.md lists the jobs ci.yml defines.

        Branch protection cannot be set from the tree, so the list of contexts
        a `main` rule has to name lives in the docs. A job the table omits is
        advisory on every pull request, and a job it names after the workflow
        dropped or renamed leaves a required context nothing reports, which
        blocks every pull request. Neither drift is visible from the workflow
        alone, so compare both directions.
        """

        section = (
            _repo_text(ROOT / "docs" / "contributing" / "CI.md")
            .split("## Required status checks", 1)[1]
            .split("\n## ", 1)[0]
        )
        documented = set(re.findall(r"(?m)^\| `([a-z0-9-]+)` \|", section))
        jobs = set(_ci_yml()["jobs"])
        assert documented == jobs, (
            f"docs/contributing/CI.md names {sorted(documented)}, ci.yml defines {sorted(jobs)}"
        )

    def test_hermetic_jobs_pin_exact_python_patch(self) -> None:
        """Every job but the test matrix takes the action's default, which is
        the exact ``.python-version`` patch. The matrix runs the same Python
        3.15 patch under the coverage gate.
        """
        python_version = _python_version_text().strip()
        assert re.fullmatch(r"3\.15\.\d+", python_version), python_version
        assert _uv_env_defaults()["python-version"] == python_version
        # Only the test matrix may override it, and only with the matrix value
        # (the first hit is the matrix declaration itself).
        ci = _ci_yml_text()
        overrides = re.findall(r"(?m)^\s+python-version: (.+)$", ci)
        assert overrides == [f'["{python_version}"]', "${{ matrix.python-version }}"], overrides
        assert f"matrix.python-version == '{python_version}'" in ci
        assert "python-version:" not in _sync_yml_text()
        # The drift verdict's `--python` must carry the same pin: the assertion
        # above guards the setup-uv input key, not `uv run --python <pin>`.
        # The workflow reads .python-version at run time (as
        # tools/ci_uv_sync.sh does), so a bump moves it; forbid any literal.
        sync_text = _sync_yml_text()
        spelled = re.findall(r"--python (\S+)", sync_text)
        assert spelled == ['"$python_pin"'], spelled
        assert 'python_pin="$(cat .python-version)"' in sync_text

    def test_every_job_uses_the_shared_setup_action(self) -> None:
        """All Core CI jobs share uv setup."""

        for path in (CI_YML, SYNC_YML):
            assert "astral-sh/setup-uv@" not in _repo_text(path), path.name
            jobs = _workflow_yaml(path)["jobs"]
            assert jobs, f"{path.name}: no jobs parsed; the loop below would assert nothing"
            for name, spec in jobs.items():
                assert spec.get("steps"), f"{path.name}:{name} has no steps to check"
                uses = [step.get("uses") for step in spec["steps"]]
                assert UV_ENV_USES in uses, f"{path.name}:{name} does not use {UV_ENV_USES}"

    def test_dependabot_scans_the_composite_action(self) -> None:
        """A composite action in a subdirectory is skipped unless listed, so its
        setup-uv SHA would never be refreshed."""
        import yaml

        updates = yaml.safe_load(_repo_text(DEPENDABOT_YML))["updates"]
        actions = [u for u in updates if u["package-ecosystem"] == "github-actions"]
        assert actions, "no github-actions Dependabot entry"
        scanned = {d for u in actions for d in u.get("directories", [u.get("directory")])}
        assert "/" in scanned
        assert "/.github/actions/uv-env" in scanned, scanned

    def test_dependabot_scans_the_precommit_config(self) -> None:
        """The one remote pre-commit repo's ``rev:`` pin refreshes only if
        Dependabot lists it; a dropped entry strands that SHA silently
        (the local hooks beside it need no refresh)."""
        import yaml

        updates = yaml.safe_load(_repo_text(DEPENDABOT_YML))["updates"]
        precommit = [u for u in updates if u["package-ecosystem"] == "pre-commit"]
        assert precommit, "no pre-commit Dependabot entry; its rev: pin goes stale silently"
        assert "/" in {u.get("directory") for u in precommit}, precommit

    def test_third_party_actions_are_sha_pinned(self) -> None:
        unpinned: list[str] = []
        for path in (CI_YML, SYNC_YML, UV_ENV_ACTION):
            for m in _USES_RE.finditer(_repo_text(path)):
                uses = m.group("uses")
                if uses.startswith(("./", "docker://")):
                    continue
                _, _, ref = uses.partition("@")
                # Allow an optional trailing comment already stripped by the regex.
                if not _SHA_REF_RE.match(ref):
                    unpinned.append(f"{path.relative_to(ROOT)}: {uses}")
        assert unpinned == [], (
            f"third-party Actions must be commit-SHA pinned (got floating refs: {unpinned})"
        )

    def test_upload_artifacts_store_uncompressed(self) -> None:
        """Every upload-artifact step stores bytes, never re-compresses them.

        The package upload pins ``compression-level: 0`` so the uploaded
        zip carries no second compressor pass; without the pin on the
        junit uploads the same artifact bytes depended on the runner
        compressor version, and a missing pin read as the package pin.
        """
        import yaml

        counts = {}
        for path in (CI_YML, SYNC_YML):
            doc = yaml.safe_load(_repo_text(path))
            counts[path.name] = 0
            for job in doc["jobs"].values():
                for step in job.get("steps") or []:
                    if str(step.get("uses", "")).startswith("actions/upload-artifact@"):
                        counts[path.name] += 1
                        assert step["with"]["compression-level"] == 0, (
                            path.name,
                            step.get("name"),
                        )
        # Both files carry upload steps (ci.yml: 11, sync: 1 today); without a
        # count, deleting every step (or renaming the uses: prefix) passes
        # vacuously. Pin each file's count so a deleted step fails here.
        assert counts[CI_YML.name] == 11, counts
        assert counts[SYNC_YML.name] == 1, counts
        assert sum(counts.values()) == 12, counts

    def test_checkouts_do_not_persist_credentials(self) -> None:
        """actions/checkout defaults to persisting GITHUB_TOKEN in .git/config.

        Every later step (uv sync source builds, make, pre-commit hooks)
        runs in that workspace and could read the token back; pin
        ``persist-credentials: false`` on every checkout so a newly
        added job cannot silently re-expose it. No step needs push
        credentials: the only write grant is attestation OIDC, which
        never reads the on-disk token.
        """
        import yaml

        checked = 0
        for path in (CI_YML, SYNC_YML):
            doc = yaml.safe_load(_repo_text(path))
            for job_name, job in doc["jobs"].items():
                for step in job.get("steps") or []:
                    if str(step.get("uses", "")).startswith("actions/checkout@"):
                        checked += 1
                        assert step.get("with", {}).get("persist-credentials") is False, (
                            path.name,
                            job_name,
                            step.get("name"),
                        )
        # ci.yml: 6 checkouts, sync: 1; without a count, renaming the
        # uses: prefix would pass vacuously.
        assert checked == 7, checked

    def test_runners_pin_ubuntu_lts(self) -> None:
        """Float on ubuntu-latest silently switches major images; pin the LTS."""
        for path in (CI_YML, SYNC_YML):
            text = _repo_text(path)
            assert "runs-on: ubuntu-latest" not in text, path.name
            assert "runs-on: ubuntu-24.04" in text, path.name

    def test_platforms_runners_pin_os_labels(self) -> None:
        """``-latest`` runner labels float across OS majors between runs.

        The platforms matrix ran on macos-latest/windows-latest, so a
        GitHub image migration silently changed what the platform smoke
        covered. Pin the GA labels (macos-15, windows-2025) like
        ubuntu-24.04 above; bump them deliberately on deprecation.
        """
        text = _ci_yml_text()
        assert "macos-latest" not in text
        assert "windows-latest" not in text
        assert "macos-15" in text
        assert "windows-2025" in text

    @pytest.mark.parametrize(
        ("workflow", "job", "floor"),
        [
            # Floors, not declared values: raising a timeout is allowed,
            # shrinking it below the job's work is not. A mid-job kill fails
            # whichever gate was running, reading as a code defect when the
            # cause is a cold cache or slow index.
            (
                "ci.yml",
                "lint",
                20,
            ),  # uv sync --all-extras installs angr, then uv audit queries PyPI
            ("ci.yml", "test", 30),  # full suite + coverage gate, biome cache cold path
            ("ci.yml", "platforms", 20),  # three OS legs, each a cold sync + platform tests
            ("ci.yml", "pre-commit", 15),  # cold pre-commit env install plus make check
            ("ci.yml", "package", 30),  # five build/resolve cycles plus a clean-venv smoke install
            (
                "ci.yml",
                "cli-contract",
                15,
            ),  # cold-cache sync, three help imports, full clispec file
            (
                "toolchain-sync.yml",
                "check-updates",
                20,
            ),  # locked sync + per-toolchain drift queries
        ],
    )
    def test_heavy_jobs_get_a_timeout_above_their_work(
        self, workflow: str, job: str, floor: int
    ) -> None:
        """``timeout-minutes`` must cover the steps the job actually runs.

        Every job declares one, but a floor alone does not make it fit: the
        package job builds the sdist, the wheel, both again in the
        reproducibility tree, and a wheel from the sdist, then creates a venv
        for the smoke install. At the original 10 minutes a cold Actions cache
        killed the run mid-``uv sync`` and the commit lost its verified wheel
        (that job's artifact is why ``cancel-in-progress`` stays off for
        pushes) instead of failing a gate. Every job in both workflows is
        floored: an unfloored job (test, platforms, pre-commit,
        check-updates) could shrink below its cold-cache work unnoticed.
        """

        path = ROOT / ".github" / "workflows" / workflow
        jobs = _workflow_yaml(path)["jobs"]
        minutes = jobs[job]["timeout-minutes"]
        assert minutes >= floor, f"{workflow}:{job} timeout-minutes={minutes} is below {floor}"

    def test_both_workflows_can_be_re_run_by_hand(self) -> None:
        """A mirror or runner that stays down past three retries needs a re-run path.

        The retriers in tools/ci_apt_install.sh and tools/ci_clone_resembl.sh
        cap at three attempts, so the remaining recovery is re-running the
        pipeline; re-running a failed job alone cannot pick up a fixed mirror or
        a new runner image.
        """

        for path in (CI_YML, SYNC_YML):
            triggers = _workflow_yaml(path)[True]
            assert "workflow_dispatch" in triggers, path.name

    def test_managed_python_is_cached(self) -> None:
        """setup-uv leaves cache-python off, so each job re-downloads CPython.

        The interpreter is pinned to an exact patch, so caching the managed
        install costs one cache entry and saves a mirror download per job.
        """

        action = _uv_env_action()
        setup_uv = next(
            step
            for step in action["runs"]["steps"]
            if str(step.get("uses", "")).startswith("astral-sh/setup-uv@")
        )
        assert setup_uv["with"]["cache-python"] is True
        assert setup_uv["with"]["enable-cache"] is True

    def test_shared_setup_installs_the_pinned_python(self) -> None:
        """The cache is not an install: a cold key leaves no interpreter.

        setup-uv only sets UV_PYTHON; the interpreter comes from the
        cache-python restore or uv's on-demand download. The package job's
        first uv call is `uv build --offline`, which cannot download, so
        every lock or pyproject edit (a new cache key) failed it with "No
        interpreter found for Python 3.15.3" (run 47753778610).
        """

        steps = _uv_env_action()["runs"]["steps"]
        setup_uv = next(
            i
            for i, step in enumerate(steps)
            if str(step.get("uses", "")).startswith("astral-sh/setup-uv@")
        )
        install = next(
            (i for i, step in enumerate(steps) if "uv python install" in step.get("run", "")),
            None,
        )
        assert install is not None, "uv-env never installs the pinned interpreter"
        assert install > setup_uv
        assert steps[install]["env"]["PYTHON_VERSION"] == "${{ inputs.python-version }}"
        # The install names the managed flavor: a bare `uv python install
        # <patch>` could use a system interpreter with a different zlib (see
        # the Makefile's UV_RUN_MANAGED rationale); buildinfo records only
        # the version line.
        assert 'uv python install --managed-python "$PYTHON_VERSION"' in steps[install]["run"]
        # Fail-fast + ambient scrub like sibling steps: the single-line form
        # got only `bash -e` (no pipefail) and honored workflow-exported
        # UV_* / PYTHON* / GIT_* knobs (index override, shadow
        # UV_PYTHON_INSTALL_DIR) that silently changed the interpreter.
        install_run: str = steps[install]["run"]
        assert install_run.startswith("set -euo pipefail\n"), install_run[:40]
        for name in (
            "PYTHONOPTIMIZE",
            "GIT_DIR",
            "UV_CACHE_DIR",
            "UV_INDEX_URL",
            "UV_NO_MANAGED_PYTHON",
            "UV_PYTHON",
            "UV_PYTHON_INSTALL_DIR",
            "UV_REQUIRE_HASHES",
        ):
            assert f"-u {name}" in install_run, name
        # Parity: this step must drop the SAME full list the Makefile
        # scrubs (129->131 names), not a spot-checked subset. The earlier
        # 103-name list here omitted the compiler family (CC/CXX/AR/...)
        # and every CARGO_PROFILE_RELEASE_* override, so a workflow-exported
        # knob reached `uv python install` under the recorded pin.
        _mk_scrub = next(
            scrub
            for line in _makefile_text().splitlines()
            if len(scrub := _ENV_UNSET_FLAG_RE.findall(line)) >= 40
        )
        _uv_env_scrub = _ENV_UNSET_FLAG_RE.findall(install_run)
        assert _uv_env_scrub == _mk_scrub, (
            f"uv-env scrub drifted from Makefile: missing={sorted(set(_mk_scrub) - set(_uv_env_scrub))} "
            f"extra={sorted(set(_uv_env_scrub) - set(_mk_scrub))}"
        )

    def test_uv_env_names_uv_cache_results(self) -> None:
        """setup-uv hit/miss must read in the step log, not only in outputs.

        The bun, biome and pre-commit caches each gained a report step
        for this; the uv and managed-CPython caches in the shared
        action — the largest caches in every job — named nothing, so a
        drifted key (lock, Rust pin, suffix) read as a warm restore
        while every job re-downloaded. The setup step carries an id
        and the next step names CACHE-HIT-/CACHE-MISS- for both caches
        from its ``cache-hit``/``python-cache-hit`` outputs.
        """

        steps = _uv_env_action()["runs"]["steps"]
        setup = next(
            step for step in steps if str(step.get("uses", "")).startswith("astral-sh/setup-uv@")
        )
        assert setup.get("id") == "setup-uv"
        assert setup["with"]["ignore-nothing-to-cache"] is True
        report = steps[steps.index(setup) + 1]
        assert "steps.setup-uv.outputs.cache-hit" in report["env"]["CACHE_HIT"]
        assert "steps.setup-uv.outputs.python-cache-hit" in report["env"]["PYTHON_CACHE_HIT"]
        for token in ("CACHE-HIT-uv:", "CACHE-MISS-uv:", "CACHE-HIT-python:", "CACHE-MISS-python:"):
            assert token in report["run"], token
        # A prefix restore reports cache-hit=false yet restores a tree;
        # the miss line must not claim a cold miss for it.
        assert "restore-keys prefix restore" in report["run"]

    def test_token_permissions_read_only(self) -> None:
        """GITHUB_TOKEN stays contents:read; the Actions cache uses the runner token.

        The single exception is the package job's per-job grant pair for
        `attest-build-provenance` (see `test_package_job_attests_build_provenance`):
        the workflow-level block and the toolchain-sync workflow must stay
        write-free.
        """
        for path in (CI_YML, SYNC_YML):
            text = _repo_text(path)
            head = text.split("\njobs:", 1)[0]
            assert "contents: read" in head, path.name
            assert ": write" not in head, path.name
        sync_text = _sync_yml_text()
        assert ": write" not in sync_text, SYNC_YML.name
        ci = _ci_yml_text()
        package_job = ci.split("\n  package:\n", 1)[1].split("\n  cli-contract:\n", 1)[0]
        without_package = ci.replace(package_job, "", 1)
        assert ": write" not in without_package

    def test_gh_token_scoped_to_needing_steps(self) -> None:
        """Do not expose secrets.GITHUB_TOKEN to pytest/ruff/ty via workflow env.

        Map GH_TOKEN only onto resembl-clone steps (and toolchain check-updates).
        The package job never needs it.
        """
        for path in (CI_YML, SYNC_YML):
            head = _repo_text(path).split("\njobs:", 1)[0]
            assert "GH_TOKEN:" not in head, (
                f"{path.name}: GH_TOKEN must not be workflow-wide "
                "(scope it to clone / API steps only)"
            )
        ci = _ci_yml_text()
        package_job = ci.split("\n  package:\n", 1)[1].split("\n  cli-contract:\n", 1)[0]
        assert "GH_TOKEN:" not in package_job
        assert "github-token:" not in package_job, (
            "the package job never clones resembl and must not receive the token"
        )
        # Inside the action the token is a step-level env on the clone step only.
        action = _uv_env_action_text()
        assert "GH_TOKEN: ${{ inputs.github-token }}" in action
        clone_step, _, uv_step = action.partition("- name: Set up uv\n")
        assert "GH_TOKEN" in clone_step and "GH_TOKEN" not in uv_step
        sync = _sync_yml_text()
        drift = sync.rsplit("name: Check toolchain source drift\n", 1)[1]
        assert "GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}" in drift.split("run: |", 1)[0]

    def test_all_extras_jobs_keep_their_own_uv_cache(self) -> None:
        """One shared key held the first job's packages only, never the extras' builds."""

        assert "cache-suffix: >-\n          ${{ inputs.cache-suffix }}-" in _uv_env_action_text()
        suffixes, all_extras = {}, set()
        for name, job in _ci_yml()["jobs"].items():
            for step in job["steps"]:
                if step.get("uses") == UV_ENV_USES:
                    suffixes[name] = step.get("with", {}).get("cache-suffix", "")
                if "ci_uv_sync.sh" in step.get("run", "") and "--all-extras" in step["run"]:
                    all_extras.add(name)
        assert all_extras == {"lint", "test"}
        # Lint and test sync different sets: test also installs --group
        # m2c, so each needs its own suffix or one job restores the
        # other's cache without the m2c (or with a stale m2c) build.
        assert suffixes["lint"] == "all-extras"
        assert suffixes["test"] == "all-extras-m2c"
        # The package job syncs a third set (--no-default-groups
        # --no-install-project in smoke-wheel), so it needs its own cache key;
        # other jobs sync plainly and share the default (empty) suffix.
        assert suffixes["package"] == "package"
        assert {name for name, suffix in suffixes.items() if suffix} == all_extras | {"package"}

    def test_package_job_uploads_dist_artifacts(self) -> None:
        """Verified wheel/sdist/SBOM/buildinfo must be retained after smoke."""

        text = _ci_yml_text()
        package_job = text.split("\n  package:\n", 1)[1].split("\n  cli-contract:\n", 1)[0]
        assert "actions/upload-artifact@" in package_job
        assert "dist/rebrew.cdx.json" in package_job
        assert "retention-days: 14" in package_job
        assert "if-no-files-found: error" in package_job
        # Fixed name rebrew-dist-<sha>: re-running the failed package job
        # re-uploads in the same run, which upload-artifact rejects
        # without overwrite, stranding the attest steps after it.
        package = _ci_yml()["jobs"]["package"]
        upload = next(
            step
            for step in package["steps"]
            if str(step.get("uses", "")).startswith("actions/upload-artifact@")
        )
        assert upload["with"]["overwrite"] is True
        # Stored, not re-compressed: wheel/sdist bytes are already
        # compressed, and a level-6 pass makes the uploaded zip depend
        # on the runner compressor instead of only on dist/ bytes.
        assert upload["with"]["compression-level"] == 0

    def test_package_job_attests_build_provenance(self) -> None:
        """The package job signs dist/ wheel+sdist under SLSA build provenance.

        The upload step alone gives consumers no way to verify what
        shipped. `attest-build-provenance` records the builder identity and
        subject digests in Sigstore's transparency log; without the step,
        the per-job `attestations: write` / `id-token: write` grants, or a
        subject glob matching the built artifacts, that record silently
        never exists.
        """

        ci = _ci_yml()
        package = ci["jobs"]["package"]
        assert package["permissions"] == {
            "contents": "read",
            "attestations": "write",
            "id-token": "write",
        }
        attest = next(
            step
            for step in package["steps"]
            if str(step.get("uses", "")).startswith("actions/attest-build-provenance@")
            and "dist/*.whl" in str(step.get("with", {}).get("subject-path", ""))
        )
        # Commit-SHA pinned like every other third-party action here: a tag
        # can be retargeted, and Dependabot's github-actions group refreshes
        # a pinned SHA the same way it refreshes the others.
        ref = attest["uses"].split("@", 1)[1]
        assert re.fullmatch(r"[0-9a-f]{40}", ref), attest["uses"]
        assert "dist/*.whl" in attest["with"]["subject-path"]
        assert "dist/*.tar.gz" in attest["with"]["subject-path"]
        attestations = [
            step
            for step in package["steps"]
            if str(step.get("uses", "")).startswith("actions/attest-build-provenance@")
        ]
        assert len(attestations) == 2, attestations
        sbom_attest = next(
            step
            for step in attestations
            if "dist/rebrew.cdx.json" in str(step.get("with", {}).get("subject-path", ""))
        )
        assert re.fullmatch(r"[0-9a-f]{40}", sbom_attest["uses"].split("@", 1)[1])
        assert sbom_attest["with"]["subject-path"].strip() == (
            "dist/rebrew.cdx.json\ndist/rebrew.buildinfo"
        )
        # No other job in either workflow may carry a write grant.
        for name, job in ci["jobs"].items():
            if name == "package":
                continue
            assert ": write" not in str(job.get("permissions", "")), name
        sync = _sync_yml()
        for name, job in sync["jobs"].items():
            assert ": write" not in str(job.get("permissions", "")), name

    def test_package_job_waits_for_the_verification_jobs(self) -> None:
        """The signed artifact must not publish for a commit that failed a gate.

        The package job uploads dist/ and attests it under Sigstore
        provenance — the record consumers verify. Without ``needs`` it ran
        in parallel with lint/test, so a red run still produced a signed
        wheel for that SHA and "attested" read as "passed". Gate it on
        every verification job in the workflow.
        """

        ci = _ci_yml()
        needs = ci["jobs"]["package"].get("needs")
        assert needs == ["lint", "test", "platforms", "pre-commit", "cli-contract"], needs
        assert set(needs) == set(ci["jobs"]) - {"package"}

    def test_package_job_attests_before_upload(self) -> None:
        """Attestation must precede the artifact upload.

        Upload-first published dist/ under rebrew-dist-<sha> even when
        the Sigstore attestation then failed, so a red run still left a
        fetchable unsigned artifact. Attesting first keeps the uploaded
        artifact the attested one.
        """

        ci = _ci_yml()
        steps = ci["jobs"]["package"]["steps"]
        attest = [
            i
            for i, step in enumerate(steps)
            if str(step.get("uses", "")).startswith("actions/attest-build-provenance@")
        ]
        upload = next(
            i
            for i, step in enumerate(steps)
            if str(step.get("uses", "")).startswith("actions/upload-artifact@")
        )
        assert attest and max(attest) < upload, steps

    def test_package_attestation_is_skipped_on_fork_prs(self) -> None:
        """Fork PRs get read-only tokens, so attestation can never mint there.

        GitHub downgrades ``attestations: write`` / ``id-token: write`` for
        fork PRs; the Sigstore mint then fails and the required ``package``
        check never goes green on an external contribution, even when the
        build is clean. Both attest steps must carry the non-fork gate and
        the upload must stay ungated so forks still verify the build.
        """

        ci = _ci_yml()
        steps = ci["jobs"]["package"]["steps"]
        gate = (
            "github.event_name != 'pull_request' || "
            "github.event.pull_request.head.repo.full_name == github.repository"
        )
        attest = [
            step
            for step in steps
            if str(step.get("uses", "")).startswith("actions/attest-build-provenance@")
        ]
        assert len(attest) == 2, attest
        for step in attest:
            assert step.get("if") == gate, step
        upload = next(
            step
            for step in steps
            if str(step.get("uses", "")).startswith("actions/upload-artifact@")
        )
        assert "if" not in upload, upload
        # The complement notice names the skip on fork PRs; the runner
        # applies the attest gate before any step starts and prints
        # nothing for it, so without the notice the skip is silent.
        notice = next(
            step for step in steps if step["name"] == "Report attestation skipped on a fork PR"
        )
        assert notice["if"] == (
            "github.event_name == 'pull_request' && "
            "github.event.pull_request.head.repo.full_name != github.repository"
        ), notice
        assert "SKIPPED-attest:" in notice["run"], notice["run"]

    def test_non_linux_platform_legs_name_the_skipped_rust_install(self) -> None:
        """macOS/Windows legs must say the pinned Rust install ran nowhere there.

        The install step is gated to ``runner.os == 'Linux'`` (the helper
        probes rustup/cc on Debian/Ubuntu); the runner applies that filter
        before either non-Linux leg starts and prints nothing for it, so
        without the complement notice a green macOS/Windows leg reads as
        having installed the pin it never ran. The notice carries the
        complement condition, names the skip and the wheel reason, and
        sits after the gated install step so its line follows the skip.
        """

        ci = _ci_yml()
        steps = ci["jobs"]["platforms"]["steps"]
        notice = next(
            step for step in steps if step["name"] == "Report pinned Rust skipped on this leg"
        )
        assert notice["if"] == "runner.os != 'Linux'", notice
        assert "SKIPPED-rust:" in notice["run"], notice["run"]
        assert "macos/windows legs take flirt" in notice["run"], notice["run"]
        # The notice must also name the Linux-gated Rust cache and its
        # report, not only the install: the runner skips all three
        # steps before a non-Linux leg starts, so naming only the
        # install left the cache skip (and its never-hit verdict)
        # invisible in the leg log.
        assert "cache, its report and install" in notice["run"], notice["run"]
        install = next(s for s in steps if s["name"] == "Install pinned Rust (Linux leg)")
        assert install["if"] == "runner.os == 'Linux'", install
        assert steps.index(install) < steps.index(notice)

    def test_platforms_run_step_uses_bash_on_every_leg(self) -> None:
        """The Windows default shell is pwsh, which cannot parse the step.

        Without ``shell: bash`` the ``set -euo pipefail``/``export`` script
        fails on windows-2025 before pytest runs, while ubuntu/macos (bash
        default) pass — a platform failure that never executed the tests.
        """

        ci = _ci_yml()
        job = ci["jobs"]["platforms"]
        step = next(s for s in job["steps"] if s["name"] == "Run the platform tests")
        assert step.get("shell") == "bash", step

    def test_workflows_default_to_bash(self) -> None:
        """``defaults.run.shell: bash`` pins every step's shell workflow-wide.

        Without it the default is pwsh on Windows and ``bash -e`` (no
        pipefail) elsewhere, so a new step that forgets ``shell: bash``
        runs under the wrong shell or swallows a piped failure.
        """
        import yaml

        for path in (CI_YML, SYNC_YML):
            doc = yaml.safe_load(_repo_text(path))
            assert doc["defaults"]["run"]["shell"] == "bash", path.name

    def test_sbom_outlives_every_later_build(self) -> None:
        """``make build`` clears dist/*.cdx.json and ``sdist-check`` rebuilds.

        The SBOM must be the last build-touching step in the package job and
        the last target in ``pr-check``; anything that runs ``make build``
        afterwards deletes the BOM, and the upload's
        ``if-no-files-found: error`` stays green because the wheel, sdist and
        buildinfo patterns still match.
        """
        text = _ci_yml_text()
        package_job = text.split("\n  package:\n", 1)[1].split("\n  cli-contract:\n", 1)[0]
        steps = package_job.split("\n      - name: ")[1:]
        sbom = next(i for i, step in enumerate(steps) if "make sbom" in step)
        for later in steps[sbom + 1 :]:
            assert "make sbom" not in later
            # A step that reaches `make build` (directly or via sdist-check)
            # drops the BOM the previous step wrote.
            assert not re.search(r"(?m)^\s*run:.*\bmake (build|sdist-check)\b", later), later
        assert "test -s dist/rebrew.cdx.json" in steps[sbom], (
            "the SBOM step must prove it wrote one"
        )
        # The regen rewrites dist/rebrew.cdx.json after `make build` recorded
        # sbom-sha256; verify-dist in the same step re-checks it before
        # attestation, so no BOM ships that buildinfo does not name.
        assert "make verify-dist" in steps[sbom], (
            "the SBOM step must re-verify the regenerated BOM against buildinfo"
        )

        pr_check = _makefile_text()
        deps = re.search(r"(?m)^pr-check:(?P<deps>[^\n]*)$", pr_check)
        assert deps is not None
        order = deps.group("deps").split()
        assert order.index("sdist-check") < order.index("sbom")
        # No build-touching prerequisite on `sbom` itself: one there would
        # rebuild dist/ and drop the BOM it just wrote.
        assert not _makefile_prereqs("sbom") & {"build", "sdist-check"}

    def test_resembl_clone_uses_retry_helper(self) -> None:
        """Network flakes cloning resembl must retry (same posture as apt-get)."""
        helper = ROOT / "tools" / "ci_clone_resembl.sh"
        assert helper.is_file()
        text = _repo_text(helper)
        # The retry policy is named, not a bare `1 2 3` / `* 5` in the loop:
        # ci_apt_install.sh states the same two values and both docstrings
        # point at the other, so a change to one has to be visible in the other.
        assert "for ((attempt = 1; attempt <= MAX_ATTEMPTS; attempt++))" in text
        assert "sleep $((attempt * RETRY_BASE_DELAY_SECONDS))" in text
        apt = _ci_apt_install_text()
        for name in ("MAX_ATTEMPTS", "RETRY_BASE_DELAY_SECONDS"):
            value_match = _shell_assign_value_re(name).search(text)
            apt_match = _shell_assign_value_re(name).search(apt)
            assert value_match is not None and apt_match is not None, name
            assert apt_match.group(1) == value_match.group(1), name
        assert "GIT_TERMINAL_PROMPT=0" in text
        assert "basename is not 'resembl'" in text
        # A host without git fails every attempt the same way, so the retry
        # loop would exit naming a dead mirror for a missing binary. Checked
        # before the loop, the way the apt helper names a missing apt-get.
        assert "git not on PATH" in text
        assert text.index("git not on PATH") < text.index("for ((attempt = 1;")
        # Matching dest and primary-checkout sibling reuse print REUSED-*
        # before any network clone (biome/bun posture); a silent
        # re-clone would hide that the pin was already present.
        assert "REUSED-resembl:" in text
        assert "primary-checkout sibling" in text
        assert text.index("REUSED-resembl:") < text.index("for ((attempt = 1;")
        # An unwritable sibling parent dead-ends both suggested remedies
        # (clone and RESEMBL_DIR reuse link there), so name that instead.
        assert "still links that path" in text
        makefile = _makefile_text()
        assert "Make $$link_dir writable and re-run" in makefile
        assert "needs the same writable parent" in makefile
        # Empty CDPATH must be CDPATH='' (shellcheck SC1007 under enable=all);
        # CDPATH= with a trailing space fails the pre-commit shellcheck gate.
        # Keep the Makefile sibling-suggest recipes in the same spelling.
        assert "CDPATH=''" in text
        assert "CDPATH= " not in text
        makefile = _makefile_text()
        assert "CDPATH=''" in makefile
        assert "CDPATH= " not in makefile
        # The dest refusal is the stronger guard: a caller that would rm -rf
        # something that is not a resembl checkout is refused whatever the
        # host has installed, so it cannot be pre-empted by a missing binary.
        assert text.index("refusing dest whose basename") < text.index("git not on PATH")
        # Token must live in a mode-0600 gitconfig, not on git argv (ps leak).
        assert "GIT_CONFIG_GLOBAL" in text
        assert "extraheader = AUTHORIZATION: basic" in text
        assert 'auth_args=(-c "http.https://github.com/.extraheader=' not in text
        assert text.index("umask 077") < text.index('"$(mktemp)"')
        assert text.index('token="${GH_TOKEN:-${GITHUB_TOKEN:-}}"') < text.index(
            "unset GH_TOKEN GITHUB_TOKEN"
        )
        # Unset must precede every git child, including the local reuse /
        # primary-sibling rev-parse probes: those never need auth but still
        # inherit GH_TOKEN into /proc/<pid>/environ if scrubbed only later.
        assert text.index("unset GH_TOKEN GITHUB_TOKEN") < text.index(
            'git "${git_safe[@]}" -C "${dest}" rev-parse --is-inside-work-tree'
        )
        assert text.index("unset GH_TOKEN GITHUB_TOKEN") < text.index("clone --depth 1 --branch")
        assert "core.hooksPath=/dev/null" in text
        assert "core.fsmonitor=" in text
        assert "GIT_LFS_SKIP_SMUDGE=1" in text
        assert 'rm -rf -- "${dest}"' in text
        # The clone lands beside dest and is renamed over it only after the SHA
        # check, so a rejected or failed attempt cannot delete a checkout.
        assert text.index(
            'staging_root="$(mktemp -d "$(dirname -- "${dest}")/.resembl.clone.'
        ) < text.index('rm -rf -- "${dest}"\n    mv -- "${staging}" "${dest}"')
        assert "bash tools/ci_clone_resembl.sh" in _uv_env_action_text()
        for path in (CI_YML, SYNC_YML):
            wf = _repo_text(path)
            assert "git clone --depth 1 --branch" not in wf, path.name
        # Makefile error/help text must not teach the bare tag clone either:
        # it skips the helper's SHA check (a moved tag would install) and
        # its clone hooks, so every instruction names `make clone-resembl`.
        assert "git clone --depth 1 --branch" not in _makefile_text()

    def test_env_installs_assert_the_lock_is_current(self) -> None:
        """``uv sync --frozen`` never compares ``uv.lock`` to ``pyproject.toml``.

        It only skips the lock update, so a dependency edited without
        ``uv lock`` installs the previous set and every gate in the job then
        runs against an environment the manifest does not describe.  Every
        install that can read the sibling checkout syncs with ``--locked``.
        Packaging and the ``smoke-wheel`` overlay both install only locked
        runtime dependencies. Re-resolving would require ``../resembl``,
        which the package job deliberately does not clone.
        """
        workflows = _ci_yml_text() + _sync_yml_text()
        installs = re.findall(r"(?m)^\s*(?:run: )?bash tools/ci_uv_sync\.sh (.*)$", workflows)
        assert installs, "no uv sync install step found in the workflows"
        assert [step for step in installs if "--locked" not in step] == [
            "--frozen --no-default-groups --no-install-project"
        ]

        makefile = _makefile_text()
        assert (
            "bash tools/ci_uv_sync.sh --locked --group dev --all-extras --group similarity --group m2c $(UV_SYNC_EXTRA)"
            in makefile
        )
        assert "UV_SYNC_FLAGS" not in makefile
        overlays = re.findall(
            r"(?m)^\s*(UV_PROJECT_ENVIRONMENT=\.venv-pkg bash tools/ci_uv_sync\.sh .*)$", makefile
        )
        if not overlays:
            # smoke-wheel now exports the venv name and runs the sync under
            # the pinned env (single shell exports it to the sync child).
            overlays = re.findall(
                r"(?m)^.*bash tools/ci_uv_sync\.sh --frozen .*--no-install-project.*$", makefile
            )
            assert "export UV_PROJECT_ENVIRONMENT=.venv-pkg;" in makefile
        assert len(overlays) == 1, overlays
        assert "--frozen" in overlays[0] and "--no-install-project" in overlays[0]

    def test_main_push_is_not_cancelled(self) -> None:
        """PR updates cancel the previous run; a main push must finish.

        The package job uploads ``rebrew-dist-<sha>``. Cancelling that run
        drops the verified wheel for that commit.
        """
        head = _ci_yml_text().split("\njobs:", 1)[0]
        assert "cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in head
        assert "cancel-in-progress: true" not in head

    def test_coverage_timings_are_retained(self) -> None:
        """Per-test times must outlive the runner, including on failure.

        ``tools/coverage_shards.py`` writes ``junit-{index}.xml`` per shard
        and never discards them itself; without an upload step the only
        timing record of the coverage gate died with the runner, so a slow
        shard or a growing test was invisible until the job timeout. The
        step runs after `make coverage` under ``always()`` so a failed,
        cancelled or timed-out run keeps its record too (``!cancelled()``
        would drop exactly the runs that hide a growing test), and errors
        rather than warns when no shard wrote a record: a run that died
        before any shard started has no timings, and ``warn`` would read
        as a full record uploaded.
        """

        shards = _coverage_shards_text()
        assert "--junitxml=" in shards
        assert "junit-{index}.xml" in shards
        # `-rs` names every skip reason; without it a shard that skipped
        # biome/nasm/angr tests still logs a bare count and reads as a full run.
        assert '"-rs"' in shards, "coverage shards must report skip reasons (-rs)"
        # Discovery must mirror pytest collection (recursive test_*.py /
        # *_test.py), or a nested test file runs under `make test` while
        # the coverage gate never measures it.
        assert "def discover_test_files" in shards
        assert "discover_test_files(root" in shards
        job = _ci_yml()["jobs"]["test"]
        steps = job["steps"]
        upload = next(step for step in steps if step["name"] == "Upload per-test timings")
        assert upload["if"] == "${{ always() && matrix.python-version == '3.15.3' }}"
        assert upload["uses"].startswith("actions/upload-artifact@")
        assert upload["with"]["path"] == "build/coverage/junit-*.xml"
        assert upload["with"]["if-no-files-found"] == "error"
        # Fixed name coverage-timings: a failed-job re-run uploads again
        # in the same run; without overwrite v7 rejects the duplicate
        # and the newest timings never replace the stale ones.
        assert upload["with"]["overwrite"] is True
        coverage = next(
            i
            for i, step in enumerate(steps)
            if step.get("name") == "Run tests under the coverage floor"
        )
        assert steps.index(upload) > coverage

    def test_coverage_timings_are_restored_to_balance_shards(self) -> None:
        """The uploaded timings come back before the run they balance.

        Uploading alone left every fresh runner balancing by byte size
        (99-159 s shards in the tool's own history): no previous run sits
        beside build/coverage to read, and the records died as a mere
        archive. The restore step downloads the fixed-name artifact into
        a scratch dir before `make coverage`; the report step parses
        every junit record (ElementTree) and writes ``COVERAGE_TIMINGS_DIR``
        to ``GITHUB_ENV`` only when they hold testcases (empty/unreadable
        refuse; first-ever run writes empty and names the skip). A
        separate ``hashFiles`` existence check must not own that decision:
        it cannot see the testcase requirement this report already
        enforces. The upload keeps the same fixed name so the download
        matches a previous run, and the restored dir stays out of
        build/coverage, whose shard-* clear would otherwise race the
        records being read.
        """

        job = _ci_yml()["jobs"]["test"]
        steps = job["steps"]
        restore = next(
            step for step in steps if step["name"] == "Restore previous per-test timings"
        )
        # First-party download (same publisher as the upload), no third-party
        # action. The previous run is resolved via the API (replacing
        # dawidd6's cross-run search); an empty run ID skips the download.
        assert restore["uses"].startswith("actions/download-artifact@")
        assert "dawidd6" not in _ci_yml_text()
        assert restore["with"]["name"] == "coverage-timings"
        assert restore["with"]["path"] == ".scratch/coverage-timings"
        assert "PREVIOUS_RUN_ID" in restore["with"]["run-id"]
        assert "env.PREVIOUS_RUN_ID != ''" in restore["if"]
        resolve = next(
            step for step in steps if step["name"] == "Resolve previous coverage-timings run"
        )
        assert steps.index(resolve) < steps.index(restore)
        assert "previous-run" in resolve["run"]
        # The branch name is attacker-controlled on a fork PR: interpolated, it
        # runs as shell; raw in the query, `&` or `#` corrupts the lookup. It
        # reaches the shell only via env, `gh api -f` URL-encodes it, and the
        # run id binds as a number via --argjson, not script text.
        assert "${{" not in resolve["run"], resolve["run"]
        assert resolve["env"]["HEAD_BRANCH"] == "${{ github.head_ref || github.ref_name }}"
        assert resolve["env"]["CURRENT_RUN_ID"] == "${{ github.run_id }}"
        assert "actions/workflows/ci.yml/runs" in resolve["run"]
        assert '-f "branch=${HEAD_BRANCH}"' in resolve["run"]
        assert '.conclusion != "cancelled"' in resolve["run"]
        assert re.search(r'\|\s+jq -r --argjson current "\$CURRENT_RUN_ID"', resolve["run"])
        # A missing gh/jq fails the step (jq is pinned above, gh ships with
        # the runner; absence means the image changed). A failed API lookup
        # degrades to size balancing but names the failure and error;
        # ``|| true`` on stderr read a broken lookup as a first run.
        assert "gh not on PATH" in resolve["run"]
        assert "jq not on PATH" in resolve["run"]
        assert resolve["run"].index("gh not on PATH") < resolve["run"].index("gh api")
        assert "SKIPPED-coverage-timings-lookup:" in resolve["run"]
        assert "2>/dev/null || true" not in resolve["run"]
        assert "lookup unavailable" not in resolve["run"]
        jq_install = next(
            step for step in steps if step["name"] == "Install jq and gh (coverage-timings lookup)"
        )
        assert steps.index(jq_install) < steps.index(resolve)
        assert "bash tools/ci_apt_install.sh jq gh" in jq_install["run"]
        assert "jq --version" in jq_install["run"]
        assert "gh --version" in jq_install["run"]
        assert "(installed pinned above)" in resolve["run"]
        assert job["permissions"]["actions"] == "read"
        # A failed download (run 47844839323: blob storage connect timeout) only
        # loses the balance, so it must not fail the job before the tests run.
        assert restore["continue-on-error"] is True
        upload = next(step for step in steps if step["name"] == "Upload per-test timings")
        assert upload["with"]["name"] == "coverage-timings"
        report = next(step for step in steps if step["name"] == "Report coverage timings restored")
        coverage = next(
            step for step in steps if step.get("name") == "Run tests under the coverage floor"
        )
        assert (
            steps.index(restore) < steps.index(report) < steps.index(coverage) < steps.index(upload)
        )
        # Validated path (or empty) reaches make coverage via GITHUB_ENV from
        # the report step, not a second hashFiles existence check.
        assert (
            "printf 'COVERAGE_TIMINGS_DIR=.scratch/coverage-timings\\n' >> \"$GITHUB_ENV\""
            in report["run"]
        )
        assert "printf 'COVERAGE_TIMINGS_DIR=\\n' >> \"$GITHUB_ENV\"" in report["run"]
        # A skipped download (no previous run) must name that reason, not
        # read as a lost upload: outcome alone collapsed both to one line.
        assert report["env"]["PREVIOUS_RUN_ID_ENV"] == "${{ env.PREVIOUS_RUN_ID }}"
        assert "no previous run; timings download skipped" in report["run"]
        assert 'RESTORE_OUTCOME" = "skipped"' in report["run"]
        assert "hashFiles('.scratch/coverage-timings" not in _ci_yml_text()
        assert "COVERAGE_TIMINGS_DIR unset" in coverage["run"]
        assert "env" not in coverage or "COVERAGE_TIMINGS_DIR" not in (coverage.get("env") or {})
        makefile = _makefile_text()
        assert "COVERAGE_TIMINGS_DIR ?=" in makefile
        assert "--timings-dir $(COVERAGE_TIMINGS_DIR)" in makefile
        shards = _coverage_shards_text()
        assert '"--timings-dir"' in shards
        # Explicit --timings-dir with only unreadable/stale/unresolvable
        # records must refuse like an empty restore, not size-fallback
        # under a key the caller believed matched.
        assert "holds no usable per-test times" in shards

    def test_make_test_keeps_per_test_times_for_shard_balancing(self) -> None:
        """``make test`` must leave the junit record its shards balance by.

        The pre-push hook runs ``make test`` on every push, and its
        ``--durations=50`` printed the fifty slowest tests to a log no run
        kept: the next ``make coverage`` on that machine still balanced by
        byte size. Writing ``build/coverage/junit-test.xml`` keeps every
        test's time beside the records ``coverage_shards.py`` already
        reads, and names the directory in the recipe (``mkdir -p``) so the
        write cannot fail on a clean tree.
        """
        assert "--junitxml=build/coverage/junit-test.xml" in _makefile_text()
        test_recipe = _makefile_text().split("\ntest:", 1)[1].split("\n\n", 1)[0]
        assert "mkdir -p build/coverage" in test_recipe
        # The record must feed the balancer: ``coverage_shards`` reads shard
        # records plus this gauge and consumes it (same-dir timings), so hook
        # durations balance the next local coverage run instead of byte size,
        # with no stale record reaching a later upload. (Partial test-one
        # records are excluded on purpose; see test_coverage_shards.)
        shards = _coverage_shards_text()
        assert '"junit-test.xml"' in shards
        assert "_timing_records" in shards

    def test_platforms_and_clispec_gates_keep_per_test_times(self) -> None:
        """The platforms and cli-contract gates must not discard their timings.

        ``make test`` and the coverage shards keep a junit record and
        ``-rs`` skip reasons, but the platforms invocation and the
        cli-contract pytest spelled both bare: a growing platform test or
        a skipped clispec test left only a log line no run kept, and the
        platforms step exists precisely to catch a serial-only failure the
        xdist suite hides. Both recipes (and the spelled-out CI platforms
        step, which the Windows runner runs without make) now keep
        ``--durations`` plus a junit record under ``build/coverage`` and
        name the skip reasons, with the directory created first.
        """
        makefile = _makefile_text()
        for target, record in (
            ("platforms:", "junit-platforms.xml"),
            ("cli-contract:", "junit-clispec.xml"),
        ):
            recipe = makefile.split("\n" + target, 1)[1].split("\n\n", 1)[0]
            assert f"--junitxml=build/coverage/{record}" in recipe, target
            assert "--durations=20" in recipe, target
            assert "-rs" in recipe, target
            assert "mkdir -p build/coverage" in recipe, target

        job = _ci_yml()["jobs"]["platforms"]
        step = next(step for step in job["steps"] if step["name"] == "Run the platform tests")
        assert "--junitxml=build/coverage/junit-platforms.xml" in step["run"]
        assert "--durations=20" in step["run"]
        assert "-rs" in step["run"]

    def test_gen_skills_check_keeps_per_test_times(self) -> None:
        """``gen-skills-check`` must not discard its pytest timings.

        Its pytest was spelled bare (``-v`` only): a skipped skills test
        left a bare count and a growing one left only a log line, while
        ``make test``/``cli-contract``/``platforms`` keep ``-rs`` plus
        ``--durations`` and a junit record. Same shape here, with the
        directory created first so the write cannot fail on a clean tree.
        """
        recipe = _makefile_text().split("\ngen-skills-check:", 1)[1].split("\n\n", 1)[0]
        assert "--junitxml=build/coverage/junit-skills.xml" in recipe
        assert "--durations=20" in recipe
        assert "-rs" in recipe
        assert "mkdir -p build/coverage" in recipe

    def test_gate_junit_records_are_uploaded_and_restored_loudly(self) -> None:
        """Discarded timings and silent no-record restores must not recur.

        The platforms and cli-contract jobs wrote junit records no step
        uploaded, so per-test times died with the runner. Both jobs now
        upload under ``always()`` (failed/cancelled runs keep theirs),
        and the coverage-timings restore fails when the restored file
        holds no testcase instead of reading an unreadable record as
        balanced shards: a missing artifact still warns (first run).
        Cli-contract keeps clispec and skills on separate uploads: a
        multi-path list succeeds when any path matches, so a missing
        skills record beside a present clispec one stayed green.
        """

        ci = _ci_yml()
        for job_name, step_name, record, upload_if in (
            (
                "platforms",
                "Upload per-test timings (platforms)",
                "junit-platforms.xml",
                "${{ always() }}",
            ),
            (
                "cli-contract",
                "Upload per-test timings (cli-contract)",
                "junit-clispec.xml",
                "${{ always() }}",
            ),
            (
                "cli-contract",
                "Upload per-test timings (skills)",
                "junit-skills.xml",
                "${{ !cancelled() && steps.install.outcome == 'success' }}",
            ),
        ):
            steps = ci["jobs"][job_name]["steps"]
            upload = next(step for step in steps if step["name"] == step_name)
            assert upload["if"] == upload_if, step_name
            assert upload["uses"].startswith("actions/upload-artifact@"), step_name
            path = upload["with"]["path"]
            assert record in path, step_name
            # One record per upload: a sibling path in the same step would
            # let if-no-files-found pass when only the other file exists.
            assert "junit-clispec.xml" not in path or "junit-skills.xml" not in path, step_name
            assert upload["with"]["if-no-files-found"] == "error", step_name
        install_step = next(
            step
            for step in ci["jobs"]["cli-contract"]["steps"]
            if step["name"] == "Install package"
        )
        assert install_step.get("id") == "install"
        skills_step = next(
            step
            for step in ci["jobs"]["cli-contract"]["steps"]
            if step["name"] == "Skills sync check"
        )
        # A failed CLI-contract step must not skip the skills gate (and
        # its junit); a failed sync or cancelled run stays skipped.
        assert skills_step["if"] == ("${{ !cancelled() && steps.install.outcome == 'success' }}")
        skills_skip = next(
            step
            for step in ci["jobs"]["cli-contract"]["steps"]
            if step["name"] == "Report skills sync skipped"
        )
        assert skills_skip["if"] == ("${{ !cancelled() && steps.install.outcome != 'success' }}")
        assert "SKIPPED-skills-sync:" in skills_skip["run"]
        test_steps = ci["jobs"]["test"]["steps"]
        report = next(
            step for step in test_steps if step["name"] == "Report coverage timings restored"
        )
        assert "hold no testcase" in report["run"]
        # Parse every restored record (ElementTree), not a grepped
        # ``<testcase`` substring: garbage embedding the tag would look
        # RESTORED while shards size-fall back. Every record must be
        # checked, not just the first find hit.
        assert "ElementTree" in report["run"]
        # Restored bytes are capped and DTD-refused before expat sees them:
        # an unbounded ``ET.parse`` here ballooned the CI check's DOM.
        assert "ET.parse" not in report["run"]
        assert "MAX_BYTES = 64 * 1024 * 1024" in report["run"]
        assert 'b"<!DOCTYPE" in data' in report["run"]
        assert "junit-*.xml" in report["run"]
        assert "grep -q '<testcase'" not in report["run"]
        assert "-print -quit" not in report["run"]

    def test_cache_steps_name_hit_or_miss(self) -> None:
        """A cache that never hits must read as a miss in the step log.

        actions/cache reports hit/miss only as a post-job notice, so a
        key that stopped matching (drifted pin file, interpreter bump)
        read as a warm restore while every run re-downloaded.  Each
        cache step carries an id and the next step names CACHE-HIT- or
        CACHE-MISS- with what the miss costs.  The pre-commit key also
        hashes .python-version: its saved envs embed the interpreter,
        so restoring them across a Python bump is a stale reuse, not a
        hit.  A restore-keys prefix hit reports cache-hit=false yet
        restores a tree, so the biome reports branch on
        cache-matched-key vs cache-primary-key and name the partial
        restore instead of reading it as a cold miss.
        """

        ci = _ci_yml()
        expectations = (
            (
                "test",
                "cache-bun",
                "CACHE-HIT-bun:",
                "CACHE-MISS-bun:",
                None,
            ),
            (
                "test",
                "cache-biome",
                "CACHE-HIT-biome:",
                "CACHE-MISS-biome:",
                "matrix.python-version == '3.15.3'",
            ),
            (
                "pre-commit",
                "cache-pre-commit",
                "CACHE-HIT-pre-commit:",
                "CACHE-MISS-pre-commit:",
                None,
            ),
            ("pre-commit", "cache-biome", "CACHE-HIT-biome:", "CACHE-MISS-biome:", None),
        )
        for job_name, cache_id, hit, miss, leg_gate in expectations:
            steps = ci["jobs"][job_name]["steps"]
            cache_index = next(i for i, step in enumerate(steps) if step.get("id") == cache_id)
            cache = steps[cache_index]
            report = steps[cache_index + 1]
            assert hit in report["run"], cache_id
            assert miss in report["run"], cache_id
            assert f"steps.{cache_id}.outputs.cache-hit" in report["env"]["CACHE_HIT"], cache_id
            if leg_gate is not None:
                assert cache.get("if") == leg_gate, cache_id
                assert report.get("if") == leg_gate, cache_id
        # Partial restores (restore-keys prefix) must not read as cold
        # misses: the report compares matched vs primary key.
        for job_name, cache_id, label in (
            ("test", "cache-bun", "bun"),
            ("test", "cache-biome", "biome"),
            ("pre-commit", "cache-pre-commit", "pre-commit"),
            ("pre-commit", "cache-biome", "biome"),
        ):
            steps = ci["jobs"][job_name]["steps"]
            cache_index = next(i for i, step in enumerate(steps) if step.get("id") == cache_id)
            report = steps[cache_index + 1]
            assert f"CACHE-PARTIAL-{label}:" in report["run"], cache_id
            assert (
                f"steps.{cache_id}.outputs.cache-matched-key" in report["env"]["CACHE_MATCHED_KEY"]
            ), cache_id
            assert (
                f"steps.{cache_id}.outputs.cache-primary-key" in report["env"]["CACHE_PRIMARY_KEY"]
            ), cache_id
        pre_commit = next(
            step
            for step in ci["jobs"]["pre-commit"]["steps"]
            if step.get("id") == "cache-pre-commit"
        )
        assert ".python-version" in pre_commit["with"]["key"]

    def test_uv_env_names_the_resembl_clone_skip(self) -> None:
        """``clone-resembl: false`` must print its skip, like the matrix legs.

        The runner applies an input-gated step filter before any step
        starts and prints nothing for it, so the package job (the one
        caller passing ``clone-resembl: "false"``) read as though it had
        cloned the sibling checkout its ``--no-default-groups`` sync
        never resolves. The complement step names the skip and its
        reason; the clone step keeps its ``== 'true'`` gate.
        """

        steps = _uv_env_action()["runs"]["steps"]
        clone = next(step for step in steps if "ci_clone_resembl" in str(step.get("run", "")))
        assert clone["if"] == "inputs.clone-resembl == 'true'"
        notice = next(
            step for step in steps if str(step.get("name", "")).startswith("Report resembl clone")
        )
        assert notice["if"] == "inputs.clone-resembl == 'false'"
        assert "SKIPPED-clone-resembl:" in notice["run"]

    def test_other_matrix_legs_name_the_coverage_gate_they_skip(self) -> None:
        """A leg other than the pinned 3.15.3 must fail, not pass untested.

        Thirteen test-job steps carry a ``3.15.3`` leg gate (twelve plain,
        # including the biome cache report, plus
        the timings uploads combined with ``always()``);
        the runner applies that filter before the job starts and prints
        nothing for it, so widening the matrix would let a leg read green
        having never run the coverage gate. Naming the skip in the log is
        not enough: the job still ends green. The refusal step is the
        complement condition, runs only on those legs, names the skip and
        the steps it covers, exits nonzero, and sits before the first
        gated step so its line precedes every skip it reports.
        """

        job = _ci_yml()["jobs"]["test"]
        steps = job["steps"]
        notice = next(
            step for step in steps if step["name"].startswith("Refuse coverage steps skipped")
        )
        assert notice["if"] == "matrix.python-version != '3.15.3'"
        assert "REFUSED-CI-COVERAGE-GATE: thirteen steps" in notice["run"]
        assert "exit 1" in notice["run"]
        # The notice must name the restore steps too: a lookup-only list
        # reads as if the restore/report ran on this leg.
        assert "timings restore and its report" in notice["run"]
        assert "${{" not in notice["run"], notice["run"]
        assert notice["env"]["MATRIX_PYTHON_VERSION"] == "${{ matrix.python-version }}"
        gated = [
            step for step in steps if "matrix.python-version == '3.15.3'" in str(step.get("if", ""))
        ]
        # Twelve plain gates plus the test-step-timings upload (`always() &&`):
        # the upload writes the same fixed-name artifact the gated coverage
        # step produces, so it carries the leg gate too.
        assert len(gated) == 13, [step["name"] for step in gated]
        assert steps.index(notice) < steps.index(gated[0])

    def test_html_surfaces_are_validated_in_ci(self) -> None:
        """The HTML lint must run in the test job, not skip there.

        ``tests/html_validate.py`` skips when ``biome`` is off PATH, and the
        runner image does not ship it, so without an install step the job
        reports green without linting the dashboard shell or any generated
        report page.  A skip is right for a contributor without the tool,
        so the gate is enforced by installing it.
        """
        test_job = _ci_yml_text().split("\n  test:\n", 1)[1].split("\n  platforms:\n", 1)[0]
        step = test_job.split("- name: Install biome", 1)[1].split("- name:", 1)[0]
        assert "bash tools/ci_install_biome.sh" in step
        assert '>> "$GITHUB_PATH"' in step
        coverage = test_job.split("- name: Run tests under the coverage floor", 1)[1].split(
            "- name:", 1
        )[0]
        assert 'REBREW_REQUIRE_BIOME: "1"' in coverage
        # One matrix entry, like the coverage floor and the fixture sweep.
        assert "if: matrix.python-version == '3.15.3'" in step
        assert test_job.index("- name: Cache biome") < test_job.index("- name: Install biome")
        cache = test_job.split("- name: Cache biome", 1)[1].split("- name:", 1)[0]
        assert "hashFiles('tools/ci_install_biome.sh', 'biome.json', 'Makefile')" in cache

    def test_biome_install_helper_pins_and_verifies(self) -> None:
        """The linter binary is verified before it can run the gate.

        The release binary is fetched from a version-pinned URL and verified
        by sha256: a republished or tampered binary fails the job instead of
        changing what the dashboard JS is checked against.  The reported
        version is a second check on the same bytes, so a digest match with
        an unexpected version still fails.  The URL must not use the moving
        ``latest`` tag: two runs on different days could then fetch
        different bytes and neither names which.  npm is not an install
        path: `npm install -g @biomejs/biome@<version>` resolved a
        version-only pin fresh every run with no integrity check.
        """
        helper = ROOT / "tools" / "ci_install_biome.sh"
        assert helper.is_file()
        text = _repo_text(helper)
        digest = re.search(r'(?m)^BIOME_SHA256="([0-9a-f]{64})"$', text)
        assert digest is not None, "BIOME_SHA256 must be a 64-hex-char pin"
        version = re.search(r'(?m)^BIOME_VERSION="(\d+\.\d+\.\d+)"$', text)
        assert version is not None
        assert "releases/download/latest/" not in text
        assert "biome-linux-x64" in text
        assert f'BIOME_SHA256="{digest.group(1)}"' in text
        # Retry policy named, not a bare literal: the apt and clone helpers
        # state the same two values and their docstrings point at each other.
        apt = _ci_apt_install_text()
        for name in ("MAX_ATTEMPTS", "RETRY_BASE_DELAY_SECONDS"):
            value_match = _shell_assign_value_re(name).search(text)
            apt_match = _shell_assign_value_re(name).search(apt)
            assert value_match is not None and apt_match is not None, name
            assert apt_match.group(1) == value_match.group(1), name
        # A missing curl fails every attempt identically, so the loop would
        # name a dead mirror for a host that cannot fetch at all.
        assert "not on PATH, so biome cannot be installed" in text
        assert text.index("not on PATH, so biome cannot be installed") < text.index(
            "curl --disable --proto"
        )
        # The digest is checked before the binary is installed, and the
        # version after, so a mismatch never leaves a usable install behind.
        assert text.index('got="$(sha256_of') < text.index("chmod +x")
        assert 'have="$("${staging}/biome" --version' in text
        # Idempotent: a warm cache must not re-download (the point of
        # ci.yml's actions/cache step). The fast path digests the cached
        # binary, not just its printed version: a tampered entry can print
        # the pin with different bytes.
        assert "Already installed and matching both pins" in text
        assert 'echo "REUSED-biome:' in text
        assert 'echo "INSTALLED-biome:' in text
        assert 'have_sha="$(sha256_of' in text
        assert 'rm -rf -- "${dest}"\n    mv -- "${staging}" "${dest}"' in text
        # Prints the bin dir for the caller's PATH; the workflow depends on it.
        assert 'echo "${bin_dir}"' in text
        # The workflow installs through the helper and caches the result,
        # keyed on the helper so a pin bump misses the cache.
        ci = _ci_yml_text()
        assert "bash tools/ci_install_biome.sh" in ci
        assert '>> "$GITHUB_PATH"' in ci
        assert ci.index("- name: Cache biome") < ci.index("- name: Install biome")
        cache = ci.split("- name: Cache biome", 1)[1].split("- name:", 1)[0]
        assert "hashFiles('tools/ci_install_biome.sh', 'biome.json', 'Makefile')" in cache
        # The fallback prefix must be a prefix of the saved key.
        assert "biome-${{ runner.os }}-" in cache
        assert "runner.arch" not in cache
        assert "npm install" not in ci
        # The Makefile contributor path wraps the same helper.
        assert "tools/ci_install_biome.sh" in _makefile_text()

    def test_install_helpers_refuse_non_install_dest(self, tmp_path: Path) -> None:
        """``rm -rf`` must not run against a path that is not the tool's install dir.

        The biome/bun helpers take dest from an argv placeholder or a
        REBREW_*_DIR env var and ``rm -rf`` it on a stale cache. A typo
        there (or $HOME itself) would delete the caller's tree, the same
        hazard the clone helper guards. A wrong-basename dest is refused
        before any download.
        """
        for helper, env_name, tool in (
            ("tools/ci_install_biome.sh", "REBREW_BIOME_DIR", "biome"),
            ("tools/ci_install_bun.sh", "REBREW_BUN_DIR", "bun"),
        ):
            victim = tmp_path / "other"
            victim.mkdir(exist_ok=True)
            keep_file = victim / "keep.txt"
            keep_file.write_text("keep", encoding="utf-8")
            result = subprocess.run(
                ["bash", str(ROOT / helper)],
                env={**os.environ, env_name: str(victim)},
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            assert result.returncode == 1, (helper, result.stderr)
            assert f"refusing dest that is not a {tool} install dir" in result.stderr
            assert keep_file.read_text(encoding="utf-8") == "keep"

    def test_install_helpers_stage_in_unpredictable_dirs(self) -> None:
        """Staging dirs must be ``mktemp -d``, never a predictable ``$$`` path.

        The helpers stage beside dest and rename into place. A predictable
        ``"<dest>.incoming.$$"`` name lets another local user pre-plant a
        symlink there (PIDs are guessable), so the verified binary or
        the extraction lands outside dest and cleanup cannot undo it.
        """
        for helper, marker in (
            ("tools/ci_install_biome.sh", ".biome.incoming.XXXXXX"),
            ("tools/ci_install_bun.sh", ".bun.incoming.XXXXXX"),
            ("tools/ci_clone_resembl.sh", ".resembl.clone.XXXXXX"),
        ):
            text = _repo_text(ROOT / helper)
            # No ``--``: stock macOS/BSD mktemp rejects it (GNU-only), and
            # the template cannot start with ``-`` (it is a path under
            # dirname), so ``mktemp -d <template>`` is portable.
            assert f'mktemp -d "$(dirname -- "${{dest}}")/{marker}"' in text, helper
            code = "\n".join(
                line for line in text.splitlines() if not line.lstrip().startswith("#")
            )
            assert ".incoming.$$" not in code, helper
            assert ".clone.$$" not in code, helper

    def test_install_helpers_fall_back_without_flock(self) -> None:
        """Stock macOS/Git Bash have no ``flock``; helpers must not hard-fail.

        biome/bun/rust previously exited when ``flock`` was absent, unlike
        the clone helper which waits on an atomic ``mkdir`` directory lock.
        The fallback must hold the same critical section and release it on
        exit (including via the later ``trap cleanup EXIT`` in biome/bun,
        which otherwise shadows the lock trap and strands the lock dir).
        """
        for helper, release in (
            ("tools/ci_install_biome.sh", "release_biome_lock"),
            ("tools/ci_install_bun.sh", "release_bun_lock"),
            ("tools/ci_install_rust.sh", "release_rust_lock"),
        ):
            text = _repo_text(ROOT / helper)
            code = "\n".join(
                line for line in text.splitlines() if not line.lstrip().startswith("#")
            )
            assert "flock not on PATH" not in code, helper
            assert "command -v flock" in code, helper
            assert "_lock_file=" in code and "_lock_file}.d" in code, helper
            assert f"{release} EXIT" in code or f"  {release}\n" in code, helper
            if "cleanup()" in text:
                assert f"  {release}\n" in code, helper

    def test_downloads_abort_on_stalled_mirror(self) -> None:
        """A hung mirror fails the attempt, not the whole job timeout.

        curl without --speed-limit streams a stalled connection forever,
        so MAX_ATTEMPTS of backoff never happens and the 20-30 min job
        timeout is the only failure signal.
        """
        for helper in (
            "tools/ci_install_biome.sh",
            "tools/ci_install_bun.sh",
        ):
            text = _repo_text(ROOT / helper)
            assert "--speed-time 30" in text, helper
            assert "--speed-limit 10240" in text, helper

    def test_bun_extraction_scrubs_the_import_path(self) -> None:
        """The extractor heredoc must not inherit an ambient PYTHONPATH.

        ``tools/ci_install_bun.sh`` runs a bare ``python3`` heredoc to pull
        the one ``bun`` member out of the verified zip. An exported
        PYTHONPATH (the calling shell's checkout, a planted module) would
        shadow stdlib ``zipfile`` and execute before any digest check, so
        the extraction runs under the same PYTHON* scrub every Makefile
        artifact recipe applies.
        """
        text = _repo_text(ROOT / "tools/ci_install_bun.sh")
        scrub = "env -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP"
        assert scrub in text
        assert text.index(scrub) < text.index('python3 - "${archive}"')
        # The bare host interpreter must also run with asserts enabled and
        # a pinned hash seed: an ambient PYTHONOPTIMIZE=1 (or a random
        # PYTHONHASHSEED) would let the extractor's verdict bytes depend
        # on the caller shell instead of the verified archive.
        extractor_env = text[
            text.index('python3 - "${archive}"') - 400 : text.index('python3 - "${archive}"')
        ]
        assert "PYTHONHASHSEED=0" in extractor_env, extractor_env
        assert "PYTHONDONTWRITEBYTECODE=1" in extractor_env, extractor_env
        assert "PYTHONOPTIMIZE=" in extractor_env, extractor_env

    def test_download_helpers_ignore_ambient_curl_config(self) -> None:
        """Verified downloads must not inherit a local curlrc.

        ``~/.curlrc`` (or ``$CURL_HOME``/``$XDG_CONFIG_HOME/curlrc``) can
        redirect, proxy, or add headers to the pinned fetch while the
        digest check still names the pin, so every helper fetch runs
        ``curl --disable`` under a scrubbed config-home env.
        """
        fetch = "env -u CURL_HOME -u XDG_CONFIG_HOME curl --disable --proto '=https'"
        for helper in (
            "tools/ci_install_biome.sh",
            "tools/ci_install_bun.sh",
        ):
            text = _repo_text(ROOT / helper)
            assert fetch in text, helper

    def test_rust_installer_drops_ambient_cargo_knobs(self) -> None:
        """The pin install must not inherit ambient rustc flags.

        ``RUSTFLAGS``/``RUSTC_WRAPPER`` (or a dropped ``CARGO_HOME``
        falling back to ``~/.cargo/config.toml``) would change the
        compiler the pin verdict names, the same leak
        ``tools/ci_uv_sync.sh`` already cuts before ``uv sync``.
        """
        text = _repo_text(ROOT / "tools" / "ci_install_rust.sh")
        # RUSTFLAGS pins to the one constant path remap (every other lane
        # does; an empty pin embeds the checkout path in any helper-built
        # artifact and leaks that posture to the caller's later sync).
        assert 'export RUSTFLAGS="--remap-path-prefix=${REBREW_ROOT}=."' in text
        assert 'export BUILD_PATH_PREFIX_MAP="${REBREW_ROOT}=."' in text
        for pinned_empty in ("RUSTC_WRAPPER=", "RUSTC_WORKSPACE_WRAPPER=", "RUSTDOCFLAGS="):
            assert f"export {pinned_empty}" in text, pinned_empty
        unset_line = next(line for line in text.splitlines() if line.startswith("unset CARGO_"))
        for dropped in (
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_TARGET",
            "CARGO_TARGET_DIR",
            "CARGO_INCREMENTAL",
            "RUSTC",
            "RUSTDOC",
            "RUSTDOCFLAGS",
            "CARGO_HOME",
        ):
            assert dropped in unset_line, dropped

    def test_biome_helper_refuses_non_linux_x64_host(self, tmp_path: Path) -> None:
        """The linux-x64 pin cannot exec on macOS/ARM64/Windows hosts.

        A fake ``uname`` reporting Darwin/arm64 must refuse before any
        download or exec of a cached binary, naming the supported host.
        """
        fake_bin = tmp_path / "fake-bin"
        fake_bin.mkdir()
        fake_uname = fake_bin / "uname"
        fake_uname.write_text(
            "#!/bin/sh\n"
            'case "$1" in\n'
            "  -s) echo Darwin ;;\n"
            "  -m) echo arm64 ;;\n"
            "  *) echo unknown ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        fake_uname.chmod(0o755)
        dest = tmp_path / "biome"
        dest.mkdir()
        env = dict(os.environ)
        env["PATH"] = f"{fake_bin}{os.pathsep}" + env.get("PATH", "")
        env["REBREW_BIOME_DIR"] = str(dest)
        result = subprocess.run(
            ["bash", str(ROOT / "tools" / "ci_install_biome.sh")],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert "biome-linux-x64" in result.stderr
        assert "Darwin/arm64" in result.stderr

    def test_clone_refuses_non_resembl_dest(self, tmp_path: Path) -> None:
        """``rm -rf`` must not run against a path that is not a resembl checkout."""
        victim = tmp_path / "other"
        victim.write_text("keep", encoding="utf-8")
        result = subprocess.run(
            ["bash", str(ROOT / "tools" / "ci_clone_resembl.sh"), str(victim)],
            env={
                **os.environ,
                "RESEMBL_REF": "v2.0.0",
                "RESEMBL_SHA": "a" * 40,
                "GH_TOKEN": "should-not-be-used",
            },
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        assert result.returncode == 1
        assert "basename is not 'resembl'" in result.stderr
        assert victim.read_text(encoding="utf-8") == "keep"

    def test_clone_names_unwritable_parent(self, tmp_path: Path) -> None:
        """A read-only parent must name RESEMBL_DIR reuse, not bare Permission denied.

        Linked git worktrees often sit under a manager-owned parent that
        cannot host ``../resembl``. ``mktemp`` then fails with a raw errno
        while ``make doctor`` already knows the reuse path; the helper must
        print the same fix.
        """
        parent = tmp_path / "ro-parent"
        parent.mkdir()
        dest = parent / "resembl"
        parent.chmod(0o555)
        try:
            result = subprocess.run(
                ["bash", str(ROOT / "tools" / "ci_clone_resembl.sh"), str(dest)],
                env={
                    **os.environ,
                    "RESEMBL_REF": "v2.0.0",
                    "RESEMBL_SHA": "a" * 40,
                },
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
        finally:
            parent.chmod(0o755)
        assert result.returncode == 1, result.stdout + result.stderr
        assert "not writable" in result.stderr
        # RESEMBL_DIR reuse still links into this same parent, so naming it
        # as the fix dead-ends; the remedy is a writable parent instead.
        assert "make setup RESEMBL_DIR=" in result.stderr
        assert "Make " in result.stderr and "writable and re-run" in result.stderr
        assert "resolves ../resembl only" in result.stderr
        # mktemp's errno is redirected; the named ERROR is what contributors see.
        assert "Permission denied" not in result.stderr

    def test_clone_replaces_a_dest_holding_read_only_files(self, tmp_path: Path) -> None:
        """A stale checkout with a read-only Go module cache is replaced, not nested.

        ``go`` writes its module cache read-only, and resembl keeps one under
        ``.scratch/gopath``. ``rm -rf dest`` then failed partway, and the exit
        trap moved the new clone into the half-deleted dest as ``dest/checkout``.
        """
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        fake_git = bin_dir / "git"
        # Only the staging clone answers rev-parse; the stale dest reads as no repo.
        fake_git.write_text(
            "#!/usr/bin/env bash\n"
            'last="${*: -1}"\n'
            'case " $* " in\n'
            '  *" clone "*) mkdir -p "$last"; echo pin > "$last/pyproject.toml";;\n'
            '  *"/checkout rev-parse HEAD "*) echo "$FAKE_SHA";;\n'
            "  *) exit 1;;\n"
            "esac\n",
            encoding="utf-8",
        )
        fake_git.chmod(0o755)
        dest = tmp_path / "resembl"
        module = dest / ".scratch" / "gopath" / "pkg" / "mod" / "x@v1"
        module.mkdir(parents=True)
        (module / "a.go").write_text("package x\n", encoding="utf-8")
        (dest / "pyproject.toml").write_text("stale\n", encoding="utf-8")
        for path in (module / "a.go", module, module.parent):
            path.chmod(0o555 if path.is_dir() else 0o444)
        result = subprocess.run(
            ["bash", str(ROOT / "tools" / "ci_clone_resembl.sh"), str(dest)],
            env={
                **os.environ,
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "RESEMBL_REF": "v2.0.0",
                "RESEMBL_SHA": "b" * 40,
                "FAKE_SHA": "b" * 40,
            },
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "CLONED-resembl" in result.stdout
        assert (dest / "pyproject.toml").read_text(encoding="utf-8") == "pin\n"
        assert not (dest / "checkout").exists()
        assert not (dest / ".scratch").exists()

    def test_clone_reuses_matching_dest(self, tmp_path: Path) -> None:
        """A dest already at RESEMBL_SHA must print REUSED and skip the network.

        ``make clone-resembl`` is documented as safe to re-run; wiping and
        re-cloning a matching pin every time hides the warm hit the
        biome/bun helpers name as REUSED-*.
        """
        dest = tmp_path / "resembl"
        dest.mkdir()
        (dest / "pyproject.toml").write_text('version = "2.0.0"\n', encoding="utf-8")
        subprocess.run(
            ["git", "init", "-b", "main"],
            cwd=dest,
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "add", "pyproject.toml"],
            cwd=dest,
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-m", "pin"],
            cwd=dest,
            check=True,
            capture_output=True,
            text=True,
        )
        want_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=dest,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        marker = dest / "kept.txt"
        marker.write_text("stay\n", encoding="utf-8")
        result = subprocess.run(
            ["bash", str(ROOT / "tools" / "ci_clone_resembl.sh"), str(dest)],
            env={
                **os.environ,
                "RESEMBL_REF": "v2.0.0",
                "RESEMBL_SHA": want_sha,
            },
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "REUSED-resembl:" in result.stdout
        assert "clone skipped" in result.stdout
        assert "CLONED-resembl:" not in result.stdout
        assert marker.read_text(encoding="utf-8") == "stay\n"

    def test_clone_reuses_primary_checkout_sibling(self, tmp_path: Path) -> None:
        """``make clone-resembl`` on a linked worktree must link, not re-clone.

        CONTRIBUTING's bootstrap runs ``make clone-resembl`` after ``make
        doctor``. Doctor already names a matching primary-checkout sibling;
        following the next documented step must reuse that pin (REUSED-*)
        instead of cloning a second copy beside the worktree.
        """
        primary = tmp_path / "rebrew"
        primary.mkdir()
        subprocess.run(
            ["git", "init", "-b", "main"],
            cwd=primary,
            check=True,
            capture_output=True,
            text=True,
        )
        (primary / "README").write_text("primary\n", encoding="utf-8")
        subprocess.run(
            ["git", "add", "README"],
            cwd=primary,
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-m", "init"],
            cwd=primary,
            check=True,
            capture_output=True,
            text=True,
        )
        sibling = tmp_path / "resembl"
        sibling.mkdir()
        (sibling / "pyproject.toml").write_text('version = "2.0.0"\n', encoding="utf-8")
        subprocess.run(
            ["git", "init", "-b", "main"],
            cwd=sibling,
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "add", "pyproject.toml"],
            cwd=sibling,
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-m", "pin"],
            cwd=sibling,
            check=True,
            capture_output=True,
            text=True,
        )
        want_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=sibling,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        worktrees = tmp_path / "worktrees"
        worktrees.mkdir()
        lane = worktrees / "lane"
        subprocess.run(
            ["git", "worktree", "add", "--detach", str(lane), "HEAD"],
            cwd=primary,
            check=True,
            capture_output=True,
            text=True,
        )
        dest = worktrees / "resembl"
        result = subprocess.run(
            ["bash", str(ROOT / "tools" / "ci_clone_resembl.sh"), str(dest)],
            cwd=lane,
            env={
                **os.environ,
                "RESEMBL_REF": "v2.0.0",
                "RESEMBL_SHA": want_sha,
            },
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "REUSED-resembl:" in result.stdout
        assert "primary-checkout sibling" in result.stdout
        assert dest.is_symlink()
        assert dest.resolve() == sibling.resolve()
        assert "CLONED-resembl:" not in result.stdout

    def test_clone_hides_token_from_git(self, tmp_path: Path) -> None:
        """git's argv and environment must not carry the GitHub token.

        The config file is created mode 0600 and removed when the script exits.
        """
        bindir = tmp_path / "bin"
        bindir.mkdir()
        log = tmp_path / "git.log"
        fake = bindir / "git"
        fake.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "from pathlib import Path\n"
            f"log = Path({str(log)!r})\n"
            "with log.open('a', encoding='utf-8') as fh:\n"
            "    fh.write('ARGV ' + ' '.join(sys.argv[1:]) + '\\n')\n"
            "    if os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN'):\n"
            "        fh.write('TOKEN_IN_ENV\\n')\n"
            "    fh.write('LFS ' + os.environ.get('GIT_LFS_SKIP_SMUDGE', '') + '\\n')\n"
            "    cfg = os.environ.get('GIT_CONFIG_GLOBAL', '')\n"
            "    if cfg and os.path.isfile(cfg):\n"
            "        mode = os.stat(cfg).st_mode & 0o777\n"
            "        fh.write(f'MODE {mode:03o}\\n')\n"
            "        fh.write('CFG ' + cfg + '\\n')\n"
            "        fh.write(Path(cfg).read_text(encoding='utf-8'))\n"
            "args = sys.argv[1:]\n"
            "if 'rev-parse' in args:\n"
            "    print(os.environ['EXPECT_SHA'])\n"
            "    raise SystemExit(0)\n"
            "if 'clone' in args:\n"
            "    Path(args[-1]).mkdir(parents=True, exist_ok=True)\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit('unexpected git args')\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        stub_credential = "test-token-not-a-secret"
        sha = "a" * 40
        dest = tmp_path / "resembl"
        env = {
            **os.environ,
            "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}",
            "GH_TOKEN": stub_credential,
            "GITHUB_TOKEN": "other-secret-not-used",
            "RESEMBL_REF": "v2.0.0",
            "RESEMBL_SHA": sha,
            "EXPECT_SHA": sha,
        }
        env.pop("GIT_CONFIG_GLOBAL", None)
        result = subprocess.run(
            ["bash", str(ROOT / "tools" / "ci_clone_resembl.sh"), str(dest)],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        recorded = log.read_text(encoding="utf-8") if log.exists() else ""
        assert result.returncode == 0, result.stdout + result.stderr + recorded
        assert "TOKEN_IN_ENV" not in recorded
        assert stub_credential not in "\n".join(
            line for line in recorded.splitlines() if line.startswith("ARGV ")
        )
        assert "core.hooksPath=/dev/null" in recorded
        assert "core.fsmonitor=" in recorded
        assert "filter.lfs.smudge=" in recorded
        assert "LFS 1" in recorded
        assert "MODE 600" in recorded
        assert "-- https://github.com/maci0/resembl.git" in recorded
        basic = base64.b64encode(f"x-access-token:{stub_credential}".encode()).decode()
        assert f"AUTHORIZATION: basic {basic}" in recorded
        cfg_line = next(line for line in recorded.splitlines() if line.startswith("CFG "))
        assert not Path(cfg_line.removeprefix("CFG ")).exists()
        assert dest.is_dir()

    def test_clone_keeps_the_previous_checkout_when_the_tag_moved(self, tmp_path: Path) -> None:
        """A retargeted tag must not cost a local mirror its checkout.

        The attempt clones beside dest and replaces it only after the SHA
        check, so the rejected clone exits 1 with the old tree intact.
        """
        bindir = tmp_path / "bin"
        bindir.mkdir()
        fake = bindir / "git"
        fake.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "if 'rev-parse' in args:\n"
            f"    print({'b' * 40!r})\n"
            "    raise SystemExit(0)\n"
            "if 'clone' in args:\n"
            "    Path(args[-1]).mkdir(parents=True, exist_ok=True)\n"
            "    (Path(args[-1]) / 'cloned.txt').write_text('new')\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit('unexpected git args')\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        dest = tmp_path / "resembl"
        dest.mkdir()
        (dest / "kept.txt").write_text("old", encoding="utf-8")
        result = subprocess.run(
            ["bash", str(ROOT / "tools" / "ci_clone_resembl.sh"), str(dest)],
            env={
                **os.environ,
                "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}",
                "RESEMBL_REF": "v2.0.0",
                "RESEMBL_SHA": "a" * 40,
            },
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        assert result.returncode == 1, result.stdout + result.stderr
        assert (dest / "kept.txt").read_text(encoding="utf-8") == "old"
        assert not (dest / "cloned.txt").exists()
        # The flock inode must persist so waiters and future readers lock the same file.
        assert {p.name for p in tmp_path.iterdir()} - {".resembl.install.lock"} == {
            "bin",
            "resembl",
        }

    def test_test_job_fetches_tags(self) -> None:
        """Packaging CHANGELOG↔tag contract needs each tag commit on this branch.

        ``fetch-tags`` on a depth-1 checkout fetches tag objects that are not
        ancestors of HEAD, so ``git describe`` still fails.
        """
        text = _ci_yml_text()
        test_job = text.split("\n  test:\n", 1)[1].split("\n  pre-commit:\n", 1)[0]
        assert "fetch-depth: 0" in test_job
        assert "fetch-tags: true" in test_job

    def test_makefile_recipes_are_posix_sh(self) -> None:
        """Make invokes /bin/sh; on Debian/Ubuntu that is dash (no pipefail)."""
        text = _makefile_text()
        assert "pipefail" not in text, (
            "Makefile recipes must stay POSIX sh (set -eu); pipefail is bash-only "
            "and breaks make on stock Debian/Ubuntu where /bin/sh is dash"
        )
        assert "set -eu" in text

    def test_ci_bash_helpers_inherit_errexit(self) -> None:
        """Every ``tools/ci_*.sh`` enables ``inherit_errexit`` after fail-fast.

        ``set -euo pipefail`` alone leaves command substitutions ignoring
        ``-e`` (bash default), so a failing ``sed|head`` or ``printf|base64``
        inside ``$(...)`` can leave an empty pin and continue. The download
        helpers already set ``shopt -s inherit_errexit``; keep every CI bash
        helper on that posture.
        """
        helpers = _tools_ci_sh_files()
        assert helpers, "no tools/ci_*.sh helpers found"
        for path in helpers:
            text = _repo_text(path)
            assert "set -euo pipefail" in text, path.name
            assert "shopt -s inherit_errexit" in text, path.name
            assert text.index("set -euo pipefail") < text.index("shopt -s inherit_errexit"), (
                path.name
            )

    def test_workflow_multiline_steps_fail_fast(self) -> None:
        """Every multi-line CI ``run: |`` step starts ``set -euo pipefail``.

        GitHub's default bash runs ``-e`` only, so a step chaining an
        install and a gate could continue past a failed first command and
        report a gate that never ran; a bare ``set -eu`` also misses a
        failing pipeline stage (the jq gate in toolchain-sync). The
        composite action's run blocks ride the same default shell, so
        they are swept too (its Install-the-pinned-Python step was the
        one single-line exception outside this sweep).
        """
        swept = 0
        for path in (CI_YML, SYNC_YML, UV_ENV_ACTION):
            lines = _repo_text(path).splitlines()
            for i, line in enumerate(lines):
                if not _RUN_PIPE_RE.match(line):
                    continue
                swept += 1
                indent = len(line) - len(line.lstrip())
                body = []
                for nxt in lines[i + 1 :]:
                    if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= indent:
                        break
                    body.append(nxt.strip())
                body = [entry for entry in body if entry]
                assert body and body[0] == "set -euo pipefail", (path.name, body[:2])
        assert swept > 0, "no run: | blocks swept; the regex no longer matches the workflows"

    def test_no_single_line_run_steps(self) -> None:
        """No ``run: <one-liner>`` survives: it inherits ``bash -e`` only.

        ``test_workflow_multiline_steps_fail_fast`` sweeps ``run: |``
        blocks and ``test_single_line_run_steps_pin_bash`` checks parsed
        steps, but a plain ``run: make check`` line was the gap between
        them: parsed as a one-line string it failed the newline check,
        yet a regex sweep over raw text never named it. Pin the raw
        shape here so the next one-liner is refused at review time.
        """
        swept = 0
        for path in (CI_YML, SYNC_YML, UV_ENV_ACTION):
            lines = _repo_text(path).splitlines()
            for idx, line in enumerate(lines):
                stripped = line.strip()
                if stripped.startswith("run:"):
                    swept += 1
                # The workflow-level `defaults.run:` mapping header (whose
                # only child is `shell: bash`) is not a step's one-liner.
                if stripped == "run:" and idx > 0 and lines[idx - 1].strip() == "defaults:":
                    continue
                if stripped.startswith("run:") and stripped not in ("run: |", "run: |-"):
                    raise AssertionError(f"{path.name}: single-line run step: {stripped!r}")
        assert swept > 0, "no run: steps swept; the raw-text scan no longer matches the workflows"

    def test_test_targets_pin_locale_timezone_and_hash_seed(self) -> None:
        """`make test` compiles C embedding __DATE__/__TIME__ and timestamps.

        The recipe pinned SOURCE_DATE_EPOCH (commit time) but left TZ,
        LC_ALL and PYTHONHASHSEED to the caller's shell, so the same tree
        cached different objects locally than CI (where the workflow env
        supplies them) and dict/set iteration order depended on the host.
        """
        text = _makefile_text()
        for target in ("test:", "test-one:", "coverage:"):
            recipe = text.split(f"\n{target}", 1)[1].split("\n\n", 1)[0]
            assert (
                "SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0" in recipe
            ), target

    def test_test_and_lint_targets_unset_ambient_python_and_git_env(self) -> None:
        """`make test` / `lint` / `format*` must not inherit a shadow env.

        Every artifact-producing recipe neutralizes PYTHONPATH and the
        GIT_* family (a shadow module on PYTHONPATH hijacks the pinned
        interpreter's imports; a hook-exported GIT_DIR redirects fixture
        repos), but the test/coverage/lint/format recipes ran `uv run`
        bare, so the same tree could pass or fail depending on the
        caller's exported env.  `format` rewrites the tree, so an
        ambient shadow there is worse than a wrong verdict in `test`.
        """
        text = _makefile_text()
        # Every recipe drops PYTHONOPTIMIZE: timing-figure recipes
        # (test/test-one/coverage) also drop it, so their --durations/junit
        # figures must be the shipped (standard) interpreter's, never an
        # ambient -O run's.
        timing_ambient = (
            "env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH "
            "-u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH "
            "-u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS "
            "-u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME "
            "-u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR"
        )
        # Timing recipes also drop the CPATH family (matching c-*-check):
        # tests spawn cc subprocesses, so an ambient include/compiler path
        # would change the objects they build.
        cpathed_ambient = (
            "env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH "
            "-u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH "
            "-u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS "
            "-u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME "
            "-u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR"
        )
        for target in ("test:", "test-one:", "coverage:"):
            recipe = text.split(f"\n{target}", 1)[1].split("\n\n", 1)[0]
            assert cpathed_ambient in recipe, target
        for target in ("lint:", "format:", "format-check:"):
            recipe = text.split(f"\n{target}", 1)[1].split("\n\n", 1)[0]
            assert timing_ambient in recipe, target
            assert (
                "SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0" in recipe
            ), target
            assert "PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1" in recipe, target

    def test_every_env_scrub_is_the_same_full_list(self) -> None:
        """Every ``env -u`` neutralization drops the compiler family too.

        The artifact/setup lines scrubbed ``CFLAGS``/``CPATH``/... while
        the test/lint/generator lines dropped only PYTHON*/GIT_*/UV_*,
        so an exported ``CFLAGS`` changed the objects test-spawned ``cc``
        built (and the sdist-wheel comparison's second build) without
        reaching the buildinfo, which claimed full neutralization.  One
        list everywhere, no duplicate ``-u`` entries, and the inline
        ``unset`` spellings carry the same names.
        """
        text = _makefile_text()
        scrubs: list[list[str]] = []
        for line in text.splitlines():
            stripped = line.strip()
            if "env -u " in line and not stripped.startswith(("echo ", "#")):
                names = _ENV_UNSET_FLAG_RE.findall(line)
                if len(names) >= 40:
                    scrubs.append(names)
        assert scrubs, "no env scrubs found"
        full = scrubs[0]
        assert len(full) == len(set(full)), "duplicate -u entries in a scrub"
        assert "-u CFLAGS" in text and "-u UV_REQUIRE_HASHES" in text
        for names in scrubs:
            assert list(dict.fromkeys(names)) == full, names[:5]
            assert len(names) == len(set(names)), "duplicate -u entries in a scrub"
        for marker in ("unset CPATH", "for v in CPATH"):
            line = next(
                line for line in text.splitlines() if marker in line and "#" not in line[:10]
            )
            names = _ENV_NAME_TOKEN_RE.findall(line.split(marker.split()[0], 1)[1])
            assert set(full) <= set(names), marker

    def test_every_sync_drops_ambient_rust_config(self) -> None:
        """Ambient cargo knobs must not reach the python-flirt sdist build.

        `uv sync` compiles python-flirt from source with cargo, which
        honors RUSTFLAGS / RUSTC_WRAPPER / RUSTC_WORKSPACE_WRAPPER /
        CARGO_BUILD_TARGET / CARGO_TARGET_DIR from the environment.
        None of them reaches the uv cache key or dist/rebrew.buildinfo,
        so an exported RUSTFLAGS=--cfg or CARGO_BUILD_TARGET changed
        the built extension under the same recorded pins. Every
        Makefile `env -u` scrub and the shared sync helper drop them.
        The per-profile family ``CARGO_PROFILE_<PROFILE>_<KEY>`` (e.g.
        ``CARGO_PROFILE_RELEASE_OPT_LEVEL=0``) changes the shipped
        optimization mode the same way, but is a prefix pattern an
        enumerated ``unset`` can miss a key of: the helper and the
        workflows that scrub inline drop the whole prefix, and the
        Makefile scrubs enumerate the release keys.
        """
        rust_vars = (
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_TARGET",
            "CARGO_TARGET_DIR",
            "CARGO_INCREMENTAL",
            "RUSTC",
            "RUSTDOC",
            "CARGO_HOME",
            "RUSTUP_HOME",
        )
        cargo_profile_keys = (
            "CARGO_PROFILE_RELEASE_OPT_LEVEL",
            "CARGO_PROFILE_RELEASE_DEBUG",
            "CARGO_PROFILE_RELEASE_LTO",
            "CARGO_PROFILE_RELEASE_CODEGEN_UNITS",
            "CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS",
            "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS",
            "CARGO_PROFILE_RELEASE_PANIC",
            "CARGO_PROFILE_RELEASE_INCREMENTAL",
            "CARGO_PROFILE_RELEASE_RUSTFLAGS",
        )
        text = _makefile_text()
        for name in rust_vars:
            assert f"-u {name}" in text, name
        for name in cargo_profile_keys:
            assert f"-u {name}" in text, name
        helper = _ci_uv_sync_text()
        unset_lines = [line for line in helper.splitlines() if line.startswith("unset ")]
        for name in rust_vars:
            assert any(name in line.split() for line in unset_lines), name
        # Prefix family: helper drops every CARGO_PROFILE_* name, so a
        # new profile/key needs no edit here (enumerated release keys
        # above remain the Makefile-side pin).
        assert 'for _v in "${!CARGO_PROFILE_@}"; do unset "${_v}"; done' in helper
        assert helper.index('for _v in "${!CARGO_PROFILE_@}"') < helper.index(
            "uv sync --managed-python"
        )
        for wf in (
            ROOT / ".github/workflows/ci.yml",
            ROOT / ".github/workflows/toolchain-sync.yml",
        ):
            wf_text = _repo_text(wf)
            assert "${!CARGO_PROFILE_@}" in wf_text, wf
        # RUSTFLAGS is pinned to one constant path remap, not dropped:
        # unset would let $HOME/.cargo/config.toml ([build] rustflags)
        # back in through the CARGO_HOME fallback, and empty left the
        # python-flirt build embedding the absolute checkout path in
        # panic spans. The wrappers stay pinned empty for the same
        # config-file reason.
        assert "export RUSTFLAGS := --remap-path-prefix=$(CURDIR)=." in text
        # C path remap matches the Rust one: a Makefile-wide export so a
        # forgotten recipe cannot embed $(CURDIR) or inherit a caller map.
        assert "export BUILD_PATH_PREFIX_MAP := $(CURDIR)=." in text
        assert "REBREW_ROOT=$(pwd)" in helper
        assert 'export RUSTFLAGS="--remap-path-prefix=${REBREW_ROOT}=."' in helper
        assert 'export BUILD_PATH_PREFIX_MAP="${REBREW_ROOT}=."' in helper
        for name in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
            assert f"export {name} :=" in text, name
            assert f"export {name}=" in helper, name
        # The helper neutralizes before its sync loop, so no attempt inherits them.
        assert helper.index("export RUSTFLAGS=") < helper.index("uv sync --managed-python")
        assert helper.index("export BUILD_PATH_PREFIX_MAP=") < helper.index(
            "uv sync --managed-python"
        )

    def test_every_sync_drops_the_full_ambient_env_list(self) -> None:
        """The sync helper drops every var the Makefile scrubs, no fewer.

        CI steps invoke ``tools/ci_uv_sync.sh`` directly with only the
        cargo knobs dropped, so UV_INDEX_URL / UV_NO_SOURCES could repoint
        the index, CFLAGS/CPATH could change the python-flirt compile, and
        PYTHONPATH/GIT_DIR could shadow the tree under sync — none of it
        reaching the uv cache key or dist/rebrew.buildinfo. The helper now
        owns the Makefile's full list; keep the two lists equal.
        """
        text = _makefile_text()
        full: list[str] = []
        for line in text.splitlines():
            names = _ENV_UNSET_FLAG_RE.findall(line)
            if len(names) >= 40:
                full = names
                break
        assert full, "no Makefile env scrub found"
        helper = _ci_uv_sync_text()
        seg = helper[helper.index("unset CARGO_ENCODED_RUSTFLAGS") : helper.index("MAX_ATTEMPTS=")]
        dropped = set(_ENV_NAME_TOKEN_RE.findall(seg))
        assert set(full) <= dropped, sorted(set(full) - dropped)
        assert helper.index("unset CPATH") < helper.index("uv sync --managed-python")

    def test_ci_uv_sync_pins_reproducible_env_and_cache_key_covers_it(self) -> None:
        """Direct CI syncs pin the same reproducible env `make setup` passes.

        `make setup` exports SOURCE_DATE_EPOCH/TZ/LC_ALL/PYTHONHASHSEED
        caller-side, but CI invokes ``tools/ci_uv_sync.sh`` directly, so
        the python-flirt sdist build compiled under ambient locale/time
        under one uv cache key. The helper now owns those pins (epoch =
        commit time, as the Makefile fallback), and the uv-env cache key
        folds the helper in so a pin edit misses instead of restoring
        objects built under the old env.
        """
        helper = _ci_uv_sync_text()
        for needle in (
            "export TZ=UTC LC_ALL=C PYTHONHASHSEED=0",
            "PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1",
            "export ZERO_AR_DATE=1",
            "export CCACHE_DISABLE=1 SCCACHE_DISABLE=1",
            'SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct',
            'export BUILD_PATH_PREFIX_MAP="${REBREW_ROOT}=."',
        ):
            assert needle in helper, needle
        assert helper.index("export TZ=UTC") < helper.index("uv sync --managed-python")
        assert helper.index("export ZERO_AR_DATE=1") < helper.index("uv sync --managed-python")
        assert helper.index("export CCACHE_DISABLE=1") < helper.index("uv sync --managed-python")
        # Scrub then force: dropping alone would let a ccache wrapper hit.
        assert helper.index("unset LDFLAGS CXXFLAGS CCACHE_DISABLE") < helper.index(
            "export CCACHE_DISABLE=1 SCCACHE_DISABLE=1"
        )
        action = _repo_text(ROOT / ".github/actions/uv-env/action.yml")
        assert "'tools/ci_uv_sync.sh'," in action

    def test_every_make_recipe_drops_ambient_pythonoptimize(self) -> None:
        """Every ``env -u`` recipe drops PYTHONOPTIMIZE, not only timing ones.

        Generator and gate recipes (gen-*, cycles/layering/idempotency,
        build/sbom/sdist/smoke-wheel, release-check, audit, types) run
        shipped code whose asserts and ``__debug__`` branches the
        standard interpreter keeps; an ambient ``PYTHONOPTIMIZE=1``
        silently stripped them, so a generator could write optimized-mode
        output no gate reproduced.  The buildinfo ``ambient-env`` line
        records the neutralization; keep it in step.
        """
        text = _makefile_text()
        plain = "env -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u GIT_DIR"
        assert plain not in text, "recipe still inherits ambient PYTHONOPTIMIZE"
        assert (
            'echo "ambient-env=neutralized (env -u PYTHONPATH PYTHONHOME PYTHONSTARTUP '
            'PYTHONOPTIMIZE GIT_*)"' in text
        )

    def test_setup_check_and_extras_probes_pin_reproducible_env(self) -> None:
        """`setup`/`check`/extras probes ran `uv` bare like `test` once did.

        `make setup` compiles python-flirt from source and `make check`
        runs the pre-commit hooks (ruff/ty/pytest children), but both
        invoked `uv` with the caller's PYTHONPATH/GIT_*/TZ/LC_ALL intact,
        so the environment they built or judged depended on the shell
        that launched them while every other recipe neutralized it.
        """
        text = _makefile_text()
        ambient = (
            "env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH "
            "-u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH "
            "-u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS "
            "-u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME "
            "-u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR"
        )
        cpath_ambient = (
            "env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH "
            "-u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH "
            "-u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS "
            "-u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH "
            "-u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR"
        )
        pinned = "SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0"
        for target in (
            "add-dep:",
            "ensure-extras:",
            "ensure-test-extras:",
            "warn-test-extras:",
        ):
            recipe = text.split(f"\n{target}", 1)[1].split("\n\n", 1)[0]
            assert ambient in recipe, target
            assert pinned in recipe, target
            assert "PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1" in recipe, target
        # `setup` compiles python-flirt and `check` runs the pre-commit
        # hooks (clang-tidy/cc children): both also drop the compiler family.
        for target in ("check:", "setup:"):
            recipe = text.split(f"\n{target}", 1)[1].split("\n\n", 1)[0]
            assert cpath_ambient in recipe, target
            assert pinned in recipe, target
            assert "PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1" in recipe, target

    def test_every_ambient_neutralization_drops_pythonoptimize(self) -> None:
        """No recipe may inherit an optimized interpreter posture.

        `PYTHONOPTIMIZE` (the `-O`/`-OO` lever) strips asserts and docstrings
        from compiled bytecode and changes `__debug__`, so an exported value
        leaking into an artifact recipe makes the shipped bytes depend on
        the caller's shell -- the same leak only the timing recipes dropped
        until now.  Every `env -u PYTHONPATH ...` neutralization and the
        buildinfo unset loop must carry it, not only the pinned targets
        asserted above.
        """
        text = _makefile_text()
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith(("echo ", "#")):
                continue
            # Match any ``env -u … PYTHONPATH …`` scrub, not only the
            # ``env -u PYTHONPATH`` spelling: a short ``env -u CPATH -u
            # PYTHONPATH`` form used to slip past this gate and leave
            # ``test-failed``'s collect-only step inheriting -O.
            if "env -u " in line and "-u PYTHONPATH" in line:
                assert "-u PYTHONOPTIMIZE" in line, line.strip()
                assert "-u PYTHONSTARTUP" in line, line.strip()
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        assert "PYTHONOPTIMIZE" in build.split("git status --porcelain")[0]

    def test_compile_recipes_drop_ambient_compiler_flags(self) -> None:
        """No compile recipe may inherit the caller's compiler flags.

        The CPATH-family scrub dropped include/compiler-search paths, but
        the flag variables (``CFLAGS``/``CPPFLAGS``/``LDFLAGS``/
        ``CXXFLAGS``) and ``GCC_COMPARE_DEBUG*`` stayed live, so an
        exported ``CFLAGS=-O0`` silently changed the object the shipped
        ``c-*-check`` gates compiled (and, via test-spawned ``cc``, the
        objects the full suite built) while the recipe named the shipped
        flags.  Every ``env -u CPATH ...`` line and every compile/test
        recipe's ``env -u PYTHONPATH ...`` line must carry the family,
        and the buildinfo unset loop must name it too.
        """
        flags = (
            "GCC_COMPARE_DEBUG",
            "GCC_COMPARE_DEBUG_SECOND",
            "CFLAGS",
            "CPPFLAGS",
            "LDFLAGS",
            "CXXFLAGS",
            "CC",
            "CXX",
            "CPP",
            "AR",
            "LD",
            "NM",
            "RANLIB",
            "PKG_CONFIG_PATH",
            "PKG_CONFIG_LIBDIR",
            "PKG_CONFIG_SYSROOT_DIR",
            "TARGET_CC",
            "TARGET_CXX",
            "TARGET_AR",
            "HOST_CC",
            "HOST_CXX",
            "HOST_AR",
            "CMAKE_ARGS",
        )
        text = _makefile_text()
        # Join backslash continuations so a multi-line scrub reads as one
        # logical line (the c-check scrubs wrap onto a second line).
        logical = []
        buf = ""
        for line in text.splitlines():
            buf += line
            if line.endswith("\\"):
                buf = buf[:-1]
                continue
            logical.append(buf)
            buf = ""
        for line in logical:
            stripped = line.strip()
            if stripped.startswith(("echo ", "#")):
                continue
            if "env -u CPATH" in line:
                for name in flags:
                    assert f"-u {name}" in line, (name, line.strip())
        for target in ("test:", "test-one:", "coverage:", "platforms:", "setup:", "build:"):
            recipe = text.split(f"\n{target}", 1)[1].split("\n\n", 1)[0]
            for name in flags:
                assert f"-u {name}" in recipe, (target, name)
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        head = build.split("git status --porcelain")[0]
        for name in flags:
            assert name in head, name
        # The CI platforms step spells the scrub out (no `make` on
        # Windows): it must drop the same family.

        job = _ci_yml()["jobs"]["platforms"]
        step = next(step for step in job["steps"] if step["name"] == "Run the platform tests")
        for name in (*flags, "CPATH"):
            assert f" {name} " in step["run"] or f" {name}\n" in step["run"], name

    def test_single_line_run_steps_pin_bash(self) -> None:
        """No `run:` step is single-line; every step is a fail-fast block.

        A one-line `run: make ...` inherits GitHub's `bash -e` only (no
        pipefail), so a future pipeline in it would swallow a failing
        stage and report success; on windows-2025 it would also inherit
        pwsh. Every run step is therefore block form starting
        ``set -euo pipefail`` (checked by
        ``test_workflow_multiline_steps_fail_fast``) with ``shell: bash``
        pinned. This guard forbids reintroducing the single-line form.
        """
        checked = 0
        for doc in (CI_YML, SYNC_YML, UV_ENV_ACTION):
            parsed = _workflow_yaml(doc)
            jobs = parsed.get("jobs") or {}
            steps: list[dict[str, str]] = []
            for job in jobs.values():
                steps.extend(job.get("steps") or [])
            if "runs" in parsed:  # composite action
                steps.extend(parsed["runs"].get("steps") or [])
            for step in steps:
                run = step.get("run")
                if not run:
                    continue
                checked += 1
                assert "\n" in run.strip(), (
                    doc.name,
                    step.get("name"),
                    "single-line run step lacks set -euo pipefail (GitHub bash -e only)",
                )
                assert run.strip().splitlines()[0] == "set -euo pipefail", (
                    doc.name,
                    step.get("name"),
                )
                # Required, not optional: without it a step inherits the
                # runner default (pwsh on windows-2025), which cannot parse
                # `set -euo pipefail` and fails before its first command.
                assert step.get("shell") == "bash", (doc.name, step.get("name"))
        assert checked > 0, "no run steps found in either workflow"

    def test_every_recipe_drops_ambient_uv_config(self) -> None:
        """No recipe may inherit the caller's uv configuration.

        The PYTHON*/GIT_* scrub left every UV_* knob live, so an exported
        UV_CACHE_DIR pointing at an empty cache made `make build` fail
        outright (`--offline` reads only that cache) while the buildinfo
        claimed ``ambient-env=neutralized`` -- and an index/constraint
        override (UV_INDEX_URL, UV_BUILD_CONSTRAINT, UV_CONSTRAINT) or a
        resolution override (UV_PYTHON, UV_NO_SOURCES, UV_RESOLUTION)
        would silently change what resolves.  Every `env -u` neutralization
        and the buildinfo unset loop must carry the config vars, not only
        the artifact recipes.  UV_PROJECT_ENVIRONMENT stays live on
        purpose: smoke-wheel exports it.  The scrub was incomplete:
        resolution-affecting knobs (UV_NO_SYNC, UV_FROZEN, UV_OVERRIDE,
        UV_EXCLUDE, UV_ONLY_INSTALL_*, UV_NO_DEV, UV_NO_EDITABLE,
        UV_ENV_FILE, UV_ISOLATED, UV_PYTHON_INSTALL_DIR,
        UV_VENV_CLEAR/SEED, ...) still leaked, so the buildinfo's
        ``ambient-env=neutralized`` claim was false for them.
        """
        scrubbed = (
            "UV_BUILD_CONSTRAINT",
            "UV_CACHE_DIR",
            "UV_CONFIG_FILE",
            "UV_CONSTRAINT",
            "UV_DEFAULT_INDEX",
            "UV_EXCLUDE_NEWER",
            "UV_EXTRA_INDEX_URL",
            "UV_FIND_LINKS",
            "UV_FORK_STRATEGY",
            "UV_INDEX",
            "UV_INDEX_STRATEGY",
            "UV_INDEX_URL",
            "UV_LINK_MODE",
            "UV_MANAGED_PYTHON",
            "UV_NO_BINARY",
            "UV_NO_BINARY_PACKAGE",
            "UV_NO_BUILD",
            "UV_NO_BUILD_ISOLATION",
            "UV_NO_BUILD_PACKAGE",
            "UV_NO_CACHE",
            "UV_NO_MANAGED_PYTHON",
            "UV_NO_SOURCES",
            "UV_NO_SOURCES_PACKAGE",
            "UV_NO_VERIFY_HASHES",
            "UV_PRERELEASE",
            "UV_PROJECT",
            "UV_PYTHON",
            "UV_PYTHON_DOWNLOADS",
            "UV_REQUIRE_HASHES",
            "UV_RESOLUTION",
            "UV_SYSTEM_CERTS",
            "UV_WORKING_DIR",
            "UV_BREAK_SYSTEM_PACKAGES",
            "UV_COMPILE_BYTECODE",
            "UV_ENV_FILE",
            "UV_EXCLUDE",
            "UV_FROZEN",
            "UV_INSECURE_HOST",
            "UV_ISOLATED",
            "UV_KEYRING_PROVIDER",
            "UV_LOCKED",
            "UV_NO_DEV",
            "UV_NO_EDITABLE",
            "UV_NO_ENV_FILE",
            "UV_NO_GROUP",
            "UV_NO_INSTALL_LOCAL",
            "UV_NO_INSTALL_PROJECT",
            "UV_NO_INSTALL_WORKSPACE",
            "UV_NO_PROGRESS",
            "UV_NO_PROJECT",
            "UV_NO_SYNC",
            "UV_OFFLINE",
            "UV_OVERRIDE",
            "UV_PYTHON_INSTALL_DIR",
            "UV_SYSTEM_PYTHON",
            "UV_TORCH_BACKEND",
            "UV_VENV_CLEAR",
            "UV_VENV_SEED",
            "UV_DEV",
            "UV_NO_DEFAULT_GROUPS",
            "UV_PYTHON_PREFERENCE",
            "UV_VENV_RELOCATABLE",
            "UV_TOOL_DIR",
        )
        text = _makefile_text()
        # Non-vacuity: the scrub lines now spell the list as
        # ``env -u CPATH ... -u PYTHONPATH ... -u UV_*`` (and one loop
        # form), so a search for the literal ``env -u PYTHONPATH`` matched
        # zero recipe lines and this loop checked nothing -- a recipe
        # dropping the UV_* scrub passed silently. Fold continuations and
        # require every scrub line to carry the full UV_* list.
        folded = text.replace("\\\n", " ")
        scrub_lines = [
            line
            for line in folded.splitlines()
            if "-u PYTHONPATH" in line and not line.strip().startswith(("echo ", "#"))
        ]
        assert scrub_lines, "no '-u PYTHONPATH' scrub line; UV_* scrub check would be vacuous"
        for line in scrub_lines:
            if "for v in CPATH" in line:
                # Loop form unsets by name list, not ``-u NAME`` spellings.
                for name in scrubbed:
                    assert name in line, (name, line.strip()[:120])
            else:
                for name in scrubbed:
                    assert f"-u {name}" in line, (name, line.strip()[:120])
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        head = build.split("git status --porcelain")[0]
        for name in scrubbed:
            assert name in head, name
        # cli-contract unsets inline instead of via `env -u`; same list.
        cli = text.split("\ncli-contract:", 1)[1].split("\n\n", 1)[0]
        for name in scrubbed:
            assert name in cli, name
        # Every `uv run --frozen` pins the managed interpreter; a
        # discovery-based pick (ambient UV_PYTHON / system python) made
        # the gate's interpreter host-dependent. The `--no-sync` extras
        # probes carry the pin too: --no-sync still runs the existing
        # venv's interpreter, so the pin only rejects a venv built on a
        # different CPython instead of probing it as the pinned one.
        # Config discovery is pinned off, not scrubbed: unsetting
        # UV_NO_CONFIG re-enables uv.toml discovery under
        # $XDG_CONFIG_HOME/uv, so the Makefile exports it and the
        # direct-invocation helpers set it the same way.
        assert "export UV_NO_CONFIG := 1" in text
        assert 'echo "UV_NO_CONFIG=1"' in text
        assert "export UV_NO_CONFIG=1" in _ci_uv_sync_text()
        for workflow in (CI_YML, SYNC_YML):
            assert "export UV_NO_CONFIG=1" in _repo_text(workflow)
        # Fold shell continuations without dropping the single invocation contract.
        assert (
            "UV_NO_CONFIG=1 CCACHE_DISABLE=1 SCCACHE_DISABLE=1 \\\n"
            '          RUSTFLAGS="--remap-path-prefix=$PWD=." RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER= RUSTDOCFLAGS='
            in _uv_env_action_text()
        )
        assert 'UV_NO_CONFIG=1 RUSTFLAGS="--remap-path-prefix=$PWD=." RUSTC_WRAPPER=' in (
            _pre_commit_config_text()
        )
        uv_lines = [
            line.strip()
            for line in text.splitlines()
            if "uv run --frozen" in line.strip() and not line.strip().startswith("#")
        ]
        # Non-vacuity: with no such line the loop below checked nothing.
        assert uv_lines, "no 'uv run --frozen' line; managed-interpreter pin would be vacuous"
        for stripped in uv_lines:
            assert "--managed-python" in stripped, stripped
            assert "--python $(PYTHON_PIN)" in stripped, stripped

    def test_package_job_exports_pinned_locale_timezone_and_hash_seed(self) -> None:
        """The package steps exported only SOURCE_DATE_EPOCH.

        `make build` pins TZ/LC_ALL/PYTHONHASHSEED itself, but the
        steps' exported environment is what `make verify-dist`,
        `make build-repro` and the `git log` stamp resolution read
        around it, and the workflow env block sets none of them: a
        runner image whose default locale or timezone changed would
        stamp or compare differently from a contributor's build.
        """

        job = _ci_yml()["jobs"]["package"]
        for name in (
            "Build sdist and wheel",
            "Verify wheel and sdist reproducibility (second build, other path)",
        ):
            step = next(step for step in job["steps"] if step["name"] == name)
            for knob in ("TZ=UTC", "LC_ALL=C", "PYTHONHASHSEED=0", "SOURCE_DATE_EPOCH="):
                assert knob in step["run"], (name, knob)

    def test_build_objconv_maps_sibling_tree_and_scrubs_env(self) -> None:
        """The vendored-objconv build leaked its checkout path and env.

        `build-objconv` compiled `$(OBJCONV_DIR)/src/objconv.cpp` with only
        `-ffile-prefix-map=$(CURDIR)=.`: OBJCONV_DIR is a sibling checkout
        outside CURDIR, so its absolute path stayed in `__FILE__` strings
        (verified: the same compile with only the CURDIR map embeds the
        sibling path), and no `env -u` scrub reached g++ at all, unlike
        every sibling native recipe. A builder with the checkout at a
        different sibling path, or CPATH/LIBRARY_PATH set, produced
        different bytes from the same pinned source.
        """
        text = _makefile_text()
        recipe = text.split("\nbuild-objconv:", 1)[1].split("\n\n", 1)[0]
        assert "env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH" in recipe
        assert "-u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH" in recipe
        assert "-ffile-prefix-map=$(OBJCONV_DIR)=." in recipe
        assert "-fdebug-prefix-map=$(OBJCONV_DIR)=." in recipe
        assert "-fmacro-prefix-map=$(OBJCONV_DIR)=." in recipe
        assert "BUILD_PATH_PREFIX_MAP=$(CURDIR)=.:$(OBJCONV_DIR)=." in recipe
        assert "ZERO_AR_DATE=1" in recipe
        assert "CCACHE_DISABLE=1 SCCACHE_DISABLE=1" in recipe
        for knob in (
            "-fstack-protector-strong",
            "-D_FORTIFY_SOURCE=2",
            "-fPIE",
            "-pie",
            "-Wl,-z,relro,-z,now",
            "-Wl,-z,noexecstack",
            "-fcf-protection",
            "-Wl,--build-id=none",
        ):
            assert knob in recipe, knob

    def test_package_populate_step_seeds_pinned_backend_then_proves_offline_install(self) -> None:
        """A cold runtime cache needs the build backend before offline packaging."""
        job = _ci_yml()["jobs"]["package"]
        step = next(s for s in job["steps"] if s["name"] == "Populate the offline packaging cache")
        run = step["run"]
        assert "backend=(--default-index https://pypi.org/simple --python .venv/bin/python" in run
        assert "--require-hashes -r build-constraints.txt)" in run
        seed = 'uv pip install "${backend[@]}"'
        offline = 'uv pip install --offline --reinstall "${backend[@]}"'
        assert run.index("export UV_NO_CONFIG=1") < run.index(seed) < run.index(offline)
        assert "unset UV_INDEX_URL" in run
        assert "UV_BUILD_CONSTRAINT" in run

    def test_c_sanitizer_check_is_wired_into_ci_lint(self) -> None:
        """The shipped C helper had no sanitizer build anywhere.

        `c-unoptimized-check` compiles to an unlinked temp object and
        `clang-tidy` never links, so a memory error in
        `unshare_runner.c` (the one shipped C binary, run with
        privileges) reached only a runtime crash. The sanitizer target
        builds every shipped .c (find-derived set, like the sibling
        gates) with ASan/UBSan, links and smokes only the helper's usage
        exit; CI must install its prerequisites or the target's skip
        reads green.
        """
        text = _makefile_text()
        recipe = text.split("\nc-sanitizer-check:", 1)[1].split("\n\n", 1)[0]
        assert "-fsanitize=address,undefined" in recipe
        assert "-fno-sanitize-recover=all" in recipe
        assert "unshare_runner.c" in recipe
        # find -> list file, then sort the file: the piped form took
        # sort's exit status (POSIX sh has no pipefail), so a failing
        # find read as an empty C set and the gate passed on nothing.
        assert "find src -name '*.c' -print > \"$$tmp/c.list\"" in recipe
        assert 'set -- $$(LC_ALL=C sort "$$tmp/c.list")' in recipe
        assert " -c " in recipe
        # The shipped helper (compiler/unshare.py) builds with fortify,
        # stack protector, PIE, full RELRO, noexecstack, and CET; the
        # sanitizer build must carry the same posture or it exercises a
        # differently-hardened binary than the one that ships. The
        # reproducibility knobs match for the same reason.
        for knob in (
            "-fstack-protector-strong",
            "-D_FORTIFY_SOURCE=2",
            "-fPIE",
            "-fcf-protection",
            "-fno-ident",
            "-Wdate-time",
            "ZERO_AR_DATE=1",
        ):
            assert knob in recipe, knob
        # Same compiler-search neutralization as the sibling C gates:
        # left unset, GCC_EXEC_PREFIX breaks cc1 and a shadow header on
        # CPATH would be the one the sanitizer run exercised, so the
        # gate judged the caller's environment, not the shipped source.
        # The -g debug paths get the same prefix maps the shipped
        # helper build uses, so a checkout path cannot leak into DWARF.
        for knob in (
            "env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH",
            "-u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH",
            "-u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS "
            "-u LDFLAGS -u CXXFLAGS",
            "-ffile-prefix-map=$(CURDIR)=.",
            "-fdebug-prefix-map=$(CURDIR)=.",
        ):
            assert knob in recipe, knob
        # Same usage-text requirement as c-optimized-check: exit 125
        # alone would pass a helper that never prints usage.
        assert '"usage: rebrew-unshare"' in recipe
        assert "helper usage run did not print usage" in recipe

        job = _ci_yml()["jobs"]["lint"]
        step = next(step for step in job["steps"] if step["name"] == "C sanitizer check")
        assert "make c-sanitizer-check" in step["run"]
        install = next(
            step
            for step in job["steps"]
            if step["name"] == "Install native build and C gate prerequisites"
        )
        assert "pkg-config libjson-c-dev" in install["run"]
        assert job["steps"].index(install) < job["steps"].index(step)
        assert "c-sanitizer-check" in _makefile_prereqs("all")
        # `check` owns hooks only; `all` is the sole owner of the compile
        # modes, so a push compiles the shipped .c once per mode, not
        # once per job that reaches `check`.
        assert "c-sanitizer-check" not in _makefile_prereqs("check")

    def test_sdist_check_and_sbom_pin_build_path_prefix_map(self) -> None:
        """Every `uv build` line maps the build dir; `sdist-check`/`sbom` did not.

        `make build` sets BUILD_PATH_PREFIX_MAP=$(CURDIR)=. on both `uv build`
        lines and the normalizer, so an absolute checkout path cannot leak
        into member bytes.  The sdist-check wheel build (same `--wheel`
        invocation against the just-made sdist) and the SBOM generator ran
        without it: building from a different directory could then change
        the comparison wheel or the BOM while the shipped artifacts stayed
        mapped, and the gate reported a drift that names no source change.
        """
        text = _makefile_text()
        for target in ("sdist-check:", "sbom:"):
            recipe = text.split(f"\n{target}", 1)[1].split("\n\n", 1)[0]
            assert "BUILD_PATH_PREFIX_MAP=$(CURDIR)=." in recipe, target
            if target == "sdist-check:":
                compare_line = next(
                    line for line in recipe.splitlines() if "tools/check_sdist_wheel.py" in line
                )
                assert "-u UV_PYTHON_INSTALL_DIR" in compare_line

    def test_sdist_check_comparator_and_zlib_probe_drop_ambient_steering(self) -> None:
        """The `sdist-check` comparator and the `verify-dist` zlib probe scrub fully.

        Both lines dropped only UV_PYTHON_INSTALL_DIR while their sibling
        artifact lines carry the full ambient scrub: an exported PYTHONPATH
        (a shadow zipfile/hashlib, or a sitecustomize that exits) reached
        `tools/check_sdist_wheel.py` and could flip the sdist==wheel verdict,
        and ambient UV_PYTHON / UV_MANAGED_PYTHON / UV_PYTHON_PREFERENCE
        steered the `uv python find` whose interpreter's zlib the
        python-zlib line is compared against, so the probe could measure a
        different interpreter than PYTHON_PIN names. The comparator now
        carries the same scrub as the normalize line above it; the probe
        carries that same full scrub on `uv python find` (so an empty
        UV_PYTHON_INSTALL_DIR still reads n/a and fails closed).
        """
        text = _makefile_text()
        recipe = text.split("\nsdist-check:", 1)[1].split("\n\n", 1)[0]
        compare_line = next(
            line for line in recipe.splitlines() if "tools/check_sdist_wheel.py" in line
        )
        for name in (
            "PYTHONPATH",
            "PYTHONHOME",
            "PYTHONSTARTUP",
            "PYTHONOPTIMIZE",
            "UV_CACHE_DIR",
            "UV_PYTHON_INSTALL_DIR",
            "UV_TOOL_DIR",
        ):
            assert f"-u {name} " in compare_line, name
        assert "BUILD_PATH_PREFIX_MAP=$(CURDIR)=." in compare_line
        probe = next(line for line in text.splitlines() if "zlib_installed=" in line)
        for name in (
            "PYTHONPATH",
            "PYTHONHOME",
            "PYTHONSTARTUP",
            "UV_PYTHON",
            "UV_MANAGED_PYTHON",
            "UV_NO_MANAGED_PYTHON",
            "UV_PYTHON_PREFERENCE",
            "UV_PYTHON_INSTALL_DIR",
        ):
            assert f"-u {name} " in probe, name
        assert "uv python find --managed-python --offline $(PYTHON_PIN)" in probe

    def test_artifact_recipes_drop_ambient_compiler_flags(self) -> None:
        """`sdist-check`/`sbom`/`smoke-wheel` uv lines dropped CPATH/CFLAGS.

        `make build` scrubs the compiler family (CPATH/C_INCLUDE_PATH/
        CFLAGS/CPPFLAGS/LDFLAGS/CXXFLAGS/...) so an
        exported flag cannot change the shipped objects, but the three
        artifact recipes scrubbed only the 82-var PYTHONPATH/GIT_*/UV_*
        list: the sdist-check wheel build, the SBOM generator's uv run,
        and smoke-wheel's venv/sync (which compiles python-flirt's
        sdist fallback on non-wheel hosts) inherited the caller's
        compiler flags, so the same tree compared differently under
        `CFLAGS=-O0` than under `make build`.
        """
        text = _makefile_text()
        family = (
            "CPATH",
            "C_INCLUDE_PATH",
            "CPLUS_INCLUDE_PATH",
            "OBJC_INCLUDE_PATH",
            "GCC_EXEC_PREFIX",
            "COMPILER_PATH",
            "LIBRARY_PATH",
            "C_COMPILER_PATH",
            "GCC_COMPARE_DEBUG",
            "GCC_COMPARE_DEBUG_SECOND",
            "CFLAGS",
            "CPPFLAGS",
            "LDFLAGS",
            "CXXFLAGS",
            "CC",
            "CXX",
            "CPP",
            "AR",
            "LD",
            "NM",
            "RANLIB",
            "PKG_CONFIG_PATH",
            "PKG_CONFIG_LIBDIR",
            "PKG_CONFIG_SYSROOT_DIR",
            "TARGET_CC",
            "TARGET_CXX",
            "TARGET_AR",
            "HOST_CC",
            "HOST_CXX",
            "HOST_AR",
            "CMAKE_ARGS",
        )
        for target in ("sbom:", "sdist-check:", "smoke-wheel:"):
            recipe = text.split(f"\n{target}", 1)[1].split("\n\n", 1)[0]
            for name in family:
                assert f"-u {name} " in recipe or f"-u {name}\n" in recipe, (target, name)

    def test_platforms_and_cli_contract_pin_locale_timezone_and_hash_seed(self) -> None:
        """`make platforms`/`cli-contract` matched CI only on PYTHONHASHSEED ANSI.

        Both gates compiled/help-checked bytes that embed __DATE__/__TIME__
        or depend on locale/hash order, but left TZ/LC_ALL/SOURCE_DATE_EPOCH
        (and the PYTHONPATH/GIT_* neutralization `make test` carries) to the
        caller's shell: the same tree could cache different objects locally
        than in CI, and the spelled-out CI platforms step pinned only
        PYTHONHASHSEED, so local and CI disagreed in both directions.
        """
        text = _makefile_text()
        timing_ambient = (
            "env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH "
            "-u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH "
            "-u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS "
            "-u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME "
            "-u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR"
        )
        pinned = "SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0"
        recipe = text.split("\nplatforms:", 1)[1].split("\n\n", 1)[0]
        assert timing_ambient in recipe, "platforms:"
        assert pinned in recipe, "platforms:"
        assert "BUILD_PATH_PREFIX_MAP=$(CURDIR)=." in recipe, "platforms:"
        recipe = text.split("\ncli-contract:", 1)[1].split("\n\n", 1)[0]
        assert (
            'export SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" TZ=UTC LC_ALL=C PYTHONHASHSEED=0'
            in recipe
        ), "cli-contract:"
        assert (
            "unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH "
            "GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH C_COMPILER_PATH "
            "GCC_COMPARE_DEBUG GCC_COMPARE_DEBUG_SECOND CFLAGS CPPFLAGS "
            "LDFLAGS CXXFLAGS CC CXX CPP AR LD NM RANLIB PKG_CONFIG_PATH PKG_CONFIG_LIBDIR PKG_CONFIG_SYSROOT_DIR TARGET_CC TARGET_CXX TARGET_AR HOST_CC HOST_CXX HOST_AR CMAKE_ARGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET CARGO_TARGET_DIR CARGO_INCREMENTAL CARGO_PROFILE_RELEASE_OPT_LEVEL CARGO_PROFILE_RELEASE_DEBUG CARGO_PROFILE_RELEASE_LTO CARGO_PROFILE_RELEASE_CODEGEN_UNITS CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS CARGO_PROFILE_RELEASE_PANIC CARGO_PROFILE_RELEASE_INCREMENTAL CARGO_PROFILE_RELEASE_RUSTFLAGS RUSTC RUSTDOC RUSTDOCFLAGS CARGO_HOME RUSTUP_HOME PYTHONPATH"
            in recipe
        ), "cli-contract:"
        # `check` (pre-commit -> clang-tidy/cc) and `idempotency-check`
        # (mingw-gcc fixtures) spawn a compiler through the Python
        # tools, so their env lines carry the same C-family scrub as
        # `test`/`platforms`: a shadow header on CPATH or flags in
        # CFLAGS must not change the local verdict versus CI.
        for target in ("check:", "idempotency-check:"):
            recipe = text.split(f"\n{target}", 1)[1].split("\n\n", 1)[0]
            assert timing_ambient in recipe, target
        recipe = text.split("\ncli-contract:", 1)[1].split("\n\n", 1)[0]
        # Bare names only: dash/busybox `unset` has no `-u` option (that is
        # `env -u`); a `-u` token fails the gate on POSIX-sh hosts with
        # "bad variable name" before any check runs.
        assert " -u " not in recipe.split("unset ", 1)[1].split(";", 1)[0], "cli-contract:"

        job = _ci_yml()["jobs"]["platforms"]
        step = next(step for step in job["steps"] if step["name"] == "Run the platform tests")
        for knob in (
            "TZ=UTC",
            "LC_ALL=C",
            "PYTHONHASHSEED=0",
            "SOURCE_DATE_EPOCH=",
            "BUILD_PATH_PREFIX_MAP=",
            "unset PYTHONOPTIMIZE",
            "unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH\n",
            "unset GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH C_COMPILER_PATH\n",
            "unset GCC_COMPARE_DEBUG GCC_COMPARE_DEBUG_SECOND CFLAGS CPPFLAGS\n",
            # Scrub then force: dropping CCACHE alone re-enables a wrapper.
            "unset LDFLAGS CXXFLAGS CCACHE_DISABLE SCCACHE_DISABLE CC CXX CPP AR LD NM RANLIB\n",
            "unset PKG_CONFIG_PATH PKG_CONFIG_LIBDIR PKG_CONFIG_SYSROOT_DIR\n",
            "unset TARGET_CC TARGET_CXX TARGET_AR HOST_CC HOST_CXX HOST_AR CMAKE_ARGS\n",
            "export CCACHE_DISABLE=1 SCCACHE_DISABLE=1",
            "export ZERO_AR_DATE=1",
            'export RUSTFLAGS="--remap-path-prefix=$PWD=."',
            "export RUSTC_WRAPPER=",
            "export RUSTC_WORKSPACE_WRAPPER=",
            "export RUSTDOCFLAGS=",
        ):
            assert knob in step["run"], knob
        # Force pins must land after the scrub that drops them, or a
        # ccache wrapper / cargo config.toml still reaches the gate.
        assert step["run"].index("unset LDFLAGS CXXFLAGS CCACHE_DISABLE") < step["run"].index(
            "export CCACHE_DISABLE=1 SCCACHE_DISABLE=1"
        )
        assert step["run"].index("export RUSTFLAGS=") < step["run"].index(
            "uv run --frozen --offline --managed-python"
        )

    def test_buildinfo_rule_rebuilds_on_a_source_edit(self) -> None:
        """A stale dist/ must not pass `sdist-check` / `smoke-wheel`.

        Both depend on `dist/rebrew.buildinfo` instead of the phony `build`
        (see test_sdist_check_does_not_rebuild_over_the_sbom), which leaves
        make free to accept a buildinfo older than the tree it describes: a
        contributor edits a source file, runs `make sdist-check` on its own,
        and the gate compares a previous wheel against a previous sdist.  The
        file rule therefore carries the build's inputs, minus the __pycache__
        and egg-info a test run or a bare `uv build` writes on every pass.
        """
        text = _makefile_text()
        assert "BUILD_INPUTS :=" in text
        assert "-not -path '*/__pycache__/*'" in text
        assert "-not -path '*.egg-info/*'" in text
        assert "dist/rebrew.buildinfo: $(BUILD_INPUTS) $(BUILD_INPUT_DIRS)" in text
        # The normalizer rewrites both archives after the build, so it decides
        # the shipped bytes; it lives under tools/, not src/, so a rewrite of
        # it was invisible to the find() above and left dist/ describing the
        # previous tree.  .python-version picks the interpreter uv builds with.
        build_inputs = text.split("BUILD_INPUTS :=", 1)[1].split("\n\n", 1)[0]
        assert "tools/normalize_sdist.py" in build_inputs
        assert ".python-version" in build_inputs
        # The manifest records uv-lock-sha256 and the SBOM inventories the same
        # lock, so a lock edit changes what dist/ claims although the
        # archives themselves come from build-constraints.txt.
        assert "uv.lock" in build_inputs
        # The sdist ships the top-level docs and license files, and the wheel
        # ships the license files under dist-info, so editing one changes the
        # artifacts.  None lives under src/, so the find() above cannot see it.
        for doc in ("README.md", "CHANGELOG.md", "SECURITY.md", "LICENSE", "NOTICE"):
            assert doc in build_inputs, f"{doc} ships but is not a build input"
        # .gitattributes decides the line endings and the binary marking of
        # every tracked file, so editing it changes the bytes in both archives
        # while no file in the tree is touched.
        assert ".gitattributes" in build_inputs
        # The SBOM ships beside the archives (build-repro compares it)
        # and its bytes come from generate_sbom.py + the license table,
        # so an edit there must refresh dist/ instead of leaving a stale
        # BOM beside a fresh buildinfo.
        assert "tools/generate_sbom.py" in build_inputs
        assert "tools/licenses.py" in build_inputs
        # generate_sbom.py imports tools.licenses through the tools package,
        # so tools/__init__.py is read on every SBOM build exactly as the
        # license table is; an edit there must refresh dist/ too.
        assert "tools/__init__.py" in build_inputs
        # check_sdist_wheel.py is the sdist-check comparator: an edit there
        # changes what that gate accepts although no shipped byte moves, so
        # a stale buildinfo would let `make sdist-check` re-verify the
        # previous artifacts under the new comparator without rebuilding.
        assert "tools/check_sdist_wheel.py" in build_inputs
        # smoke_wheel_install.py is the smoke-wheel comparator on the same
        # terms: `make smoke-wheel` deliberately never rebuilds (require-dist),
        # so the buildinfo rule upstream of `sdist-check` is the only place an
        # edit there can force fresh artifacts instead of blessing the last
        # build under the new checks.
        assert "tools/smoke_wheel_install.py" in build_inputs
        # The checked-in generated surfaces ship in the archives (rendered
        # skills under agent-skills/, the dispatch schema at
        # src/rebrew/rebrew.schema.json, the decomp flag table), so an edit
        # to their generators must refresh dist/ instead of leaving stale
        # artifacts that build-repro then blesses.
        for generator in (
            "tools/gen_dispatch_schema.py",
            "tools/render_skills.py",
            "tools/sync_decomp_flags.py",
        ):
            assert generator in build_inputs, f"{generator} ships but is not a build input"
        # LICENSE.containerd ships in both archives (see the comment above
        # BUILD_INPUTS) but the doc loop above names only LICENSE; an edit
        # there changes the wheel/sdist bytes exactly as a LICENSE edit does.
        assert "LICENSE.containerd" in build_inputs
        # The CI workflows, the shared uv-env action and the pre-commit
        # config pin the toolchain (uv/Rust/biome/bun, Python, resembl) and
        # hook env that build the artifacts, rust-toolchain.toml pins the
        # Rust channel `make setup` builds python-flirt with, and
        # tools/ci_install_rust.sh carries the same channel for CI; an edit
        # there changes what CI verifies although no shipped byte moves, so
        # a stale buildinfo would let `sdist-check` re-verify previous
        # artifacts under the new pins.  The uv-env action is the single CI
        # pin site the Makefile mirrors (see RESEMBL_REF/UV_VERSION above),
        # so it belongs here exactly as ci.yml does.
        for pin in (
            ".github/workflows/ci.yml",
            ".github/workflows/toolchain-sync.yml",
            ".github/actions/uv-env/action.yml",
            ".pre-commit-config.yaml",
            ".bun-version",
            "biome.json",
            "rust-toolchain.toml",
            "tools/ci_install_rust.sh",
            # ci_uv_sync.sh is every CI/local sync's retry wrapper and
            # ci_apt_install.sh carries the noble apt pins; an edit to either
            # changes what the verified build installed without moving a
            # shipped byte, so dist/ must rebuild rather than stay current.
            "tools/ci_uv_sync.sh",
            "tools/ci_apt_install.sh",
            "tools/ci_install_biome.sh",
            "tools/ci_install_bun.sh",
            "tools/ci_clone_resembl.sh",
            # check_shell_syntax.py is the shell-syntax gate's parser.
            "tools/check_shell_syntax.py",
            # Gate tools `make all`/`pr-check` run to accept dist/: an edit
            # to any of them changes what the gate accepts without moving a
            # shipped byte, so a stale buildinfo must rebuild, not re-verify.
            "tools/coverage_shards.py",
            "tools/check_idempotency.py",
            "tools/check_layering.py",
            "tools/detect_cycles.py",
            "tools/gen_fixtures.py",
            "tools/release_check.py",
            "tools/require_extras.py",
            "tools/validate_skill_commands.py",
            # public_surface.py computes the committed breaking-change delta
            # (tests/test_public_surface.py): an edit there changes what
            # pr-check accepts without moving a shipped byte, so dist/ must
            # rebuild rather than re-verify under the new comparator.
            "tools/public_surface.py",
            # ruff_runnable.py is the `make check` probe that decides
            # whether the ruff hooks run or skip: an edit there changes
            # which gates accept a tree without moving a shipped byte.
            "tools/ruff_runnable.py",
            # dependabot.yml names the action/pre-commit pin refresh
            # cadence CI verifies; an edit there changes what the
            # toolchain-sync and lint jobs accept.
            ".github/dependabot.yml",
            # bin_util / html_validate build the test binaries and run the
            # Biome validator; the dispatch schema ships in the wheel, so an
            # edit to any of them changes what the gates accept or ship.
            "tests/bin_util.py",
            "tests/html_validate.py",
            "tests/biome-html.jsonc",
            "tests/fixtures/dispatch/rebrew.schema.json",
            ".shellcheckrc",
            # .yamllint.yml (yamllint-config hook) and .clang-format/.clang-tidy
            # (clang-config hook, clang-format/tidy-check in `make all`) are
            # gate rule sets like .shellcheckrc: an edit there changes what
            # pr-check accepts without moving a shipped byte, so dist/ must
            # rebuild rather than re-verify under the old rules.
            ".yamllint.yml",
            ".clang-format",
            ".clang-tidy",
        ):
            assert pin in build_inputs, f"{pin} pins the build but is not a build input"

    def test_buildinfo_rule_rebuilds_on_a_source_add_or_delete(self) -> None:
        """`BUILD_INPUTS` alone cannot see a file appearing or disappearing.

        `find src -type f` lists only what exists when make expands it, and
        make rebuilds a target when a prerequisite is *newer*, not when one
        goes away.  Adding a module or deleting one therefore left every
        listed prerequisite untouched, the buildinfo file looked current, and
        `make sdist-check` / `make smoke-wheel` verified the previous tree's
        artifacts.  The directories are prerequisites for that reason: a
        directory's mtime moves exactly when an entry inside it is created,
        removed, or renamed, and it settles again as soon as it does, so a
        test run does not put the rule into a rebuild loop.
        """
        text = _makefile_text()
        assert "BUILD_INPUT_DIRS :=" in text
        dirs = text.split("BUILD_INPUT_DIRS :=", 1)[1].split("\n\n", 1)[0]
        assert "find src -type d" in dirs
        # Same residue exclusions: a test run rewrites __pycache__ on every
        # pass and `uv build` creates and removes egg-info, so a narrower
        # filter here rebuilds dist/ constantly without changing a shipped
        # byte.
        assert "-not -path '*/__pycache__*'" in dirs
        assert "-not -path '*.egg-info*'" in dirs

    def test_no_recipe_sets_shell_options_on_a_line_of_its_own(self) -> None:
        """Without `.ONESHELL` each recipe line runs in its own `/bin/sh`.

        A `set -eu;` line with no `\\` continuation sets the options in a shell
        that exits at once, so it binds none of the lines after it.
        """
        text = _makefile_text()
        assert ".ONESHELL" not in text
        offenders = re.findall(r"(?m)^\t[@-]*set -\w+;?[ \t]*$", text)
        assert not offenders, offenders

    def test_makefile_is_sequential(self) -> None:
        """Targets that share dist/ must not run concurrently under `make -j`.

        `build` deletes dist/*.whl, dist/*.tar.gz, dist/*.buildinfo and
        dist/*.cdx.json before it builds; `sbom` writes dist/rebrew.cdx.json;
        `sdist-check` and `smoke-wheel` read the wheel `build` leaves there.
        Make orders prerequisites only by dependency, never by position on the
        line, so without .NOTPARALLEL a `make -j pr-check` deleted the BOM it
        had just generated (the failure test_sbom_outlives_every_later_build
        exists for) and raced the phony `build` against the recursive one
        behind dist/rebrew.buildinfo.
        """
        text = _makefile_text()
        assert ".NOTPARALLEL:" in text

    def test_shipped_wheel_is_built_from_the_source_tree(self) -> None:
        """`make sdist-check` must compare two independently built wheels.

        Bare `uv build` builds the wheel *from the sdist it just wrote*, so
        the shipped wheel and the sdist-check wheel shared an input.  A
        MANIFEST.in prune that dropped a runtime file then removed it from
        both, and the gate meant to catch exactly that stayed green on a
        wheel missing `agent-skills/`.  Two `uv build` calls, one per format,
        each from the source tree, restore the independence.
        """
        text = _makefile_text()
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# CycloneDX", 1)[0]
        invocations = re.findall(r"(?m)^\t+uv build (?P<flags>.*)$", build)
        assert len(invocations) == 2, build
        assert any("--sdist" in flags for flags in invocations), invocations
        assert any("--wheel" in flags for flags in invocations), invocations
        # Neither call may name an sdist as its input.
        assert not any(".tar.gz" in flags for flags in invocations), invocations
        # Hermetic build env: `--offline` keeps a cold cache from fetching
        # build deps from live PyPI (the constraints already pin them),
        # `--no-sources` stops the build from resolving the sibling
        # `resembl` path dep out of this checkout, and
        # `--no-create-gitignore` keeps `uv` from dropping a `.gitignore`
        # side effect into `dist/`.
        for flags in invocations:
            assert "--offline" in flags, flags
            assert "--no-sources" in flags, flags
            assert "--no-create-gitignore" in flags, flags
            # `--managed-python` alone left the patch to discovery
            # (.python-version, else an ambient UV_PYTHON / active venv):
            # an explicit `--python $(PYTHON_PIN)` pins the isolated build
            # env to the same interpreter UV_RUN_TOOLS and buildinfo record.
            assert "--python $(PYTHON_PIN)" in flags, flags

    def test_sdist_check_does_not_rebuild_over_the_sbom(self) -> None:
        """`sdist-check` must not re-run `build` and wipe dist/.

        `build` is phony and opens by deleting dist/*.whl, dist/*.tar.gz,
        dist/*.buildinfo and dist/*.cdx.json.  The CI package job runs
        `make sdist-check` as its own invocation after `make sbom`, so a
        `sdist-check: build` prerequisite rebuilt the tree and dropped the
        SBOM and buildinfo the upload step requires (`if-no-files-found:
        error` then fails, or an upload without them ships).  Depending on
        the buildinfo file triggers a rebuild when it is missing or stale.
        """
        text = _makefile_text()
        assert _makefile_prereqs("sdist-check") == {"dist/rebrew.buildinfo", "ensure-uv"}
        assert "dist/rebrew.buildinfo:" in text, (
            "dist/rebrew.buildinfo needs a rule that rebuilds it when it is missing or stale"
        )
        # `build` must still clean dist/ itself; that makes the file
        # rule above the right trigger.
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# CycloneDX", 1)[0]
        assert "dist/*.cdx.json" in build

    def test_pr_check_builds_before_both_dist_consumers(self) -> None:
        """`pr-check` runs the targets itself, so the order is its own doing.

        `build` clears `dist/` and produces the inputs for `sdist-check`
        and `sbom`. The old phony `build` prerequisite on `sdist-check`
        deleted the BOM when it ran after `sbom`. The current file
        prerequisite triggers a rebuild if buildinfo is missing or stale.
        Running `sbom` last leaves the BOM in `dist/`.
        """
        text = _makefile_text()
        match = re.search(r"(?m)^pr-check:(?P<deps>[^\n]*)$", text)
        assert match is not None
        deps = match.group("deps").split()
        assert deps.index("build") < deps.index("sdist-check")
        assert deps.index("build") < deps.index("sbom")

    def test_package_smoke_honors_lockfile(self) -> None:
        """Wheel smoke-install must not resolve runtime deps from live PyPI.

        ``uv pip install dist/*.whl`` ignores ``uv.lock``; the package job
        syncs locked deps with ``--no-install-project`` then overlays the
        wheel with ``--no-deps``.  The build itself must go through
        ``make build`` so buildinfo / locale knobs cannot drift from the
        Makefile, and the smoke install through ``make smoke-wheel`` for the
        same reason.
        """
        text = _ci_yml_text()
        package_job = text.split("\n  package:\n", 1)[1].split("\n  cli-contract:\n", 1)[0]
        assert "make build" in package_job
        assert "setuptools=80.10.2" not in package_job
        assert "make smoke-wheel" in package_job
        # The recipe lives in the Makefile only: the two copies drifted
        # before, so an inline `uv venv` / `uv sync` is a regression.
        assert "uv venv .venv-pkg" not in package_job
        assert ".venv-pkg/bin/python" not in package_job
        recipe = _makefile_text().split("\nsmoke-wheel:", 1)[1].split("\n#", 1)[0]
        assert "ci_uv_sync.sh --frozen --no-dev --no-default-groups --no-install-project" in recipe
        assert "uv pip install --python .venv-pkg --no-deps --no-index" in recipe
        assert "dist/rebrew.buildinfo" in package_job
        # Repro check rebuilds through `make build` at another path (no
        # re-inlined recipe) and must not hide a failing build behind `tail`.
        # The reproducibility check itself is pinned in
        # test_repro_tree_is_removed_on_every_exit_path /
        # test_repro_check_runs_from_the_makefile, which read the Makefile.
        assert "uv build" not in package_job
        assert "| tail" not in package_job

    def test_version_independent_gates_run_on_one_matrix_entry(self) -> None:
        """Fixture freshness and the idempotency sweep read the tree, not the
        interpreter, so running them on both matrix entries doubles their cost
        for a result that cannot differ.  Same posture as the coverage floor.
        """
        test_job = _ci_yml_text().split("\n  test:\n", 1)[1].split("\n  pre-commit:\n", 1)[0]
        steps = test_job.split("\n      - name: ")[1:]
        assert steps, "no steps in the test job"
        pinned = _python_version_text().strip()
        for target in (
            "make gen-fixtures-check",
            "make gen-dispatch-schema-check",
            "make idempotency-check",
        ):
            step = next(block for block in steps if target in block)
            assert f"if: matrix.python-version == '{pinned}'" in step, step

    def test_repro_tree_is_removed_on_every_exit_path(self) -> None:
        """A failed reproducibility check must not leave the second tree behind.

        A hash mismatch exits non-zero and ends the recipe, so a trailing
        ``rm -rf`` never runs and the extracted source copy under
        ``.scratch/rebuild`` outlives it. An EXIT trap covers the build
        failure, the mismatch, and the happy path alike.
        """
        text = _makefile_text()
        recipe = re.search(
            r"(?m)^build-repro:.*?^\t@set -eu; \\$(?P<body>.*?)(?=\n\n)",
            text,
            re.DOTALL,
        )
        assert recipe is not None, "build-repro target not found"
        body = recipe.group("body")
        assert 'trap \'rm -rf -- "$$repro"; rm -f -- "$$archive"\' EXIT' in body
        # The trap is armed before the tree is created, and the literal
        # trailing rm is gone (the trap replaced it).
        assert body.index("trap ") < body.index('mkdir -p "$$repro"')
        assert body.count("rm -rf") == 2, (
            "the trap and the pre-extract clean are the only removals; a trailing "
            "rm -rf is what the trap replaced"
        )
        # umask must apply to the extract. Set after tar, it never reaches
        # the source modes setuptools copies into the wheel.
        assert re.search(
            r"umask 077; \\\n\trm -rf \"\$\$repro\"; \\\n\trm -f \"\$\$archive\"; \\\n"
            r"\tmkdir -p \"\$\$repro\"; \\\n"
            r"\tgit archive --worktree-attributes --format=tar --output=\"\$\$archive\" HEAD; \\\n"
            r"\ttar --no-same-owner --no-same-permissions -x -C \"\$\$repro\" -f \"\$\$archive\"",
            body,
        )
        # A pipeline would hide a mid-stream `git archive` failure: `set -e`
        # in a POSIX shell only sees the last command, so tar would extract
        # the partial tree and the hash diff would blame the build.
        assert "git archive HEAD | tar" not in body
        # The scratch archive lives beside the tree, not inside it, so the
        # second build never sees a file the first checkout does not have.
        assert "$$archive" in body
        assert 'archive="$$repro.tar"' in body
        # The second build has no .git of its own, so the epoch travels in
        # the environment; a different path, TZ and locale come with it.
        # PYTHONHASHSEED=0 matches the first build's pin: without it the
        # comparison pits a hash-seeded build against a random-seed one, so
        # any hash-order leak false-fails the gate (or, if the first build
        # happened to draw the same seed, silently passes).
        assert (
            "SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=Asia/Tokyo LC_ALL=C.UTF-8 "
            "PYTHONHASHSEED=0" in body
        )

    def test_repro_refuses_a_dirty_tree(self) -> None:
        """A dirty tree makes the hash diff report a failure that is not one.

        The second source tree is a `git archive HEAD` copy, so with
        uncommitted edits dist/ and the copy are built from different sources:
        the archives differ by definition and the recipe printed
        "ERROR: .whl is not reproducible", naming a build defect where the
        only fault is the working tree. The guard runs before the copy is
        extracted, and before `build` can drop the existing dist/.
        """
        text = _makefile_text()
        recipe = re.search(
            r"(?m)^build-repro:.*?^\t@set -eu; \\$(?P<body>.*?)(?=\n\n)",
            text,
            re.DOTALL,
        )
        assert recipe is not None, "build-repro target not found"
        body = recipe.group("body")
        guard = 'if git rev-parse --git-dir >/dev/null 2>&1 && [ -n "$$(git status --porcelain)" ]'
        assert guard in body
        assert body.index(guard) < body.index("git archive --worktree-attributes")
        # The offending paths are named, or the contributor cannot tell what
        # to commit.
        assert "git status --porcelain >&2" in body
        assert "exit 1" in body[body.index(guard) : body.index("trap ")]

    def test_repro_mismatch_names_the_differing_members(self) -> None:
        """Two hashes say the artifact drifted; not what in it.

        A reproducibility failure is only actionable once the differing member
        is known, and the usual causes (an unnormalized timestamp, an unsorted
        entry, an embedded build path) are what diffoscope prints in one run.
        The gate stays dependency-free: the tool is consulted only on the
        failure path and its absence is a hint, never a skip of the diff.
        """
        text = _makefile_text()
        recipe = re.search(
            r"(?m)^build-repro:.*?^\t@set -eu; \\$(?P<body>.*?)(?=\n\n)",
            text,
            re.DOTALL,
        )
        assert recipe is not None, "build-repro target not found"
        body = recipe.group("body")
        mismatch = body.index("is not reproducible")
        branch = body[mismatch : body.index("exit 1", mismatch)]
        assert "command -v diffoscope" in branch
        assert 'diffoscope "$$f" "$(BUILD_REPRO_DIR)/$$f" >&2 || true' in branch
        # The copy builds into its own dist/, so the counterpart path is the
        # scratch tree prefixed to the same relative path. Stripping dist/
        # points diffoscope at a file that is absent.
        assert "${f#dist/}" not in branch
        # diffoscope's exit status is not the gate's verdict; the mismatch is,
        # so a diffoscope failure must not mask it or hide it.
        assert "|| true" in branch
        assert "install diffoscope" in branch

    def test_repro_drops_ambient_git_env_before_archiving(self) -> None:
        """``git archive HEAD`` must archive this tree, not the ambient one.

        Pre-commit hooks export GIT_DIR/GIT_WORK_TREE; without the unset the
        archive (and the dirty check) resolve against that other repository,
        so the comparison builds a different tree and blames the build.
        """
        text = _makefile_text()
        recipe = re.search(
            r"(?m)^build-repro:.*?^\t@set -eu; \\$(?P<body>.*?)(?=\n\n)",
            text,
            re.DOTALL,
        )
        assert recipe is not None, "build-repro target not found"
        body = recipe.group("body")
        assert body.index("unset GIT_DIR") < body.index("git archive")
        assert body.index("unset GIT_DIR") < body.index("git status --porcelain")

    def test_repro_compares_the_buildinfo_manifest(self) -> None:
        """The provenance record ships, so the second build must reproduce it.

        dist/rebrew.buildinfo is the one file in dist/ whose bytes are not the
        source tree: `build` writes the toolchain versions, the environment
        knobs, and the artifact digests into it.  Both archive hashes can be
        equal while a `build` edit dropped a line from the manifest, and the
        released record would then claim a pin the build no longer sets.
        source-commit and source-dirty are excluded because the copy is a
        `git archive` extraction with no .git of its own and records `n/a`.
        """
        text = _makefile_text()
        recipe = re.search(
            r"(?m)^build-repro:.*?^\t@set -eu; \\$(?P<body>.*?)(?=\n\n)",
            text,
            re.DOTALL,
        )
        assert recipe is not None, "build-repro target not found"
        body = recipe.group("body")
        for key in ("source-commit", "source-dirty"):
            assert f"/^{key}=/d" in body, key
        assert '"$$repro"/dist/rebrew.buildinfo' in body
        # The verdict is the shell's own string comparison, so the gate still
        # works on a host without cmp(1); the unified diff is a failure-path
        # courtesy like diffoscope, and `diff` exits 1 on "differences found",
        # so its status is discarded and its absence reported separately.
        assert 'if [ "$$first" != "$$second" ]; then' in body
        branch = body[body.index(".buildinfo is not reproducible") :]
        branch = branch.split("exit 1")[0]
        assert "command -v diff" in branch
        assert "diff -u" in branch
        assert "|| true" in branch
        assert "install diffutils" in branch
        # The scratch copies live inside the repro tree the EXIT trap removes.
        assert '"$$repro/buildinfo.first"' in body
        assert '"$$repro/buildinfo.second"' in body

    def test_repro_check_runs_from_the_makefile(self) -> None:
        """CI calls the target: an inline recipe is a gate no contributor can run.

        The package job's reproducibility step used to inline the whole
        `git archive` / rebuild / hash-diff sequence in YAML, so a
        non-reproducible artifact surfaced only after the push. The step now
        exports the commit epoch and runs the target, and ``pr-check`` runs it
        with everything else.
        """
        package_job = (
            _ci_yml_text().split("\n  package:\n", 1)[1].split("\n  cli-contract:\n", 1)[0]
        )
        step = next(
            block for block in package_job.split("\n      - name: ") if "make build-repro" in block
        )
        assert "git archive" not in step.split("run:", 1)[1], "the recipe is inlined in CI again"
        # The copy has no .git, so the second build needs the epoch from the
        # environment; the Makefile default cannot supply it.
        assert "SOURCE_DATE_EPOCH=" in step
        assert "export SOURCE_DATE_EPOCH" in step
        pr_check = re.search(r"(?m)^pr-check:(?P<deps>[^\n]*)$", _makefile_text())
        assert pr_check is not None
        assert "build-repro" in pr_check.group("deps").split()

    def test_no_recipe_comment_swallows_the_rest_of_its_line(self) -> None:
        """A `#` line inside a backslash-continued recipe eats the code after it.

        Make hands the joined recipe to one shell, so a recipe line beginning
        with `#` comments out everything up to the newline of the last physical
        line it was continued into.  `release-check` carried its "notes split
        across the two headings" comment there, so the `UNREL=$$(awk ...)`
        assignment and the `[ -n "$$UNREL" ]` check built on it were skipped
        and the target died on an unbound variable instead of naming the
        changelog problem.  Keep recipe prose in a comment above the target.
        """
        offenders = [
            f"{i}: {line.strip()}"
            for i, line in enumerate(_makefile_text().splitlines(), 1)
            if line.startswith("\t#")
        ]
        assert not offenders, (
            "comment inside a continued recipe; move it above the target: " + "; ".join(offenders)
        )

    def test_buildinfo_version_matches_the_artifacts_it_sits_beside(self) -> None:
        """The manifest must not name a version dist/ does not carry.

        ``dist/rebrew.buildinfo`` is the record a third party rebuilds from, and
        every dist/ consumer (``sdist-check``, ``smoke-wheel``, the CI upload)
        locates the artifacts by name.  The recipe parsed ``__version__`` for
        the ``version=`` line without checking it against what the build left
        in dist/, so a stale build cache or egg-info shipped
        ``rebrew-<old>-*.whl`` next to a manifest claiming the new version and
        every gate stayed green on the wrong pair.
        """
        build = _makefile_text()
        build = build.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        version_line = next(
            line for line in build.splitlines() if line.strip().startswith("ver=$$(")
        )
        assert "src/rebrew/__init__.py" in version_line
        after = build.split(version_line, 1)[1]
        assert "set -- dist/rebrew-$$ver-*.whl" in after
        assert '[ -f "dist/rebrew-$$ver.tar.gz" ]' in after
        # Both checks must precede the move that publishes the manifest, so a
        # mismatch fails the build instead of recording it.
        assert after.index("dist/rebrew-$$ver.tar.gz") < after.index(
            'mv -f "$$tmpinfo" dist/rebrew.buildinfo'
        )

    def test_buildinfo_is_published_atomically(self) -> None:
        """A half-written manifest reads as an up-to-date dist/ and hides staleness.

        ``dist/rebrew.buildinfo`` is the file target ``sdist-check``,
        ``smoke-wheel`` and ``build-repro`` depend on, so anything left at
        that path after a failed run makes make skip the rebuild and the three
        gates verify the *previous* tree's artifacts.  Redirecting the block
        straight into it truncated the manifest in place: a run that died
        between the first and last ``echo`` left a file that existed, was
        newer than every build input, and described nothing.  Write to a
        sibling temp file, move it into place, and let the trap take the temp
        back on every exit path.
        """
        build = _makefile_text()
        build = build.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        assert '} > "$$tmpinfo"; \\' in build
        assert 'mv -f "$$tmpinfo" dist/rebrew.buildinfo' in build
        # The move is its own statement: as the tail of an `&&` list the whole
        # group would be exempt from `set -e`.
        assert '> "$$tmpinfo"; \\\n\tmv -f' in build
        # Nothing may truncate the published path directly any more.
        assert "> dist/rebrew.buildinfo" not in build
        # A failed run leaves no temp file behind either.
        assert "trap 'rm -f \"$$tmpinfo\"' EXIT" in build
        assert build.index("trap 'rm -f") < build.index('} > "$$tmpinfo"')

    def test_buildinfo_toolchain_lines_cannot_report_a_failed_command_as_empty(self) -> None:
        """A command substitution inside an ``echo`` argument hides its failure.

        ``echo "python=$$(...)"`` succeeds whatever the substitution did: a
        host with no managed interpreter got ``python=`` and an otherwise
        complete manifest, and ``set -e`` never saw the failure.  An
        assignment takes the command's exit status, so both toolchain
        versions are captured before the block of echoes.
        """
        build = _makefile_text()
        build = build.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        assert "uv_ver=$$(uv --version); \\" in build
        assert (
            'py_ver=$$("$$(uv python find --managed-python --offline $(PYTHON_PIN))" --version); \\'
            in build
        )
        block = build.split('echo "name=rebrew"', 1)[1]
        echo_lines = [line for line in block.splitlines() if line.lstrip().startswith("echo ")]
        # Non-vacuity: an emptied echo block passed the loop without
        # checking a single line for a hidden command substitution.
        assert echo_lines, "buildinfo echo block is empty; loop would check nothing"
        for line in echo_lines:
            assert "uv --version" not in line
            assert "uv python find" not in line

    def test_buildinfo_records_no_host_path(self) -> None:
        """Every buildinfo line is host-independent; `build-repro` compares it byte-for-byte across paths.

        ``BUILD_PATH_PREFIX_MAP=``'s value is the one line that names the
        checkout ($(CURDIR)): recording it verbatim ships the build host's
        path in an attested artifact and fails the manifest compare at any
        second path.  The build env still carries the real map; only the
        recorded line is a placeholder.
        """
        build = _makefile_text()
        build = build.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        assert 'echo "BUILD_PATH_PREFIX_MAP=<build-dir>=."' in build
        assert 'echo "RUSTFLAGS=--remap-path-prefix=<build-dir>=."' in build
        assert 'echo "ZERO_AR_DATE=1"' in build
        assert "$(CURDIR)=." not in build.split('echo "name=rebrew"', 1)[1]

    def test_tools_helpers_run_on_the_pinned_interpreter(self) -> None:
        """``uv run --no-project`` takes the first interpreter it finds.

        With no ``--python``, uv runs an activated venv, a parent checkout's
        ``.venv`` or ``/usr/bin/python3``.  ``normalize_sdist.py`` rewrites the
        archives with that interpreter's zlib, so a host on another patch could
        ship bytes the ``python=`` line in ``dist/rebrew.buildinfo`` does not
        describe.  Version alone is not the pin either: a system 3.15.3 reports
        the same string with a different zlib, so every artifact-path uv call
        (build, run, venv, python find) also passes ``--managed-python`` -- the
        uv-managed CPython CI installs and buildinfo now records.  Every
        ``--no-project`` invocation goes through
        ``$(UV_RUN_TOOLS)``, which pins ``--python`` to ``.python-version``, the
        same pin ``uv build`` resolves its isolated build env from.
        """
        text = _makefile_text()
        assert "PYTHON_PIN := $(shell cat .python-version)" in text
        assert (
            "UV_RUN_TOOLS := uv run --no-project $(UV_RUN_MANAGED) --python $(PYTHON_PIN)" in text
        )
        assert "UV_RUN_MANAGED := --managed-python --offline" in text
        assert "$(shell cat .python-version)" not in text.split("UV_RUN_TOOLS :=", 1)[1]
        recipes = text.split("help:\n", 1)[1]
        invocations = re.findall(r"(?m)^\s*(?P<cmd>[^#\n]*\$\(UV_RUN_TOOLS\)[^\n]*)$", recipes)
        assert len(invocations) >= 3, invocations
        # No recipe may spell the runner out again: that is how an unpinned
        # `uv run --no-project python …` sneaks back in.
        assert "uv run --no-project" not in recipes
        # The manifest records the pinned interpreter, not whatever
        # `uv python find` discovers beside the checkout.
        assert "uv python find --managed-python --offline $(PYTHON_PIN)" in text
        assert "uv python find)" not in text
        # Same version string can carry a different zlib (see .python-version
        # comment): record it and bind it in verify-dist, or `python=` alone
        # describes bytes the shipped archives do not have.
        assert 'echo "python-zlib=$$zlib_ver"' in text
        assert "rec python-zlib" in text
        assert (
            "-u UV_PYTHON_INSTALL_DIR" in text
            and "uv python find --managed-python --offline" in text
        )
        # A missing pinned interpreter probes as n/a; verify-dist names that
        # cause instead of reporting a bare recorded-vs-n/a mismatch.
        assert "pinned managed interpreter $(PYTHON_PIN) not found offline" in text

    def test_makefile_build_writes_buildinfo_and_cleans_residue(self) -> None:
        text = _makefile_text()
        assert "dist/rebrew.buildinfo" in text
        assert "rm -rf build .venv-buildseed rebrew.egg-info" in text
        # Clean before building too: setuptools packs leftover build/lib files
        # into the wheel.
        assert text.index("rm -rf build .venv-buildseed rebrew.egg-info") < text.index(
            "uv build --sdist --managed-python --python $(PYTHON_PIN) --offline"
            " --no-sources --no-create-gitignore --out-dir dist"
        )
        # Cold-cache seeding (mirrors the package job's two-step install):
        # `uv build --offline` cannot fetch the managed interpreter or the
        # pinned backend, so a fresh clone's `make build` failed with
        # "No interpreter found" unless setup had warmed the default cache.
        # The seed installs build-constraints by hash once, then proves the
        # same install succeeds offline, before either `uv build` line.
        seed = "uv venv --managed-python --python $(PYTHON_PIN) --clear .venv-buildseed"
        assert seed in text
        assert (
            "uv pip install --python .venv-buildseed/bin/python"
            " --default-index https://pypi.org/simple --require-hashes"
            " -r build-constraints.txt" in text
        )
        assert "uv pip install --offline --reinstall" in text
        assert "rm -rf .venv-buildseed" in text
        # `make clean` must drop the seed venv a killed build leaves
        # behind (build removes it on success and at its own start, but
        # an interrupted run's residue otherwise survives every clean).
        clean_recipe = text.split("\nclean:\n", 1)[1].split("\n\n", 1)[0]
        assert ".venv-buildseed" in clean_recipe
        assert text.index(seed) < text.index(
            "uv build --sdist --managed-python --python $(PYTHON_PIN) --offline"
        )
        # The seed runs under the same scrubbed env as the builds:
        # UV_CACHE_DIR unset, so it populates the default cache the
        # offline builds read (verified in the /tmp cold-tree build).
        assert text.count("env -u CPATH") >= 3
        # setuptools pin must be read from pyproject.toml, not hardcoded;
        # otherwise bumping build-system.requires leaves a lying buildinfo.
        assert "setuptools=80.10.2" not in text
        # The pin is read from pyproject at build time via this exact sed
        # (repeated in buildinfo, constraints check, and release gate).
        # The old `or "setuptools=="` fallback passed on the comment
        # `setuptools= is parsed ... requires = ["setuptools==…"]` even
        # if every sed extraction were deleted and the buildinfo lied.
        assert text.count(r"setuptools==\(") >= 2, (
            "setuptools pin must be extracted from pyproject in build + gate"
        )
        # The buildinfo writer and the provenance gate must fail loud on
        # an empty pin (a sed|head pipeline under dash masks sed's exit),
        # or dist/rebrew.buildinfo ships `setuptools=` and verify-dist
        # reports OK against a build that never recorded the pin.
        assert '[ -n "$$st" ]' in text, "buildinfo writer must reject empty setuptools pin"
        assert 'check setuptools "$$RECORDED" "$$pyproject_pin"' in text, (
            "provenance gate must compare the setuptools pin unconditionally"
        )
        assert 'if [ -n "$$pyproject_pin" ]' not in text, (
            "provenance gate must not skip the setuptools check on empty pin"
        )
        assert "python-version=" in text
        assert "source-commit=" in text
        assert "source-dirty=" in text
        assert 'echo "PYTHONDONTWRITEBYTECODE=1"' in text, (
            "buildinfo must record PYTHONDONTWRITEBYTECODE so a rebuild "
            "from the manifest pins the same source-only build"
        )

    def test_build_pins_umask_for_the_files_it_writes_itself(self) -> None:
        """Every shell ``build`` runs sets umask 022, not just the uv build lines.

        ``umask 022 && uv build …`` only ever covered the command it was
        attached to, so ``dist/`` and the ``{ … } > "$tmpinfo"`` block that
        writes ``dist/rebrew.buildinfo`` kept whatever umask the caller had.
        The manifest records ``umask=022`` three lines above its own ``echo``,
        and it is the file a third party rebuilds from, so on a host running
        umask 002 it shipped 0664 and contradicted the environment it claimed
        to record.  A leading ``umask 022;`` on each recipe shell covers the
        whole recipe, the archives included.
        """
        text = _makefile_text()
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        shells = re.findall(r"(?m)^\t@(?:umask 022; )?set -eu; \\$", build)
        assert len(shells) == 2, build
        assert not re.search(r"(?m)^\t@set -eu; \\$", build), (
            "a build recipe shell starts without umask 022"
        )
        # The dist/ directory itself is created by a separate recipe line;
        # that line runs under `set -eu` so a failed mkdir/rm cannot fall
        # through to a build over stale dist/ contents.
        assert "\t@set -eu; umask 022 && mkdir -p dist" in build
        assert "rm -f dist/*.whl dist/*.tar.gz dist/*.buildinfo dist/*.cdx.json" in build
        # A umask attached to one command does not reach the next; the two
        # `uv build` lines now inherit it from the recipe shell.
        assert "umask 022 && SOURCE_DATE_EPOCH" not in build

    def test_buildinfo_block_unsets_ambient_git_and_python_env(self) -> None:
        """The manifest shell must drop ambient GIT_*/PYTHON* before git/uv.

        The uv build and SBOM lines run under ``env -u`` neutralization, but
        the buildinfo block runs ``git status``/``git rev-parse`` and
        ``uv python find`` bare: a hook-exported GIT_DIR pointed the
        recorded source-commit at another tree while the manifest claimed
        ``ambient-env=neutralized``.  The unset loop must precede them.
        """
        text = _makefile_text()
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        unset_at = build.index('unset "$$v"')
        assert unset_at < build.index("git status --porcelain")
        assert unset_at < build.index("uv python find")
        for name in ("GIT_DIR", "GIT_WORK_TREE", "PYTHONPATH"):
            assert name in build[:unset_at], name

    def test_makefile_rejects_invalid_source_date_epoch_at_parse_time(self) -> None:
        """A set-but-invalid SOURCE_DATE_EPOCH must fail before any build work.

        Previously ``make build`` accepted e.g. ``SOURCE_DATE_EPOCH=abc``:
        the full uv build ran, then normalize_sdist.py rejected it deep in
        the recipe, and ``verify-dist`` comparing the same bad string on
        both sides would pass. The Makefile now validates decimal/range at
        parse time (the same 0..253402300799 bound the tools enforce), so
        every target refuses immediately with a named error.
        """
        text = _makefile_text()
        assert "_SOURCE_DATE_EPOCH_BAD" in text
        assert (
            "253402300799"
            in text.split("_SOURCE_DATE_EPOCH_GT", 1)[0].rsplit("SOURCE_DATE_EPOCH", 1)[0]
            or "_SOURCE_DATE_EPOCH_GT" in text
        )

        def run(epoch: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["make", "-n", "build", f"SOURCE_DATE_EPOCH={epoch}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=ROOT,
                timeout=60,
                check=False,
            )

        for bad in ("abc", "-1", "12.5", "2026-01-01", "253402300800", "999999999999999999"):
            result = run(bad)
            assert result.returncode != 0, (bad, result.stdout + result.stderr)
            assert "SOURCE_DATE_EPOCH must be decimal seconds" in result.stderr, (
                bad,
                result.stdout + result.stderr,
            )
        for good in ("0", "1", "253402300799", "0007"):
            result = run(good)
            assert result.returncode == 0, (good, result.stdout + result.stderr)

    def test_epoch_resolution_unsets_ambient_git_env(self) -> None:
        """The parse-time epoch `git log` must drop ambient GIT_* too.

        Artifact recipes neutralize their own shells with `env -u GIT_*`, but
        `SOURCE_DATE_EPOCH ?=` expands at Makefile parse time, before any
        recipe shell exists.  A hook-exported GIT_DIR therefore resolved the
        epoch from another tree (or 0 for a bogus one) while the recipes
        correctly built this tree, so the recorded knobs described a stamp
        the artifacts were not normalized with.
        """
        text = _makefile_text()
        line = next(ln for ln in text.splitlines() if ln.startswith("SOURCE_DATE_EPOCH ?="))
        assert "env -u GIT_DIR -u GIT_WORK_TREE" in line
        assert "git log -1 --pretty=%ct" in line
        # A tree with no .git falls back to fixed epoch 0, never a
        # file mtime: a plain copy/extract carries copy time, so the
        # mtime stamp would vary with extraction, not content.
        assert "stat -c %Y pyproject.toml" not in line
        assert "stat -f %m pyproject.toml" not in line

    def test_sbom_written_with_a_pinned_umask(self) -> None:
        """The BOM ships beside the wheel, so its mode is not the caller's.

        ``generate_sbom.py`` writes through ``Path.write_text``, which applies
        the caller's umask, and CI uploads ``dist/rebrew.cdx.json`` with the
        wheel, the sdist and the buildinfo.  A 0664 inventory next to a 0644
        wheel is the same provenance inconsistency the buildinfo had: the
        artifact's bytes stop depending only on ``make build``.
        """
        text = _makefile_text()
        sbom = text.split("\nsbom: warn-uv-version\n", 1)[1].split("\n\n", 1)[0]
        assert "\t@umask 022 && mkdir -p dist" in sbom
        assert (
            "@set -eu; umask 022 && env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH -u GCC_EXEC_PREFIX -u COMPILER_PATH -u LIBRARY_PATH -u C_COMPILER_PATH -u GCC_COMPARE_DEBUG -u GCC_COMPARE_DEBUG_SECOND -u CFLAGS -u CPPFLAGS -u LDFLAGS -u CXXFLAGS -u CC -u CXX -u CPP -u AR -u LD -u NM -u RANLIB -u PKG_CONFIG_PATH -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_SYSROOT_DIR -u TARGET_CC -u TARGET_CXX -u TARGET_AR -u HOST_CC -u HOST_CXX -u HOST_AR -u CMAKE_ARGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_TARGET -u CARGO_TARGET_DIR -u CARGO_INCREMENTAL -u CARGO_PROFILE_RELEASE_OPT_LEVEL -u CARGO_PROFILE_RELEASE_DEBUG -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS -u CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS -u CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS -u CARGO_PROFILE_RELEASE_PANIC -u CARGO_PROFILE_RELEASE_INCREMENTAL -u CARGO_PROFILE_RELEASE_RUSTFLAGS -u RUSTC -u RUSTDOC -u RUSTDOCFLAGS -u CARGO_HOME -u RUSTUP_HOME -u PYTHONPATH -u PYTHONHOME -u PYTHONSTARTUP -u PYTHONOPTIMIZE -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_PREFIX -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_GRAFT_FILE -u GIT_IMPLICIT_WORK_TREE -u GIT_NO_REPLACE_OBJECTS -u GIT_REPLACE_REF_BASE -u GIT_SHALLOW_FILE -u UV_BUILD_CONSTRAINT -u UV_CACHE_DIR -u UV_CONFIG_FILE -u UV_CONSTRAINT -u UV_DEFAULT_INDEX -u UV_EXCLUDE_NEWER -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_FORK_STRATEGY -u UV_INDEX -u UV_INDEX_STRATEGY -u UV_INDEX_URL -u UV_LINK_MODE -u UV_MANAGED_PYTHON -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_PACKAGE -u UV_NO_CACHE -u UV_NO_MANAGED_PYTHON -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_VERIFY_HASHES -u UV_PRERELEASE -u UV_PROJECT -u UV_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_REQUIRE_HASHES -u UV_RESOLUTION -u UV_SYSTEM_CERTS -u UV_WORKING_DIR -u UV_BREAK_SYSTEM_PACKAGES -u UV_COMPILE_BYTECODE -u UV_ENV_FILE -u UV_EXCLUDE -u UV_FROZEN -u UV_INSECURE_HOST -u UV_ISOLATED -u UV_KEYRING_PROVIDER -u UV_LOCKED -u UV_NO_DEV -u UV_NO_EDITABLE -u UV_NO_ENV_FILE -u UV_NO_GROUP -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_PROGRESS -u UV_NO_PROJECT -u UV_NO_SYNC -u UV_OFFLINE -u UV_OVERRIDE -u UV_PYTHON_INSTALL_DIR -u UV_SYSTEM_PYTHON -u UV_TORCH_BACKEND -u UV_VENV_CLEAR -u UV_VENV_SEED -u UV_DEV -u UV_NO_DEFAULT_GROUPS -u UV_PYTHON_PREFERENCE -u UV_VENV_RELOCATABLE -u UV_TOOL_DIR BUILD_PATH_PREFIX_MAP=$(CURDIR)=. SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 $(UV_RUN_TOOLS) python tools/generate_sbom.py -o dist/rebrew.cdx.json"
            in sbom
        )

    def test_buildinfo_records_the_artifacts_and_the_lock_it_ships_with(self) -> None:
        """The manifest must name the bytes beside it, not only the knobs.

        ``dist/rebrew.buildinfo`` travels with the wheel, the sdist and the
        SBOM.  It recorded the build-backend pin but neither ``uv.lock`` (the
        input the SBOM inventories and the smoke install resolves) nor the
        sha256 of the two archives, so a consumer holding the artifacts could
        not tell whether the provenance described them, and a rebuild attempt
        had no lock to reproduce the dependency set from.
        """
        text = _makefile_text()
        for key in ("uv-lock-sha256=", "wheel-sha256=", "sdist-sha256=", "sbom-sha256="):
            assert f'echo "{key}' in text, key
        assert "lksum=$$(sha uv.lock)" in text
        # The hashes must be taken after normalize_sdist.py rewrites both
        # archives, or the manifest describes bytes that never shipped.
        normalize = text.index("tools/normalize_sdist.py dist/*.tar.gz dist/*.whl")
        assert normalize < text.index("wheelsum=$$(sha")
        assert normalize < text.index("sdistsum=$$(sha")
        # `build` clean-deletes dist/*.cdx.json, so it must regenerate the
        # SBOM itself (same scrubbed line as `make sbom`) before hashing it;
        # otherwise sbom-sha256 could only ever name a leftover from an
        # earlier `make sbom`.
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        assert "tools/generate_sbom.py -o dist/rebrew.cdx.json" in build
        assert build.index("tools/normalize_sdist.py") < build.index(
            "sbomsum=$$(sha dist/rebrew.cdx.json)"
        )
        # CI's package job runs the target that re-reads them; see
        # test_verify_dist_compares_the_manifest_to_the_files_on_disk.
        package_job = _ci_yml_text()
        assert "make verify-dist" in package_job

    def test_buildinfo_records_the_rust_toolchain(self) -> None:
        """The manifest named uv/python/setuptools but no Rust toolchain.

        A host without a python-flirt wheel builds that extension from
        its sdist with cargo (`make setup`/`smoke-wheel` need it), so the
        Rust compiler is part of the build environment a rebuild must
        repeat.  Recording only `python=` left that half unrecorded:
        a consumer could not attempt a faithful rebuild, and a drifted
        rustc changed the fallback bytes with no line naming it.  The
        captures fall back to `n/a`, so a Python-only build never fails
        or records an empty value for a missing toolchain.
        """
        text = _makefile_text()
        build = text.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        for var in ("rust_ver", "cargo_ver", "rustup_ver", "maturin_ver"):
            assert var + "=$$(("[:-1] in build, var
            assert "|| echo n/a" in build, var
            # `rustup --version` prints a second `info:` line, so an
            # uncapped capture spills it onto its own buildinfo line:
            # the shipped manifest is `key=value` per line (verify-dist
            # and build-repro parse it that way), and a bare spill line
            # belongs to no key. Capture the first line only, with the
            # `n/a` fallback kept for a missing or empty probe.
            assert "| head -n 1" in build, var
            assert f'[ -n "$${var}" ] || {var}=n/a' in build, var
        for key in (
            'echo "rustc=$$rust_ver"',
            'echo "rust-version=$(RUST_VERSION)"',
            'echo "cargo=$$cargo_ver"',
            'echo "rustup=$$rustup_ver"',
            'echo "maturin=$$maturin_ver"',
            'echo "maturin-version=$(MATURIN_VERSION)"',
        ):
            assert key in build, key

    @staticmethod
    def _fake_dist_tree(tmp_path: Path) -> Path:
        """A dist/ whose buildinfo describes exactly the bytes beside it.

        The real Makefile is copied in so the recipe under test is the shipped
        one; ``-o dist/rebrew.buildinfo`` keeps make from running the rule that
        would replace the manifest with a real build's.
        """
        (tmp_path / "src").mkdir()
        (tmp_path / "dist").mkdir()
        (tmp_path / "Makefile").write_text(_makefile_text(), encoding="utf-8")
        (tmp_path / "pyproject.toml").write_text(
            '[build-system]\nrequires = ["setuptools==0"]\n', encoding="utf-8"
        )
        (tmp_path / "build-constraints.txt").write_text("setuptools==0\n", encoding="utf-8")
        (tmp_path / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        wheel = tmp_path / "dist" / "rebrew-1.0-py3-none-any.whl"
        sdist = tmp_path / "dist" / "rebrew-1.0.tar.gz"
        wheel.write_bytes(b"wheel")
        sdist.write_bytes(b"sdist")
        sbom = tmp_path / "dist" / "rebrew.cdx.json"
        sbom.write_bytes(b"sbom")

        def digest(path: Path) -> str:
            return hashlib.sha256(path.read_bytes()).hexdigest()

        (tmp_path / ".python-version").write_text("3.15.3\n", encoding="utf-8")
        uv_line = (
            subprocess.run(
                ["uv", "--version"], capture_output=True, text=True, check=False
            ).stdout.strip()
            or "uv 0.14.0 x"
        )
        import zlib

        (tmp_path / "dist" / "rebrew.buildinfo").write_text(
            "name=rebrew\nversion=1.0\nSOURCE_DATE_EPOCH=0\nsetuptools=0\n"
            f"python-version=3.15.3\npython-zlib={zlib.ZLIB_VERSION}\n"
            f"uv-version=0.14.0\nuv={uv_line}\n"
            "rust-version=1.100.1\nmaturin-version=1.15.0\nrustup=rustup 1.29.3 x\n"
            "rustc=rustc 1.100.1 x\ncargo=cargo 1.100.1 x\n"
            "maturin=maturin 1.15.0 x\npython=Python 3.15.3\n"
            f"wheel-sha256={digest(wheel)}\n"
            f"sdist-sha256={digest(sdist)}\n"
            f"sbom-sha256={digest(sbom)}\n"
            f"build-constraints-sha256={digest(tmp_path / 'build-constraints.txt')}\n"
            f"uv-lock-sha256={digest(tmp_path / 'uv.lock')}\n",
            encoding="utf-8",
        )
        return wheel

    @pytest.mark.skipif(shutil.which("uv") is None, reason="the target preflights uv")
    @pytest.mark.skipif(
        subprocess.run(
            ["uv", "python", "find", "--managed-python", "--offline", "3.15.3"],
            capture_output=True,
            check=False,
        ).returncode
        != 0,
        reason="pinned managed interpreter not installed offline (make setup)",
    )
    def test_verify_dist_compares_the_manifest_to_the_files_on_disk(self, tmp_path: Path) -> None:
        """`build` writes the artifacts and the manifest together; read both back.

        Nothing re-read dist/rebrew.buildinfo, so a normalize_sdist.py rewrite
        or a stray `uv build` left a manifest naming bytes the shipped files no
        longer had.  The CI package job grepped that the keys existed, which a
        stale or hand-edited manifest passes; `make verify-dist` compares the
        recorded digests against the bytes on disk, and it runs in `pr-check`
        and in the package job so a contributor gets the same verdict before
        pushing.
        """
        wheel = self._fake_dist_tree(tmp_path)
        run_env = {
            **os.environ,
            "SOURCE_DATE_EPOCH": "0",
            "UV_PYTHON_INSTALL_DIR": str(tmp_path / "unused-python-cache"),
        }

        def verify() -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["make", "-C", str(tmp_path), "-o", "dist/rebrew.buildinfo", "verify-dist"],
                env=run_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                check=False,
            )

        ok = verify()
        assert ok.returncode == 0, ok.stdout + ok.stderr
        assert "dist provenance OK" in ok.stdout

        # One byte appended to the wheel: the key remains, the value
        # no longer describes the file, which is what the old grep missed.
        with wheel.open("ab") as handle:
            handle.write(b"x")
        stale = verify()
        assert stale.returncode != 0, stale.stdout + stale.stderr
        assert "wheel-sha256" in stale.stderr

        # The SBOM ships and is attested beside the archives, so its digest
        # is bound the same way: restore the wheel, tamper the BOM, and the
        # recorded sbom-sha256 no longer describes the bytes on disk.
        wheel.write_bytes(b"wheel")
        with (tmp_path / "dist" / "rebrew.cdx.json").open("ab") as handle:
            handle.write(b"x")
        stale_sbom = verify()
        assert stale_sbom.returncode != 0, stale_sbom.stdout + stale_sbom.stderr
        assert "sbom-sha256" in stale_sbom.stderr

        # A manifest with no sbom-sha256 line must fail, not skip the check:
        # `make build` always writes the line and the BOM, so its absence
        # means the shipped set is incomplete (or hand-assembled).
        sbom_path = tmp_path / "dist" / "rebrew.cdx.json"
        sbom_path.write_bytes(b"sbom")
        buildinfo = tmp_path / "dist" / "rebrew.buildinfo"
        lines = [
            line
            for line in buildinfo.read_text(encoding="utf-8").splitlines()
            if not line.startswith("sbom-sha256=")
        ]
        buildinfo.write_text("\n".join(lines) + "\n", encoding="utf-8")
        missing_sbom_line = verify()
        assert missing_sbom_line.returncode != 0, (
            missing_sbom_line.stdout + missing_sbom_line.stderr
        )
        assert "sbom-sha256" in missing_sbom_line.stderr

        # Toolchain pins bound the same way: a manifest recorded under a
        # different rust/maturin/rustup pin must fail, not ship as verified.
        good_lines = lines + ["sbom-sha256=" + hashlib.sha256(sbom_path.read_bytes()).hexdigest()]
        buildinfo.write_text("\n".join(good_lines) + "\n", encoding="utf-8")
        for key, bad in (
            ("rust-version", "rust-version=0.0.0"),
            ("maturin-version", "maturin-version=0.0.0"),
            ("rustup", "rustup=rustup 0.0.0 x"),
            ("rustc", "rustc=rustc 0.0.0 x"),
            ("cargo", "cargo=cargo 0.0.0 x"),
            ("maturin", "maturin=maturin 0.0.0 x"),
            ("python", "python=Python 0.0.0"),
            ("python-zlib", "python-zlib=0.0.0"),
        ):
            restored = [bad if line.startswith(key + "=") else line for line in good_lines]
            buildinfo.write_text("\n".join(restored) + "\n", encoding="utf-8")
            drifted = verify()
            assert drifted.returncode != 0, (key, drifted.stdout + drifted.stderr)
            assert key in drifted.stderr, (key, drifted.stdout + drifted.stderr)

    def test_build_warns_on_an_uncommitted_tree(self) -> None:
        """Artifacts from a dirty tree match no commit, and build-repro says so.

        ``source-dirty=`` recorded the fact and nothing read it, so a build
        from uncommitted edits produced a dist/ whose provenance named a commit
        it was not built from, and the failure surfaced later as an unrelated
        reproducibility mismatch.
        """
        build = _makefile_text()
        build = build.split("\nbuild: warn-uv-version\n", 1)[1].split("\n# Prove the wheel", 1)[0]
        lines = build.splitlines()
        warn = next(line for line in lines if "uncommitted changes" in line)
        guard = next(line for line in lines if line.strip().startswith("dirty="))
        # A `git archive` copy has no .git, so the guard must resolve to n/a
        # rather than warn (or fail) on every `make build-repro` rebuild.
        assert "git rev-parse --git-dir" in guard
        assert "git status --porcelain" in lines[lines.index(guard) + 1]
        assert "echo n/a" in lines[lines.index(guard) + 2]
        assert lines.index(guard) < lines.index(warn)
        assert 'if [ "$$dirty" = yes ]' in lines[lines.index(warn) - 1]
        assert "build-repro" in warn
        # One `git status` call feeds both the warning and the manifest line.
        assert 'echo "source-dirty=$$dirty"' in build
        assert build.count("git status --porcelain") == 1

    def test_buildinfo_setuptools_matches_pyproject_pin(self) -> None:
        """Static contract: Makefile sed pattern matches the exact pyproject pin."""

        requires = _pyproject()["build-system"]["requires"]
        assert len(requires) == 1
        assert requires[0].startswith("setuptools==")
        pin = requires[0].removeprefix("setuptools==")
        # The recipe must be able to extract that pin (same sed as make build).
        extracted = subprocess.run(
            [
                "sed",
                "-n",
                r's/^requires = \["setuptools==\([0-9.][0-9.]*\)"\]/\1/p',
                str(ROOT / "pyproject.toml"),
            ],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        ).stdout.strip()
        assert extracted == pin, (extracted, pin)

    def test_pytest_loads_ansi_env_plugin(self) -> None:
        """Bare ``uv run --frozen pytest`` must disable typer/Rich ANSI like ``make test``.

        ``FORCE_COLOR`` / ``GITHUB_ACTIONS`` otherwise split version digits and
        option names across escape sequences and fail CliRunner assertions.
        ``-rs`` in ``addopts`` names every skip reason on bare runs too: a bare
        count reads as a full run, the failure mode every named gate already
        spells out explicitly.
        """

        plugin = ROOT / "tests" / "pytest_ansi_env.py"
        assert plugin.is_file()
        text = plugin.read_text(encoding="utf-8")
        assert 'os.environ["NO_COLOR"]' in text
        assert 'os.environ["TERM"]' in text
        assert 'os.environ["_TYPER_FORCE_DISABLE_TERMINAL"]' in text
        assert 'os.environ["COLUMNS"]' in text
        assert '"200"' in text.split('os.environ["COLUMNS"]', 1)[1][:40]
        ini = _pyproject()
        pytest_ini = ini["tool"]["pytest"]["ini_options"]
        assert "tests" in pytest_ini["pythonpath"]
        assert pytest_ini["addopts"] == [
            "-rs",
            "-p",
            "pytest_ansi_env",
            "-p",
            "source_util",
            "-p",
            "typer_command_cache",
            "-p",
            "reply_paths",
            "-p",
            "hypothesis_profile",
        ]

    def test_coverage_floor_matches_pyproject(self) -> None:
        """``make coverage`` passes the floor on the command line (merge step)."""

        text = _makefile_text()
        m = re.search(r"(?m)^COV_FLOOR\s*=\s*(\d+)\s*$", text)
        assert m is not None, "COV_FLOOR missing from Makefile"
        assert "--fail-under $(COV_FLOOR)" in text
        ini = _pyproject()
        assert int(m.group(1)) == ini["tool"]["slipcover"]["fail_under"]

    def test_bare_pytest_survives_force_color(self) -> None:
        """Regression: FORCE_COLOR alone used to break --version / skills show."""
        env = {
            **os.environ,
            "FORCE_COLOR": "1",
            "GITHUB_ACTIONS": "true",
        }
        # Drop recipe-level guards so only the pytest plugin can save us.
        for key in ("NO_COLOR", "TERM", "_TYPER_FORCE_DISABLE_TERMINAL"):
            env.pop(key, None)
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "tests/test_main.py::TestUmbrellaCli::test_version_matches_module",
                "tests/test_skills.py::TestCLISkillsShow::test_show_unknown_skill_fails",
                "-q",
                "--tb=line",
                "-p",
                "no:xdist",
                "-p",
                "no:slipcover",
                "-p",
                "no:cacheprovider",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            # 180, not 60: this spawns a second `uv run` + pytest, so a cold
            # interpreter, an unfrozen uv cache, or a loaded runner (the outer
            # suite runs this alongside the other subprocess tests) can push it
            # past a minute although it finishes in seconds when warm. The
            # old budget turned that into a TimeoutExpired that reads as a
            # FORCE_COLOR regression instead of a slow machine.
            timeout=180,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr

    def test_package_job_inlines_no_python(self) -> None:
        """Python in a `run:` block is a shell string with an exit code and no
        traceback; the checks live in tools/ so a failure names a file and a
        line, and the repo keeps one language per command.
        """
        text = _ci_yml_text()
        assert "python -c" not in text, "move the check into tools/ and call it"
        package_job = text.split("\n  package:\n", 1)[1].split("\n  cli-contract:\n", 1)[0]
        # make sbom owns the SBOM build; generate_sbom.py validates its own
        # output, so the job needs no second inline parse to gate the document.
        assert "make sbom" in package_job
        assert "make smoke-wheel" in package_job
        assert (ROOT / "tools" / "smoke_wheel_install.py").is_file()

    def test_makefile_recipes_inline_no_python(self) -> None:
        """Same rule as the workflows, same reason: a recipe is one shell string.

        `ensure-extras` probed the extras with `python -c 'import angr,
        claripy'` and `release-check` read the version the same way before
        shelling out to awk and grep for the changelog. Neither had a traceback
        when it broke, and both now call a tools/ script. Pin the Makefile to
        the same policy the workflows already hold.
        """
        text = _makefile_text()
        assert "python -c" not in text, "move the check into tools/ and call it"
        for script in ("require_extras.py", "release_check.py", "ruff_runnable.py"):
            assert (ROOT / "tools" / script).is_file(), f"{script} is missing"

    def test_readme_development_uv_runs_are_frozen(self) -> None:
        """README Development is the clean-clone path — bare ``uv run`` can rewrite the lock."""
        text = _repo_text(ROOT / "README.md")
        section = text.split("## Development\n", 1)[1].split("\n## ", 1)[0]
        commands = [m.group(1) for m in re.finditer(r"(?m)(?<![\w-])uv run\s+(\S+)", section)]
        assert all(cmd in {"--frozen", "--locked", "--no-sync"} for cmd in commands), (
            f"README Development has lock-unsafe uv run: {commands}"
        )

    def test_github_release_attaches_verified_ci_artifacts(self) -> None:
        """Releases attach the exact CI distributions and provenance to GitHub."""
        text = _repo_text(ROOT / "CONTRIBUTING.md")
        release = text.split("### Cut a release\n", 1)[1].split("\n## ", 1)[0]
        assert "gh release create" in release
        for name in (
            "dist/rebrew-*.tar.gz",
            "dist/rebrew-*.whl",
            "dist/rebrew.buildinfo",
            "dist/rebrew.cdx.json",
        ):
            assert name in release
        assert "rebrew-dist-" in release and "make verify-dist" in release
        assert "--verify-tag" in release
        # The package job records SLSA attestations for the wheel/sdist;
        # the release flow must verify them host-side before publishing,
        # or the attestation is recorded and never checked (the named
        # subjects are the published files, so verification is offline).
        assert "gh attestation verify" in release
        assert "dist/rebrew-*.whl" in release
        assert "uv publish" not in text and "UV_PUBLISH_TOKEN" not in text

    def test_makefile_setup_warns_without_nasm(self) -> None:
        """Bootstrap should name the nasm host dep before the first test failure."""
        text = _makefile_text()
        assert "warn-nasm" in text
        assert {"ensure-resembl", "warn-nasm"} <= _makefile_prereqs("setup")
        assert "Before a PR: make pr-check" in text

    def test_contributing_unwritable_home_route_survives_the_scrub(self) -> None:
        """The documented unwritable-`$HOME` remedy must reach `uv` through `make`.

        CONTRIBUTING told contributors to set `UV_PYTHON_INSTALL_DIR`
        before `make test-one`, but every scrubbed recipe drops that knob
        (`env -u ... -u UV_PYTHON_INSTALL_DIR`), so the documented command
        still died creating `$HOME/.local/share/uv/python`. The verified
        route is `XDG_DATA_HOME`: no recipe scrubs it, and uv resolves the
        managed interpreter under `$XDG_DATA_HOME/uv/python`. Pin both
        halves: the doc names the surviving knob (and warns the scrubbed
        one does not relocate), and no Makefile scrub line drops
        `XDG_DATA_HOME`.
        """
        contributing = _repo_text(ROOT / "CONTRIBUTING.md")
        assert "XDG_DATA_HOME=$PWD/.uv-data make test-one" in contributing
        assert "scrubbed Make recipes drop `UV_PYTHON_INSTALL_DIR`" in contributing
        for line in _makefile_text().splitlines():
            if "-u PYTHONPATH" in line:
                assert "-u XDG_DATA_HOME" not in line, line.strip()[:120]
        # The repo-local remedy dir must stay gitignored: `.uv-data/` left
        # visible dirties the tree, so `make build-repro` (which refuses any
        # `git status --porcelain` output) would reject a checkout whose only
        # change is the managed interpreter the build was told to create there.
        assert ".uv-data/" in _repo_text(ROOT / ".gitignore").splitlines()
        # .gitignore is a build input on the same terms as .gitattributes:
        # an edit there changes what the tree accepts as clean, so dist/
        # must rebuild rather than stay current under the old rules.
        build_inputs = _makefile_text().split("BUILD_INPUTS :=", 1)[1].split("\n\n", 1)[0]
        assert ".gitignore" in build_inputs

    def test_makefile_add_dep_caps_new_floors(self) -> None:
        """`uv add` default writes an uncapped floor (`name>=X`), which
        `test_package_metadata` then rejects; `--bounds major` writes the
        ceiling alongside the floor so the helper cannot create the
        invalid state the gate exists to refuse. For a 0.x floor the
        ceiling is the next minor (`msgspec>=0.23.0,<0.24.0`), not `<1`:
        `test_zero_x_requirements_stop_at_next_minor` rejects a `<1` 0.x
        ceiling outright, so every surface naming the flag must say so."""
        text = _makefile_text()
        recipe = text.split("\nadd-dep: warn-uv-version\n", 1)[1].split("\n\n", 1)[0]
        assert "uv add --bounds major $(ADD_DEP_SPEC)" in recipe
        assert "next-minor for 0.x" in text
        contributing = _repo_text(ROOT / "CONTRIBUTING.md")
        assert "the next minor for 0.x (`msgspec<0.24`" in contributing
        assert "do not hand-write a tighter sub-major ceiling" not in contributing

    def test_makefile_ensure_rust_rejects_broken_rustc(self) -> None:
        """A present-but-broken rustc must fail ensure-rust, not warn empty.

        POSIX sh reports a pipeline's status from awk, so the old
        ``rustc --version | awk`` read a failing rustc (e.g. an
        unwritable ``RUSTUP_HOME``) as an empty version, warned
        ``rustc  differs``, and let ``make setup`` fail later inside
        maturin with no pointer at the toolchain.
        """
        text = _makefile_text()
        recipe = text.split("\nensure-rust:\n", 1)[1].split("\n\n", 1)[0]
        assert "rustc --version | awk" not in recipe
        assert "rustc_out=$$(env -u RUSTUP_HOME -u CARGO_HOME rustc --version" in recipe
        assert "does not run" in recipe
        # Wheel-qualified Linux hosts (glibc 2.28+) install python-flirt's
        # prebuilt wheel, so ensure-rust exits before the cargo check there;
        # unqualified hosts still gate on a working rustc.
        assert "GNU_LIBC_VERSION" in recipe
        assert "Linux-x86_64|Linux-aarch64" in recipe
        # macOS ARM64 is wheel-qualified too (macosx_11_0_arm64 in
        # pyproject.toml): Darwin silicon skips the cargo gate like glibc
        # Linux, while Darwin x86_64 (no wheel) still gates.
        assert "Darwin-arm64) " in recipe
        # rustup drift warns here too (Makefile RUSTUP_VERSION), not only
        # in tools/ci_install_rust.sh, so a local setup names the same
        # floating binary CI names; a broken rustup warns, never fails.
        assert "rustup --version" in recipe
        assert "RUSTUP_VERSION=$(RUSTUP_VERSION)" in recipe
        assert "rustup on PATH does not run" in recipe
        # The sync drops RUSTUP_HOME/CARGO_HOME (tools/ci_uv_sync.sh), so
        # advice to point them at a toolchain passes here and fails the sync.
        assert "unset RUSTC RUSTDOC RUSTDOCFLAGS CARGO_HOME RUSTUP_HOME" in _ci_uv_sync_text()
        assert "RUSTUP_HOME=" not in recipe and "CARGO_HOME=" not in recipe
        assert "with RUSTUP_HOME and CARGO_HOME unset" in recipe

    def test_makefile_ensure_rust_probes_rustc_without_custom_rustup_home(
        self, tmp_path: Path
    ) -> None:
        """ensure-rust must probe rustc in the environment the sync builds in.

        tools/ci_uv_sync.sh unsets RUSTUP_HOME and CARGO_HOME before the
        python-flirt build, so a rustc that only runs with the caller's
        custom RUSTUP_HOME passed the check and failed later in the sync.
        A fake ``uname`` (Linux/riscv64) skips the wheel-qualified exit.
        """
        fake_bin = tmp_path / "fake-bin"
        fake_bin.mkdir()
        custom_home = tmp_path / "custom-rustup"
        custom_home.mkdir()
        fake_uname = fake_bin / "uname"
        fake_uname.write_text(
            "#!/bin/sh\n"
            'case "$1" in\n'
            "  -s) echo Linux ;;\n"
            "  -m) echo riscv64 ;;\n"
            "  *) echo unknown ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        fake_cargo = fake_bin / "cargo"
        fake_cargo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_rustc = fake_bin / "rustc"
        fake_rustc.write_text(
            "#!/bin/sh\n"
            f'if [ "${{RUSTUP_HOME:-}}" = "{custom_home}" ]; then\n'
            "  echo 'rustc 1.100.1 (fake)'\n"
            "  exit 0\n"
            "fi\n"
            "echo 'error: rustup could not choose a version of rustc to run' >&2\n"
            "exit 1\n",
            encoding="utf-8",
        )
        for fake in (fake_uname, fake_cargo, fake_rustc):
            fake.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = f"{fake_bin}{os.pathsep}" + env.get("PATH", "")
        env["RUSTUP_HOME"] = str(custom_home)
        result = subprocess.run(
            ["make", "--no-print-directory", "ensure-rust"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        assert result.returncode != 0, (result.stdout, result.stderr)
        assert "rustc on PATH does not run" in result.stdout
        assert "with RUSTUP_HOME and CARGO_HOME unset" in result.stdout

    def test_makefile_ensure_rust_skips_cargo_on_darwin_arm64(self, tmp_path: Path) -> None:
        """Darwin-ARM64 selects python-flirt's prebuilt wheel, so ensure-rust
        must skip the cargo gate there; Darwin-x86_64 (sdist) must still gate.

        A fake ``uname`` (Darwin/arm64) with no cargo/rustc on PATH exits 0
        with SKIPPED-rust; the same fake at x86_64 hard-fails naming cargo.
        PATH drops every dir holding a real cargo/rustc so absence is real.
        """
        make = shutil.which("make")
        assert make is not None
        fake_bin = tmp_path / "fake-bin"
        fake_bin.mkdir()

        def _run(os_name: str, machine: str) -> subprocess.CompletedProcess[str]:
            fake_uname = fake_bin / "uname"
            fake_uname.write_text(
                "#!/bin/sh\n"
                'case "$1" in\n'
                f"  -s) echo {os_name} ;;\n"
                f"  -m) echo {machine} ;;\n"
                "  *) echo unknown ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_uname.chmod(0o755)
            kept = [
                entry
                for entry in os.environ.get("PATH", "").split(os.pathsep)
                if entry
                and not (Path(entry) / "cargo").exists()
                and not (Path(entry) / "rustc").exists()
            ]
            env = dict(os.environ)
            env["PATH"] = os.pathsep.join([str(fake_bin), *kept])
            return subprocess.run(
                [make, "--no-print-directory", "ensure-rust"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )

        arm = _run("Darwin", "arm64")
        assert arm.returncode == 0, (arm.stdout, arm.stderr)
        assert "SKIPPED-rust:" in arm.stdout
        intel = _run("Darwin", "x86_64")
        assert intel.returncode != 0, (intel.stdout, intel.stderr)
        assert "Rust toolchain (cargo + rustc) not on PATH" in intel.stdout

    def test_makefile_test_one_runs_without_nasm(self) -> None:
        """Single-file loop must not hard-fail on nasm; the nasm tests skip on their own."""
        assert "warn-nasm" in _makefile_prereqs("test-one")
        assert "ensure-nasm" in _makefile_prereqs("test")
        # NASM_VERSION mirrors the ci_apt_install.sh pin: drift warns like bun.
        text = _makefile_text()
        m = re.search(r"(?m)^NASM_VERSION\s*=\s*(\S+)\s*$", text)
        assert m is not None, "NASM_VERSION missing from Makefile"
        apt = _repo_text(ROOT / "tools/ci_apt_install.sh")
        assert f"[nasm]={m.group(1)}-" in apt, (
            f"Makefile NASM_VERSION={m.group(1)} lacks apt pin in tools/ci_apt_install.sh"
        )
        for target in ("ensure-nasm", "warn-nasm"):
            recipe = text.split(f"\n{target}:\n", 1)[1].split("\n\n", 1)[0]
            assert "NASM_VERSION" in recipe and "| head -n 1" in recipe, target
        # A broken nasm stub on PATH passes ``command -v`` while the
        # asm tests still fail opaquely: both the hard gate and the
        # soft warn must probe that nasm runs.
        for target in (
            "ensure-nasm",
            "warn-nasm",
            "ensure-patch",
            "warn-patch",
            "warn-unshare-build",
        ):
            recipe = text.split(f"\n{target}:\n", 1)[1].split("\n\n", 1)[0]
            assert "--version" in recipe, target
            assert "launcher present but broken" in recipe, target
        # warn-bun/ensure-bun read ``bun --version`` into a variable:
        # an empty result (stub exiting 127) must name the broken
        # launcher, not crash the warn or compare silently.
        for target in ("ensure-bun", "warn-bun"):
            recipe = text.split(f"\n{target}:\n", 1)[1].split("\n\n", 1)[0]
            assert "launcher present but broken" in recipe, target
            assert "|| true" in recipe, target

    def test_dashboard_js_tests_preflight_bun(self) -> None:
        """The dashboard interaction tests need bun or node; CI runs them, a bare host skips them.

        ``tests/test_dashboard.py`` shells out to ``tests/dashboard_*.mjs`` and
        skips the whole class when neither ``bun`` nor ``node`` is absent
        (the scripts use only ``node:`` built-ins), so a contributor without
        either reads a green ``make test`` as full coverage of the dashboard JS
        while CI executes those same scripts.  Same posture
        as nasm: hard for the suite, soft for a single file.
        """
        text = _makefile_text()
        assert "ensure-bun" in _makefile_prereqs("test")
        assert "ensure-bun" in _makefile_prereqs("coverage")
        assert "warn-bun" in _makefile_prereqs("test-one")
        assert "command -v bun" in text
        assert "command -v node" in text
        wrapper = _repo_text(ROOT / "tests" / "test_dashboard.py")
        assert 'shutil.which("node")' in wrapper, (
            "test_dashboard.py must fall back to node so hosts without bun still run the scripts"
        )
        # A script named in _run_script calls is driven by the suite; the rest
        # of the dashboard_*.mjs set are shared helper modules it imports.
        called = set(re.findall(r'_run_script\(\s*"([^"]+)"', wrapper))
        dashboard_scripts = tuple((ROOT / "tests").glob("dashboard_*.mjs"))
        scripts = {p.name for p in dashboard_scripts}
        assert called, "no _run_script callers found; the wrapper was restructured"
        assert called <= scripts, f"called but absent: {sorted(called - scripts)}"
        # Every script that is not a helper module must have a caller, or the
        # bun it needs runs nowhere and a skip here hides that.
        imported = {
            m.group(1)
            for p in dashboard_scripts
            for m in re.finditer(r'from "\./([^"]+)"', p.read_text(encoding="utf-8"))
        }
        orphans = scripts - called - imported
        assert not orphans, f"dashboard scripts with no pytest caller: {sorted(orphans)}"
        # The test job installs bun; without that step it would report green
        # having skipped every one of those scripts.
        test_job = next(
            block
            for block in _JOB_BLOCKS_RE.split(_ci_yml_text())
            if block.splitlines()[0].strip().rstrip(":") == "test"
        )
        assert "tools/ci_install_bun.sh" in test_job
        assert "oven-sh/setup-bun@" not in test_job
        # The pin lives in the CI helper script and the Makefile mirrors
        # it, like UV_VERSION; a bun bump that only lands in one place
        # silently drifts the dashboard gate. The helper also pins the
        # release zip digest (SHASUMS256.txt): oven-sh/setup-bun verified
        # neither digest, so a republished asset ran unchecked.
        m = re.search(r"(?m)^BUN_VERSION\s*=\s*(\S+)\s*$", text)
        assert m is not None, "BUN_VERSION missing from Makefile"
        helper = _repo_text(ROOT / "tools/ci_install_bun.sh")
        ci_bun = re.search(r"(?m)^BUN_VERSION=\"(\S+)\"$", helper)
        assert ci_bun is not None, "BUN_VERSION missing from tools/ci_install_bun.sh"
        assert m.group(1) == ci_bun.group(1), (
            f"Makefile BUN_VERSION={m.group(1)} != CI bun pin={ci_bun.group(1)}"
        )
        # The ecosystem version file carries the same pin so a fresh-clone
        # bun install (``bun`` reads .bun-version) cannot drift silently.
        assert _repo_text(ROOT / ".bun-version").strip() == m.group(1)
        assert re.search(r"(?m)^BUN_SHA256=\"[0-9a-f]{64}\"$", helper), (
            "tools/ci_install_bun.sh must pin the bun zip sha256"
        )
        assert re.search(r"(?m)^BUN_BINARY_SHA256=\"[0-9a-f]{64}\"$", helper), (
            "tools/ci_install_bun.sh must pin the extracted bun binary sha256"
        )
        # Warm and cold paths both name their verdict (same posture as
        # biome): a never-hit cache must not read as a silent no-op.
        assert 'echo "REUSED-bun:' in helper
        assert 'echo "INSTALLED-bun:' in helper
        # The bun cache key must hash both pin copies: a Makefile-only
        # BUN_VERSION bump (the helper unchanged) kept the old exact key
        # and served the previous binary as an exact hit under the new
        # pin name, so dashboard tests ran the old bun while the tree
        # claimed the new one (same posture as the biome cache).
        bun_cache = _ci_yml_text().split("- name: Cache bun", 1)[1].split("- name:", 1)[0]
        assert "hashFiles('tools/ci_install_bun.sh', 'Makefile', '.bun-version')" in bun_cache, (
            "bun cache key must hash every BUN_VERSION copy beside the helper"
            " (Makefile and .bun-version): a bump touching only the latter"
            " kept the old exact key and served the previous binary as an"
            " exact hit under the new pin name"
        )
        assert "bun-${{ runner.os }}-" in bun_cache

    def test_m2c_end_to_end_runs_in_ci_test_job(self) -> None:
        """``test_m2c_end_to_end`` skipif-gates on the m2c group; CI must install it.

        Without ``--group m2c`` the one real-subprocess m2c test skipped in
        every gate while the job stayed green (its ``-rs`` reason was the
        only naming). The plugin's ``SKIPPED-m2c`` line covers bare runs;
        this pins the CI half so dropping the flag fails here instead.
        """

        job = _ci_yml()["jobs"]["test"]
        sync = next(step for step in job["steps"] if "ci_uv_sync.sh" in step.get("run", ""))
        assert "--group m2c" in sync["run"], (
            "CI test job must sync --group m2c or test_m2c_end_to_end runs nowhere"
        )

    def test_rust_pin_aligned_across_makefile_ci_and_toolchain_file(self) -> None:
        """Rust version must match in Makefile, CI helper, and rust-toolchain.toml.

        CI installs via the pinned helper (tools/ci_install_rust.sh); without
        it the jobs that `uv sync` the python-flirt sdist took whatever
        rustup the runner image carried, and the file/Makefile pins were
        advice CI never enforced. Drift builds the sdist with a different
        compiler than a contributor's `make setup`.
        """
        text = _makefile_text()
        m = re.search(r"(?m)^RUST_VERSION\s*=\s*(\S+)\s*$", text)
        assert m is not None, "RUST_VERSION missing from Makefile"
        helper = _repo_text(ROOT / "tools" / "ci_install_rust.sh")
        ci_rust = re.search(r'(?m)^RUST_VERSION="(\S+)"$', helper)
        assert ci_rust is not None, "rust install missing from CI helper"
        assert m.group(1) == ci_rust.group(1), (
            f"Makefile RUST_VERSION={m.group(1)} != CI rust={ci_rust.group(1)}"
        )
        toolchain = _repo_text(ROOT / "rust-toolchain.toml")
        channel = re.search(r'(?m)^channel = "(\S+)"$', toolchain)
        assert channel is not None, "rust-toolchain.toml channel missing"
        assert m.group(1) == channel.group(1), (
            f"Makefile RUST_VERSION={m.group(1)} != rust-toolchain.toml={channel.group(1)}"
        )
        # Every job that syncs the sdist installs the pin before syncing:
        # lint, test, platforms (Linux leg), pre-commit, cli-contract in
        # ci.yml, plus toolchain-sync's check-updates job. A sync without
        # the install builds python-flirt with the runner image's rustup
        # on a cold cache instead of the recorded channel.
        ci = _ci_yml_text()
        assert ci.count("bash tools/ci_install_rust.sh") == 5, (
            "every ci.yml uv-sync job must install the pinned Rust before syncing"
        )
        # platforms gates its rust install/cache/report on the Linux leg
        # only (helper is Debian-scoped; macos/windows legs take flirt
        # wheels): the install step plus the cache and report steps.
        assert ci.count("if: runner.os == 'Linux'") == 3, (
            "platforms installs the pin on its Linux leg only (helper is "
            "Debian-scoped; macos/windows legs take flirt wheels)"
        )
        sync_yml = _sync_yml_text()
        assert "bash tools/ci_uv_sync.sh" in sync_yml
        assert sync_yml.count("bash tools/ci_install_rust.sh") == 1, (
            "toolchain-sync must install the pinned Rust before uv sync"
        )
        # The helper pins the rustup selection itself: an ambient
        # RUSTUP_TOOLCHAIN outranks `rustup default`, so without the
        # exports the install/check could resolve a different channel
        # than the pin, and auto-install could fetch a third toolchain
        # an override names.  Maturin needs cargo as well as rustc, so
        # both binaries report the pin before the helper succeeds.
        assert 'export RUSTUP_TOOLCHAIN="${RUST_VERSION}"' in helper
        assert "export RUSTUP_AUTO_INSTALL=0" in helper
        assert "cargo --version" in helper
        # Maturin drives cc for the sdist link step: probe it like
        # rustc/cargo instead of failing minutes into `uv sync`.
        assert "cc --version" in helper
        # The reuse line must name a reuse, not a fresh download: the
        # presence probe runs after the install loop, so a first attempt
        # that just fetched the pin also reads "present". The verdict is
        # keyed on the attempt count (a retry means attempt 1 failed)
        # and spelled REUSED-rust like the other helpers' fast paths.
        # An unwritable RUSTUP_HOME (system rustup in a container image:
        # mode bits writable, filesystem refuses creates, so `-w` lies)
        # must name the fix instead of dying on the lock redirect.
        assert "cannot create" in helper
        assert ".install.lock" in helper
        assert "Point RUSTUP_HOME at a writable directory" in helper
        assert 'echo "REUSED-rust:' in helper
        assert 'echo "already present:' not in helper
        # Cold install uses the same INSTALLED-* token as bun/biome:
        # bare "installed:" left a fresh download reading as unnamed.
        assert 'echo "INSTALLED-rust:' in helper
        assert 'echo "installed: rustc' not in helper
        # Only the toolchain channel is pinned; the rustup binary floats
        # with the runner image, so its version must appear in the
        # verdict line for an image bump to be visible in the log.
        assert "rustup --version" in helper
        assert "${rustup_out}" in helper
        # The rustup binary's pin is named (RUSTUP_VERSION, Makefile) so a
        # drifted install is visible beside the pin instead of reading as
        # the same install. Locally it warns (a newer rustup still
        # installs the pinned channel); in CI it refuses, since the pin
        # is the recorded build environment there.
        m_up = re.search(r"(?m)^RUSTUP_VERSION\s*=\s*(\S+)\s*$", text)
        assert m_up is not None, "RUSTUP_VERSION missing from Makefile"
        assert f"RUSTUP_VERSION={m_up.group(1)}" in helper
        assert "WARNING: rustup" in helper
        assert "ERROR: rustup" in helper
        assert "GITHUB_ACTIONS:-}" in helper and '"true"' in helper

    def test_generated_cmake_toolchain_refuses_an_unmanaged_rebrew(self) -> None:
        """The generated toolchain refuses a PATH `rebrew` that is not a file.

        `find_program` returns the first `rebrew` on PATH (a shim, a
        deleted venv's dangling symlink, a directory named rebrew); the
        env-selected path was already validated absolute+existing, so
        the fallback must meet the same bar, or a stale environment
        compiles through a wrapper the buildinfo never records.
        """
        text = _repo_text(ROOT / "src" / "rebrew" / "buildsys" / "cmake_tc.py")
        assert "is not an existing absolute executable file" in text
        shipped = _repo_text(ROOT / "cmake" / "toolchain-rebrew-msvc.cmake")
        assert "is not an existing absolute executable file" in shipped
        assert "REBREW_EXECUTABLE is not set and no rebrew was found on PATH" in shipped

    def test_makefile_toolchain_pins_ignore_ambient_environment(self) -> None:
        """Pins use plain ``=``, never ``?=`` fed by the environment.

        GNU make takes ``?=`` from the environment, so an exported
        RUST_VERSION=1.83.0 (distro/container images) silently replaced
        the pin and landed in dist/rebrew.buildinfo as rust-version
        while rustc reported the real pin. Command-line overrides
        (``make FOO=bar``) still win over ``=``.
        """
        text = _makefile_text()
        for name in (
            "RESEMBL_REF",
            "RESEMBL_SHA",
            "UV_VERSION",
            "BUN_VERSION",
            "RUST_VERSION",
            "MATURIN_VERSION",
            "RUSTUP_VERSION",
            "BIOME_VERSION",
            "NASM_VERSION",
            "COV_FLOOR",
        ):
            assert re.search(rf"(?m)^{name} = \S+\s*$", text), f"{name} pin missing"
            assert not re.search(rf"(?m)^{name} \?=", text), (
                f"{name} must not take its pin from the ambient environment"
            )
        # The plain assignments must actually resolve to the file values
        # when the environment disagrees.
        import os
        import subprocess

        env = {**os.environ, "RUST_VERSION": "0.0.0-bogus", "UV_VERSION": "0.0.0-bogus"}
        out = subprocess.run(
            ["make", "--no-print-directory", "-p"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
        assert out.returncode == 0, out.stderr
        assert "RUST_VERSION = 1.100.1" in out.stdout
        assert "UV_VERSION = 0.14.0" in out.stdout

    def test_biome_pin_aligned_across_makefile_ci_and_schema(self) -> None:
        """Biome version must match in Makefile, CI helper, and biome.json.

        CI installs via the pinned helper; a contributor following
        warn-biome's hint installs the same pin.  Drift installs different
        linters.
        """
        text = _makefile_text()
        m = re.search(r"(?m)^BIOME_VERSION\s*=\s*(\S+)\s*$", text)
        assert m is not None, "BIOME_VERSION missing from Makefile"
        helper = _repo_text(ROOT / "tools" / "ci_install_biome.sh")
        ci_biome = re.search(r'(?m)^BIOME_VERSION="(\d+\.\d+\.\d+)"$', helper)
        assert ci_biome is not None, "biome install missing from CI helper"
        assert m.group(1) == ci_biome.group(1), (
            f"Makefile BIOME_VERSION={m.group(1)} != CI biome={ci_biome.group(1)}"
        )
        schema = _repo_text(ROOT / "biome.json")
        schema_v = re.search(r"schemas/(\S+)/schema\.json", schema)
        assert schema_v is not None, "biome.json $schema pin missing"
        assert m.group(1) == schema_v.group(1), (
            f"Makefile BIOME_VERSION={m.group(1)} != biome.json schema={schema_v.group(1)}"
        )
        assert "make biome" in text, "warn-biome must point at the helper target"
        hook = _pre_commit_config_text().split("- id: biome-check\n", 1)[1].split("- id:", 1)[0]
        assert "SKIPPED-biome: not on PATH" in hook, (
            "bare SKIPPED token names no reason; the skip must say why"
        )
        assert "SKIPPED-biome: launcher present but broken" in hook
        # Only CI's pre-commit job installs biome (the lint job never runs
        # it), so every Makefile skip line must name that job as owner.
        assert "CI's pre-commit job installs it" in text
        # Presence alone is not the probe: a broken biome on PATH
        # (wrapper stub, missing runtime) passes ``command -v`` while
        # the dashboard-JS hook still errors, so warn-biome must run
        # it and name the broken launcher, like warn-shellcheck.
        warn_biome = text.split("\nwarn-biome:\n", 1)[1].split("\n\n", 1)[0]
        assert "biome --version" in warn_biome, "warn-biome must probe a present biome runs"
        assert "SKIPPED-biome:" in warn_biome and "broken" in warn_biome
        # biome.json selects the includes and rules the hook runs, so a
        # config-only edit must trigger the hook, not slip past it.
        assert "biome\\.json" in hook, "biome hook files must cover biome.json"
        assert "dashboard(_assets)?" in hook, "biome hook files must cover the shipped JS"
        # biome.json includes the shipped .mjs pair, so an edit to either
        # must trigger the hook: dashboard_assets.py alone did not select
        # them (the hook matches staged paths), and a lint error in a
        # shipped chunk passed the commit stage untouched. The pattern is
        # a glob, not the pair by name: a third shipped script added to
        # biome.json must trigger the hook without editing this list.
        assert "dashboard_[^/]+" in hook, (
            "biome hook files must cover shipped dashboard_*.mjs by glob"
        )
        biome_match = re.search(r"(?m)^\s+files: (.+)$", hook)
        assert biome_match is not None, "biome hook must declare a files: pattern"
        biome_files = biome_match.group(1)
        # Nested biome.json carriers match too: biome resolves the
        # nearest biome.json upward per checked file, so a nested
        # config judged its subtree in CI while the root-only pattern
        # triggered no hook.
        assert re.match(biome_files, "src/rebrew/coverage/biome.json"), biome_files
        assert re.match(biome_files, "biome.json"), biome_files
        for shipped in (
            "src/rebrew/coverage/dashboard_app.mjs",
            "src/rebrew/coverage/dashboard_views.mjs",
            "src/rebrew/coverage/dashboard_dom.mjs",
        ):
            assert re.match(biome_files, shipped), shipped
        # Nested carriers match too: biome.json's includes are
        # recursive globs, so a dashboard test or shipped script in a
        # subdirectory is linted in CI while a flat files pattern
        # triggered no hook for it.
        assert re.match(biome_files, "tests/sub/dashboard_dom.mjs"), biome_files
        assert re.match(biome_files, "src/rebrew/coverage/nested/dashboard_x.mjs"), biome_files
        # Plain-named shipped .mjs (no dashboard_ prefix): biome.json
        # may gain a third shipped script without the prefix, and its
        # edit must trigger the hook instead of passing locally
        # untouched while CI's --all-files run lints it.
        assert re.match(biome_files, "src/rebrew/coverage/plain_script.mjs"), biome_files
        assert re.match(biome_files, "src/rebrew/other/tool.mjs"), biome_files
        # biome.json's includes span every JS/TS flavour (``**/*.js``,
        # ``**/*.ts`` ...), so a shipped .js/.ts/.tsx edit linted in CI
        # must trigger this hook too, not only .mjs.
        for shipped_js in (
            "src/rebrew/other/tool.js",
            "src/rebrew/other/tool.ts",
            "src/rebrew/other/tool.tsx",
        ):
            assert re.match(biome_files, shipped_js), shipped_js
        # tests/biome-html.jsonc is the config html_validate passes to
        # `biome check --config-path` for the dashboard shell and
        # reports (tests/html_validate.py), a strictness the root
        # biome.json does not carry: an edit there or in the helper
        # driving it must trigger this hook, not only the pre-push
        # pytest hook. Same for the bun pin carriers: the dashboard
        # interaction tests execute the linted scripts through the
        # pinned bun, so a pin-only bump re-runs the check here.
        for carrier in (
            "tests/biome-html.jsonc",
            "tests/html_validate.py",
            "tools/ci_install_bun.sh",
            ".bun-version",
        ):
            assert re.match(biome_files, carrier), carrier
        # dashboard.py renders both shipped scripts into the wire copy
        # (placeholder/hash replacement in dashboard_assets.py, injected
        # into the shell here), so an edit weakening that rendering must
        # re-run this check: `dashboard(_assets)?` covers both modules.
        assert "dashboard(_assets)?" in hook, (
            "biome hook files must cover dashboard.py beside dashboard_assets.py"
        )
        # The Makefile carries the biome recipes, so a recipe-only edit
        # (a changed flag) must re-run this same check at the commit
        # stage instead of passing locally untouched.
        assert "Makefile" in hook, "biome hook files must cover the Makefile recipes"
        # tools/ci_install_biome.sh carries the BIOME_VERSION pin the
        # cache key and installer verify; a pin bump there triggered no
        # hook, so a broken pin passed pre-commit until CI's job ran.
        assert "ci_install_biome" in hook, (
            "biome hook files must cover the installer carrying the pin"
        )
        # The hook must check the whole includes set, not the staged
        # files alone: dashboard scripts import each other
        # (dashboard_dom.mjs), so checking only the named file leaves
        # its importers unchecked on a helper-only edit.
        assert "pass_filenames: false" in hook, (
            "biome hook must ignore staged filenames and check the includes set"
        )
        assert "exec biome check' --" in hook, (
            'biome hook must run `biome check` over biome.json includes, not "$@"'
        )
        # `make biome` installs the CLI; `make biome-check` is the only
        # discoverable local gate (help- and warn-biome-adjacent) and
        # `make biome-format` / `make fix` are the only write paths, so
        # a drifted dashboard .mjs names its fix instead of failing
        # `make check` with a bare biome diff. Both keep the skip shape:
        # warn without the pin, blocking only where CI installs it.
        assert "\nbiome-check:" in text and "\nbiome-format:" in text
        assert "make biome-check" in text and "make biome-format" in text
        assert "biome-format" in _makefile_prereqs("fix")
        for target in ("biome-check:", "biome-format:"):
            recipe = text.split(f"\n{target}", 1)[1].split("\n\n", 1)[0]
            assert "SKIPPED-biome" in recipe, target
            # warn-biome names a broken launcher; these recipes must too,
            # not die as a bare 127 after the warn already said skipped.
            assert "launcher present but broken" in recipe, target
            assert "biome --version" in recipe, target
            # Same ambient scrub and locale/time pin as the
            # biome-format-check / C gates: an inherited compiler/cache env
            # or host TZ/locale must not change the verdict (or, for
            # biome-format's --write, the bytes written) under one pin.
            assert "env -u CPATH" in recipe, target
            assert "LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) biome check" in recipe, (
                target
            )

    def test_biome_format_check_target_runs_in_make_all(self) -> None:
        """Dashboard-JS gate must be runnable without pre-commit (``make all`` owns it).

        Only ``make check`` (pre-commit) ran biome, so a contributor on the
        documented `make lint`/`make all` loop got no biome verdict until
        the hook or CI ran, and `make help` named no biome check target.
        `biome-format-check` mirrors `clang-format-check`: warns and skips
        without biome, runs in `all` (not `check`, where the hook already
        runs the same check), and warns up front in `all` like the C gates.
        """
        assert "biome-format-check" in _makefile_prereqs("all")
        assert "biome-format-check" not in _makefile_prereqs("check")
        assert "warn-biome" in _makefile_prereqs("all")
        text = _makefile_text()
        recipe = text.split("\nbiome-format-check:\n", 1)[1].split("\n\n", 1)[0]
        assert "biome check" in recipe
        assert "SKIPPED-biome:" in recipe
        # Presence alone passes ``command -v``: a broken launcher then
        # died as a bare 127 with no skip line naming the check, unlike
        # warn-biome. Probe that it runs before invoking it.
        assert "biome --version" in recipe
        assert "SKIPPED-biome: biome launcher present but broken" in recipe
        # Same ambient scrub as the C gates: an inherited compiler/cache
        # env must not change the verdict under one pin.
        assert "env -u CPATH" in recipe
        assert "LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) biome check" in recipe

    def test_shipped_dashboard_nursery_matches_global(self) -> None:
        """The shipped chunk's nursery override must not silently drop rules.

        The global nursery block enables 20 rules the shipped override
        omitted (now added there). The shipped override's own six extra
        rules stay shipped-only. The shipped set must remain a superset
        of the global set, so no globally enabled nursery rule is ever
        silently dropped for the shipped files again.
        """
        config = json.loads(_repo_text(ROOT / "biome.json"))
        global_nursery = set(config["linter"]["rules"]["nursery"])
        shipped = [
            override
            for override in config["overrides"]
            if "src/rebrew/coverage/dashboard_app.mjs" in override["includes"]
        ]
        assert len(shipped) == 1
        shipped_nursery = set(shipped[0]["linter"]["rules"]["nursery"])
        assert global_nursery <= shipped_nursery, (
            f"shipped nursery override drops global rules: {sorted(global_nursery - shipped_nursery)}"
        )

    def test_make_all_fails_without_ci_gate_tools(self) -> None:
        """`make all` claimed CI parity but its C/biome gates warn-skipped.

        clang-format/tidy, the cc/gcc shipped-C compiles and biome each
        exit 0 when absent, so on a clean clone `make all`/`pr-check`
        went green having never run them and CI's lint job failed after
        push. `all` (not `check`/`test-one`, which keep warn-skip for a
        partial loop) must name every missing tool and fail; the
        standalone checks keep their skip shape.
        """
        assert "ensure-local-gates" in _makefile_prereqs("all")
        assert "ensure-local-gates" not in _makefile_prereqs("check")
        assert "ensure-local-gates" not in _makefile_prereqs("test-one")
        # CI's lint job requires a c-compile-cost verdict; the local parity
        # gate must not accept the standalone target's warn-and-skip either.
        assert "all: C_COMPILE_REQUIRE_VERDICT := 1\n" in _makefile_text()
        text = _makefile_text()
        phony = text.split(".PHONY:", 1)[1].split("\n\n", 1)[0]
        assert "ensure-local-gates" in phony
        recipe = text.split("\nensure-local-gates:\n", 1)[1].split("\n\n", 1)[0]
        for tool in (
            "clang-format",
            "clang-tidy",
            "gcc",
            "biome",
            "shellcheck",
            "yamllint",
            "pkg-config",
        ):
            assert tool in recipe, tool
        assert "command -v $$tool" in recipe
        assert "pkg-config --exists json-c" in recipe
        assert "exit 1" in recipe
        assert "make lint" in recipe and "test-one" in recipe
        # Regression runs when tools are absent from PATH.
        env = {k: v for k, v in os.environ.items() if k != "PATH"}
        env["PATH"] = "/nonexistent-rebrew-test-dir"
        make_bin = shutil.which("make") or "/usr/bin/make"
        result = subprocess.run(
            [make_bin, "--no-print-directory", "ensure-local-gates"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode != 0
        assert "clang-format" in result.stdout + result.stderr
        assert "biome" in result.stdout + result.stderr
        # Broken launchers (found by command -v, failing --version) fail too:
        # warn-* treats them as present-but-broken and skips, so a
        # presence-only probe here let make all skip its gates silently.
        assert "$$tool --version" in recipe and "cc --version" in recipe

    def test_make_all_fails_on_clang_version_drift(self, tmp_path: Path) -> None:
        """Present-but-drifted clang-format/tidy must fail the parity gate.

        ``ensure-local-gates`` probes presence, but a present clang 19
        passes it and then only draws a WARNING from warn-clang-format /
        warn-clang-tidy while `make all` claims CI parity with CI's
        clang-18 payload (tools/ci_apt_install.sh). The parity gate must
        fail naming the drifted binary, like it fails on absence.
        """
        text = _makefile_text()
        recipe = text.split("\nensure-local-gates:\n", 1)[1].split("\n\n", 1)[0]
        assert "Ubuntu clang-format version 18." in recipe
        assert "LLVM version" in recipe and "18.*" in recipe
        assert "ci_apt_install.sh clang-format" in recipe
        assert "ci_apt_install.sh clang-tidy" in recipe
        # gcc drift stays warn-only upstream (warn-gcc), so the parity
        # gate must not hard-fail on a gcc version string it never pinned.
        assert "gcc_out" not in recipe
        # Regression: stub launchers reporting non-18 versions fail, and
        # the error names the drifted tool (no silent green parity).
        stub = tmp_path / "bin"
        stub.mkdir()
        for name in ("clang-format", "clang-tidy"):
            script = stub / name
            script.write_text('#!/bin/sh\necho "clang version 19.1.0"\n', encoding="utf-8")
            script.chmod(0o755)
        for name in ("gcc", "biome", "shellcheck", "yamllint", "cc"):
            script = stub / name
            script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            script.chmod(0o755)
        pkg_config = stub / "pkg-config"
        pkg_config.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        pkg_config.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = str(stub) + os.pathsep + env.get("PATH", "")
        make_bin = shutil.which("make") or "/usr/bin/make"
        result = subprocess.run(
            [make_bin, "--no-print-directory", "ensure-local-gates"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode != 0, result.stdout + result.stderr
        assert "clang-format" in (result.stdout + result.stderr)

    def test_native_runner_prerequisites_cover_every_python_matrix_entry(self) -> None:

        job = _ci_yml()["jobs"]["test"]
        install = next(
            step
            for step in job["steps"]
            if "ci_apt_install.sh" in step.get("run", "") and "nasm" in step.get("run", "")
        )
        assert "if" not in install, "native runner tests execute in every Python matrix entry"
        for package in ("build-essential", "pkg-config", "libjson-c-dev"):
            assert package in install["run"].split(), package
        assert "pkg-config --modversion json-c" in install["run"]
        for target in ("test", "coverage"):
            assert "ensure-unshare-build" in _makefile_prereqs(target)

    def test_cmake_and_objdump_run_in_ci_test_job(self) -> None:
        """``cmake``/``ninja``/``objdump``/``clang``-gated tests must not skip in every CI run.

        The generated-toolchain tests skip on ``shutil.which("cmake")``,
        the Ninja-generator cases additionally on ``which("ninja")``, the
        objdump COFF-parse test on ``which("objdump")``, the
        stripped-ELF discovery test on ``which("nm")``/``which("strip")``
        and the multi-arch cross-compile tests on ``shutil.which("clang")``;
        without pinned installs and probes those skips hold in every gate
        while the job stays green, the same shape as the m2c gap above.
        """

        job = _ci_yml()["jobs"]["test"]
        install = next(
            step
            for step in job["steps"]
            if "ci_apt_install.sh" in step.get("run", "") and "nasm" in step.get("run", "")
        )
        for package in ("cmake", "ninja-build", "binutils", "clang"):
            assert package in install["run"].split(), package
        assert "cmake --version" in install["run"]
        assert "ninja --version" in install["run"]
        assert "objdump --version" in install["run"]
        assert "nm --version" in install["run"]
        assert "strip --version" in install["run"]
        assert "clang --version" in install["run"]
        # Locally the same skips must be named before the suite (like
        # warn-clang), not only in the trailing -rs lines: warn-level
        # preflights on the full-suite gates and in doctor.
        for target in ("test", "coverage"):
            assert "warn-cmake" in _makefile_prereqs(target), target
            assert "warn-ninja" in _makefile_prereqs(target), target
            assert "warn-objdump" in _makefile_prereqs(target), target
        # The single-file loop names the same absences up front (like
        # warn-clang/warn-objconv there): a cmake/ninja/objdump test run via
        # test-one must not read green having skipped without the
        # SKIPPED- line the full gates print.
        for target in ("test-one", "test-failed"):
            assert "warn-cmake" in _makefile_prereqs(target), target
            assert "warn-ninja" in _makefile_prereqs(target), target
            assert "warn-objdump" in _makefile_prereqs(target), target
        makefile = _makefile_text()
        assert "SKIPPED-cmake:" in makefile
        assert "SKIPPED-ninja:" in makefile
        assert "SKIPPED-objdump:" in makefile
        assert "SKIPPED-strip:" in makefile
        # objconv has no apt package and tools/objconv/ is gitignored, so
        # CI cannot install it: the step names the skip instead.
        assert "SKIPPED-objconv:" in install["run"]
        assert "tools/objconv/objconv" in install["run"]
        # None of the other optional tools is installed either: the step
        # names each absence instead of leaving it to the -rs lines.
        # openssl is the exception: pinned and probed above, so its
        # test must not read green having never run (noble ships it).
        for skipped in (
            "SKIPPED-pdbutil:",
            "SKIPPED-kuna:",
            "SKIPPED-mingw:",
            "SKIPPED-diec:",
        ):
            assert skipped in install["run"], skipped
        # A broken launcher passes ``command -v`` while its tests still
        # skip (the warn-* probes name this locally): the CI step must
        # probe ``--version`` too or the absence lines read as coverage.
        for broken in (
            "SKIPPED-objconv: objconv launcher present but broken",
            "SKIPPED-pdbutil: llvm-pdbutil launcher present but broken",
            "SKIPPED-kuna: kuna launcher present but broken",
        ):
            assert broken in install["run"], broken
        assert "i686-w64-mingw32-gcc --version" in install["run"]
        assert "x86_64-w64-mingw32-strip --version" in install["run"]
        assert "diec --version" in install["run"]
        # Kuna skip must name the files warn-kuna names: a bare
        # "Kuna decompiler tests" line hid which suite paths never ran.
        for name in (
            "tests/test_named_snapshot.py",
            "tests/test_decompiler.py",
            "tests/test_ne_decompile.py",
        ):
            assert name in install["run"], name
            assert (ROOT / name).is_file(), name
        assert "openssl" in install["run"]
        assert "SKIPPED-openssl:" not in install["run"]
        helper = _ci_apt_install_text()
        assert "[cmake]=" in helper
        assert "[binutils]=" in helper
        assert "[clang]=" in helper
        assert "[openssl]=" in helper

    def test_native_runner_preflight_names_missing_development_files(self, tmp_path: Path) -> None:
        result = subprocess.run(
            ["make", "--no-print-directory", "ensure-unshare-build"],
            cwd=ROOT,
            env={**os.environ, "PKG_CONFIG_LIBDIR": str(tmp_path), "PKG_CONFIG_PATH": ""},
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert result.returncode != 0
        assert "native runner tests need" in result.stdout
        assert "apt install build-essential pkg-config libjson-c-dev" in result.stdout

    def test_native_runner_preflight_probes_user_namespaces(self) -> None:
        """Local preflight mirrors the CI userns probe instead of silently skipping.

        CI relaxes AppArmor and probes `unshare --user --map-root-user true`
        before the suite; locally the same denial only became a skip inside
        test_unshare.py, so a green run hid that the namespace tests never
        exercised the helper. The probe now fails a denied run (``make
        test-one`` stays soft via ``warn-unshare-build``) and names the
        sysctl fix docs/TOOLCHAIN.md documents.
        """
        text = _makefile_text()
        recipe = text.split("ensure-unshare-build:\n", 1)[1].split(
            "\n# `rebrew library vendor`", 1
        )[0]
        assert "unshare --user --map-root-user true" in recipe
        assert "kernel.apparmor_restrict_unprivileged_userns" in recipe
        assert "SKIPPED-unshare:" in recipe
        denied = recipe.split("SKIPPED-unshare:", 1)[1]
        assert "exit 1" in denied.split("fi;")[0], "denied probe must fail, not warn green"
        # Day-to-day soft path must name the same denial without failing the loop.
        warn_recipe = text.split("\nwarn-unshare-build:\n", 1)[1].split("\n\n", 1)[0]
        assert "SKIPPED-unshare:" in warn_recipe
        assert "exit 1" not in warn_recipe
        contributing = _repo_text(ROOT / "CONTRIBUTING.md")
        probe = contributing.split("`ensure-unshare-build` also probes", 1)[1].split("\n\n", 1)[0]
        assert "denied namespace fails `make test` / `make coverage`" in probe
        assert "warns" not in probe
        assert "suite" in probe and "CHECK" in probe

    @pytest.mark.parametrize(
        ("key_exists", "set_exit", "probe_exit", "expected"),
        [(True, 0, 0, 0), (False, 0, 0, 0), (True, 7, 0, 7), (True, 0, 9, 9)],
    )
    def test_ci_enables_and_probes_native_user_namespaces(
        self, key_exists: bool, set_exit: int, probe_exit: int, expected: int
    ) -> None:
        """The ephemeral runner must exercise namespaces, not hide denied tests."""

        job = _ci_yml()["jobs"]["test"]
        steps = job["steps"]
        setup = next(step for step in steps if step["name"] == "Enable native namespace tests")
        assert "if" not in setup
        assert steps.index(setup) < next(
            i
            for i, step in enumerate(steps)
            if step.get("name") == "Run tests under the coverage floor"
        )
        stubs = """
sysctl() {
    [ "$*" = '-n kernel.apparmor_restrict_unprivileged_userns' ] || return 99
    [ "$KEY_EXISTS" = 1 ]
}
sudo() {
    [ "$1" = '-n' ] || return 99
    shift
    [ "$*" = 'sysctl -w kernel.apparmor_restrict_unprivileged_userns=0' ] || return 99
    printf 'set policy\\n'
    return "$SET_EXIT"
}
unshare() {
    [ "$*" = '--user --map-root-user true' ] || return 99
    printf 'probe namespaces\\n'
    return "$PROBE_EXIT"
}
"""
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", stubs + setup["run"]],
            env={
                **os.environ,
                "KEY_EXISTS": str(int(key_exists)),
                "SET_EXIT": str(set_exit),
                "PROBE_EXIT": str(probe_exit),
            },
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert result.returncode == expected, result.stdout + result.stderr
        assert result.stdout.count("set policy") == int(key_exists)
        assert result.stdout.count("probe namespaces") == int(not key_exists or set_exit == 0)

    def test_recipe_messages_quote_no_command_substitution(self) -> None:
        """A backquote inside a double-quoted recipe echo runs its contents.

        ``echo "so `make setup` needs a JDK"`` ran ``make setup`` from the
        failure branch of a setup preflight, which ``make setup`` itself
        depends on, so a host missing the tool recursed without end instead of
        printing the error.
        """
        offenders = [
            f"{number}: {line.strip()}"
            for number, line in enumerate(_makefile_text().splitlines(), 1)
            if re.search(r'echo "[^"]*`', line)
        ]
        assert offenders == []

    def test_clang_family_warns_on_version_drift(self) -> None:
        """warn-clang/-format/-tidy name the CI payload, not just presence.

        CI installs clang/clang-format/clang-tidy at pinned noble
        versions; locally the warn targets checked only that the binary
        existed, so a drifted clang (different assembly, formatting or
        analysis verdicts) read as the same coverage while CI ran the
        pin. Each warns on a version line off the CI payload.
        """
        text = _makefile_text()
        for target, needle in (
            ("warn-clang", "Ubuntu clang version 18."),
            ("warn-clang-format", "Ubuntu clang-format version 18."),
            ("warn-clang-tidy", "LLVM version"),
            ("warn-gcc", "13."),
        ):
            recipe = text.split(f"\n{target}:\n", 1)[1].split("\n\n", 1)[0]
            assert needle in recipe, target
            assert "WARNING:" in recipe, target
            assert "tools/ci_apt_install.sh" in recipe, target
            # Drift is a host-toolchain install, not ``make setup`` (uv sync).
            # Pointing contributors at setup burns an afternoon on a no-op.
            assert "align via 'make setup'" not in recipe, target
            assert "make setup does not install" in recipe, target
            # Empty version output is a broken launcher, not drift-free:
            # the ``""`` branch must name the skip, not pass silently.
            assert "launcher present but broken" in recipe, target
        # warn-cmake/warn-ninja/warn-objdump only checked ``command -v``; a broken
        # stub passed that while the gated tests still skipped unnamed.
        for target, probe in (
            ("warn-cmake", "cmake --version"),
            ("warn-ninja", "ninja --version"),
            ("warn-objdump", "objdump --version"),
        ):
            recipe = text.split(f"\n{target}:\n", 1)[1].split("\n\n", 1)[0]
            assert probe in recipe, target
            assert "launcher present but broken" in recipe, target

    def test_pr_check_installs_the_built_wheel(self) -> None:
        """The wheel smoke install is a CI gate; pr-check has to run it locally.

        ``import rebrew`` and the console script read none of the files
        package-data carries, so a wheel missing ``agent-skills/`` or
        ``py.typed`` installs and runs fine and only fails for the user.
        """
        text = _makefile_text()
        match = re.search(r"(?m)^pr-check:(?P<deps>[^\n]*)$", text)
        assert match is not None
        deps = match.group("deps").split()
        assert "smoke-wheel" in deps
        # After build (which clears dist/) and after sdist-check, so the
        # installed wheel is the one the sdist comparison accepted.
        assert deps.index("build") < deps.index("smoke-wheel")
        assert deps.index("sdist-check") < deps.index("smoke-wheel")
        recipe = text.split("\nsmoke-wheel:", 1)[1].split("\n#", 1)[0]
        # Locked runtime deps, then the wheel overlaid with --no-deps: a live
        # PyPI resolve must not drift past the audited lock.
        assert "ci_uv_sync.sh --frozen --no-dev --no-default-groups --no-install-project" in recipe
        assert "uv pip install --python .venv-pkg --no-deps --no-index" in recipe
        assert "tools/smoke_wheel_install.py" in recipe
        assert ".venv-pkg/bin/rebrew --help" in recipe
        # A missing artifact must be named, not globbed literally into uv.
        assert '[ -f "$$1" ]' in recipe
        # The bytes installed are the bytes the buildinfo describes: a
        # standalone run on a tampered dist/ must not smoke-install whatever
        # wheel happens to sit there.
        assert "wheel-sha256" in recipe
        assert recipe.index("wheel-sha256") < recipe.index("uv pip install")
        # The smoke runs the *installed* wheel: an ambient PYTHONPATH (e.g.
        # `PYTHONPATH=src` from a dev shell) would shadow site-packages with
        # the source tree and the gate would pass on files the wheel never
        # shipped. Both installed-interpreter lines carry the same env scrub
        # as the sync/install lines above them.
        assert (
            "PYTHONNOUSERSITE=1 \\\n\t  .venv-pkg/bin/python tools/smoke_wheel_install.py" in recipe
        )
        assert "PYTHONNOUSERSITE=1 \\\n\t  .venv-pkg/bin/rebrew --help" in recipe
        # `uv venv` creates the smoke interpreter: like the sync/install
        # lines it must run scrubbed, or ambient UV_PYTHON/UV_CACHE_DIR
        # create a venv the pin does not describe.
        assert "PYTHONNOUSERSITE=1 \\\n\t  uv venv --managed-python --offline" in recipe

    def test_wibo_download_is_pinned(self) -> None:
        """``download_wibo`` must not fetch a floating ``latest`` release.

        The metadata digest corroborates the in-tree pin; it cannot be the
        only check, or a republished asset with a rewritten metadata digest
        passes on its own say-so and every host silently changes runner.
        """
        wibo = _repo_text(ROOT / "src/rebrew/wibo.py")
        assert "releases/latest" not in wibo
        assert "_WIBO_VERSION" in wibo
        assert "_WIBO_SHA256" in wibo
        assert "releases/tags/" in wibo

    def test_clone_resembl_preflights_bash(self) -> None:
        """``tools/ci_clone_resembl.sh`` is bash; the target says so, the shell does not."""
        text = _makefile_text()
        assert "ensure-bash" in _makefile_prereqs("clone-resembl")
        assert "command -v bash" in text
        assert _repo_text(ROOT / "tools" / "ci_clone_resembl.sh").startswith("#!/usr/bin/env bash")

    def test_git_and_curl_are_preflighted(self) -> None:
        """git/curl are bootstrap prerequisites doctor must name up front.

        ``make clone-resembl`` shells out to git and ``make biome``
        downloads with curl, but neither appeared in ``make doctor``
        or the CONTRIBUTING table: a minimal host learned about git from
        the clone retry loop and about curl only after ``make setup``
        succeeded. Same shape as the bash preflight.
        """
        text = _makefile_text()
        assert "command -v git" in text
        assert "command -v curl" in text
        assert "ensure-git" in _makefile_prereqs("clone-resembl")
        assert "ensure-git" in _makefile_prereqs("setup")
        assert "warn-curl" in _makefile_prereqs("biome")
        assert "warn-curl" in _makefile_prereqs("setup")
        doctor_line = next(line for line in text.splitlines() if "for check in" in line)
        assert "ensure-git" in doctor_line
        assert "warn-curl" in doctor_line

    def test_gcc_is_preflighted_for_the_sanitizer_check(self) -> None:
        """``make c-sanitizer-check`` compiles with gcc, not cc: it skips
        itself when gcc is absent, so a host with only a clang cc passed
        ``make check``/``make all`` locally while CI's lint job (which
        installs build-essential) ran the ASan/UBSan gate. Doctor and
        ``make check`` must name gcc up front, like clang-tidy.
        """
        text = _makefile_text()
        assert "command -v gcc" in text
        assert "warn-gcc" in _makefile_prereqs("check")
        doctor_line = next(line for line in text.splitlines() if "for check in" in line)
        assert "warn-gcc" in doctor_line
        recipe = text.split("\nwarn-gcc:\n", 1)[1].split("\n\n", 1)[0]
        assert "sanitizer check" in recipe
        assert "SKIPPED-gcc:" in recipe
        # The suite skips without a host C compiler too, so the full
        # gates carry warn-gcc beside warn-clang: test_gen_flirt_pat's
        # ELF-archive tests need gcc, hostcc/preprocessor/ELF tests in
        # the files below need cc, and test_parsers_elf skips
        # whole-module only when both are absent. Naming only the
        # sanitizer check left those files to the trailing -rs lines,
        # reading as run.
        for target in ("test", "coverage", "test-one", "test-failed"):
            assert "warn-gcc" in _makefile_prereqs(target), target
        assert "command -v cc" in recipe
        assert "SKIPPED-cc:" in recipe
        assert "only when gcc is also absent" in recipe
        for name in (
            "tests/test_gen_flirt_pat.py",
            "tests/test_remote_include_bundle.py",
            "tests/test_discover.py",
            "tests/test_ops.py",
            "tests/test_struct_recover.py",
            "tests/test_source_binding.py",
            "tests/test_function_providers.py",
            "tests/test_analysis_capture_inventory.py",
            "tests/test_cmake_flags.py",
            "tests/test_cmake_sources.py",
            "tests/test_c_compile_cost.py",
            "tests/test_parsers_elf.py",
        ):
            assert name in recipe, name
            assert (ROOT / name).is_file(), name

    def test_doctor_covers_every_preflight(self) -> None:
        """``make doctor`` is the one-shot version of the per-target preflights.

        Each check names its own missing prerequisite, but a host missing
        several of them learns about them one failed target at a time. The
        doctor list is a copy, so a new preflight target added later would be
        absent from the one place a contributor is told to look.
        """
        text = _makefile_text()
        recipe = text.split("\ndoctor:\n", 1)[1].split("\n# ", 1)[0]
        checked = set(re.findall(r"(?m)^\tfor check in ([^;]+);", recipe)[0].split())
        used = {
            dep
            for match in re.finditer(r"(?m)^([A-Za-z][A-Za-z0-9_.-]*):([^\n]*)$", text)
            for dep in match.group(2).split()
            if re.fullmatch(r"(?:ensure|warn)-[a-z-]+", dep)
        }
        # One host dep, two strengths: the hard check is the one doctor runs
        # (it is a superset of the soft one, which only downgrades the exit).
        for soft in [name for name in used if name.startswith("warn-")]:
            if soft.replace("warn-", "ensure-", 1) in checked:
                used.discard(soft)
        # Context-specific variants of ensure-extras share the underlying probe:
        for extra in ("ensure-test-extras", "warn-test-extras"):
            if "ensure-extras" in checked:
                used.discard(extra)
        # test-one argument guards (empty T=, FLAGS shape), not host tools:
        # doctor has nothing to report about them before a caller picks a target.
        used.discard("ensure-test-one-t")
        used.discard("ensure-flags-value")
        assert used, "no preflight targets found; the regex may be stale"
        assert used <= checked, f"make doctor skips: {sorted(used - checked)}"
        # Read-only: the report runs the checks, it must not install anything.
        assert "$(MAKE)" in recipe
        assert not re.search(r"(?m)^\t(?:uv |.*uv sync|.*uv pip)", recipe), (
            "make doctor installs nothing; it runs the preflight targets only"
        )

    def test_doctor_separates_bootstrap_gaps_from_host_gaps(self) -> None:
        """A clean clone fails ../resembl and the venv extras by construction.

        The documented bootstrap is doctor, then clone-resembl, then setup, so
        on step 0 those two are the things the next two steps install. Counting
        them as environment failures made `make doctor` exit non-zero on every
        clean clone and print "fix the CHECK lines above before make setup"
        about the lines `make setup` was about to create. Suite-only gaps
        (nasm/bun/patch/userns) and CI-gate tools are the same shape: setup
        and test-one only warn, so doctor must not treat them as host blockers
        that tell contributors to fix AppArmor before `make setup`.
        """
        text = _makefile_text()
        recipe = text.split("\ndoctor:\n", 1)[1].split("\n# ", 1)[0]
        assert "ensure-resembl|ensure-extras|warn-uv-version) bucket=setup" in recipe, (
            "doctor must bucket the checks the bootstrap steps install (sibling, extras, uv pin)"
        )
        assert "ensure-nasm|ensure-bun|ensure-patch|ensure-unshare-build) bucket=suite" in recipe, (
            "suite-only gaps must not block the setup path"
        )
        assert "ensure-local-gates|ensure-clean-tree) bucket=gates" in recipe, (
            "CI-gate tools and the pr-check clean-tree gate must not block the setup path"
        )
        assert "if [ $$st -ne 0 ]; then" in recipe, "doctor must read each check's own exit status"
        assert "if [ $$rc -ne 0 ]; then" in recipe, (
            "a host-tool gap must decide the exit before the setup bucket does"
        )
        assert "if [ $$setup_rc -ne 0 ]; then" in recipe, (
            "a clean clone reports the bootstrap steps instead of failing"
        )
        assert "elif [ $$suite_rc -ne 0 ] || [ $$gates_rc -ne 0 ]; then" in recipe, (
            "suite/gate gaps alone must still exit zero with a named note"
        )
        assert "host tools and setup ok; continue with make test-one" in recipe, (
            "suite/gate-only gaps must not send contributors back through clone-resembl/setup"
        )
        assert "continue with make clone-resembl / make setup, then make test-one" not in recipe, (
            "that path is for the setup bucket, not for suite/gate-only gaps"
        )
        # A host-tool gap still fails: only setup/suite/gates may pass.
        assert "exit 1" in recipe and "environment incomplete" in recipe

    @pytest.mark.parametrize("target", sorted(_makefile_uv_targets()))
    def test_uv_targets_preflight_uv(self, target: str) -> None:
        """A missing uv must be a named error, not a bare ``uv: not found`` from the recipe."""
        assert _UV_PREFLIGHTS & _makefile_prereqs(target), (
            f"make {target} runs uv without a preflight"
        )

    def test_project_uv_targets_preflight_resembl(self) -> None:
        """Hard ``ensure-resembl`` only where the similarity group resolves.

        ``ensure-resembl`` was first gated only on ``setup``/``audit``, then
        on every project ``uv run``. The blanket gate was wrong: a clean
        archive without ``../resembl`` syncs and runs ``pytest``/``ruff``
        fine (default groups never resolve the path dep), so day-to-day
        targets carry the soft ``warn-resembl`` like a missing nasm in
        ``test-one``. Their recipes pass ``--no-default-groups`` so uv
        cannot half-create a venv against the missing sibling either.
        Artifact targets run ``--no-project``/``--no-sources`` and stay
        sibling-free by construction. The venv probes (``ensure-extras``,
        ``ensure-test-extras``, ``warn-test-extras``) run ``--no-sync`` over an
        existing venv and never resolve the path dep (``TestRequireExtras`` runs
        them without a sibling). ``warn-uv-version`` runs only ``uv --version``.
        """
        sibling_free = {
            "build",
            "sbom",
            "sdist-check",
            "smoke-wheel",
            "verify-dist",
            "add-dep",
            "ensure-extras",
            "ensure-test-extras",
            "warn-test-extras",
            "warn-uv-version",
        }
        hard_gated = {"setup", "audit", "types", "test", "coverage", "release-check"}
        soft_gated = _makefile_uv_targets() - sibling_free - hard_gated
        text = _makefile_text()
        recipe = text.split("\nwarn-resembl: ensure-uv\n", 1)[1].split("\n\n", 1)[0]
        assert "SKIPPED-resembl" in recipe and "exit 1" not in recipe, (
            "warn-resembl must warn, never fail the default-group loop"
        )
        for target in sorted(hard_gated):
            assert "ensure-resembl" in _makefile_prereqs(target), (
                f"make {target} resolves the similarity group without ensure-resembl"
            )
            assert "warn-resembl" not in _makefile_prereqs(target), target
        for target in sorted(soft_gated):
            prereqs = _makefile_prereqs(target)
            assert "warn-resembl" in prereqs, f"make {target} runs project uv without warn-resembl"
            assert "ensure-resembl" not in prereqs, target
        # Non-vacuity: the sibling-free assertions only run for names the
        # Makefile actually runs under uv; require at least one such gate
        # and that the soft-gated set is non-empty, or a Makefile change
        # shrinking _makefile_uv_targets() empties both loops silently.
        assert soft_gated, "no soft-gated uv targets; warn-resembl check would be vacuous"
        assert sibling_free & _makefile_uv_targets(), (
            "no sibling-free uv target; check would be vacuous"
        )
        for target in sorted(sibling_free):
            if target in _makefile_uv_targets():
                assert "ensure-resembl" not in _makefile_prereqs(target), target
                assert "warn-resembl" not in _makefile_prereqs(target), target

    def test_ensure_resembl_canonicalizes_without_gnu_readlink(self) -> None:
        """``readlink -f`` is GNU-only; BSD/macOS readlink rejects it.

        ``ensure-resembl`` compares ``RESEMBL_DIR`` with the ``../resembl``
        link the lock resolves. Without canonicalization the literal
        fallback false-positives on macOS, where ``/tmp`` is a symlink to
        ``/private/tmp``: a resolved dir and an unresolved link to it
        compare unequal and ``make setup`` aborts on a phantom conflict.
        ``cd`` + ``pwd -P`` is POSIX and resolves every prefix symlink, so
        it must back up ``readlink -f`` before the literal fallback.
        """
        text = _makefile_text()
        for marker in ("dir_real=$$(readlink", "link_real=$$(readlink"):
            canon = next(line for line in text.splitlines() if marker in line)
            assert "pwd -P" in canon, f"{marker} lacks the POSIX fallback: {canon!r}"
            assert canon.index("pwd -P") < canon.rindex("|| echo"), canon

    def test_uv_pin_fails_on_version_drift(self) -> None:
        """warn-uv-version must exit 1 on a mismatch, not warn and ship.

        ``build`` records the installed uv in dist/rebrew.buildinfo and
        ``verify-dist`` refuses a record that differs from the installed
        uv, so a warned-but-built drifted artifact could never verify --
        and a second builder on the pin would hash-diff it as
        non-reproducible. The gate that resolves the lock or ships an
        artifact is ``setup``/``build``/``sbom``/``add-dep``; day-to-day
        gates on an already-synced venv keep the cheap ``ensure-uv`` only.
        A subprocess run proves the exit code the recipe text only claims.
        """
        import subprocess

        for target in ("setup", "build", "sbom", "add-dep"):
            assert "warn-uv-version" in _makefile_prereqs(target), target
        text = _makefile_text()
        recipe = text.split("\nwarn-uv-version:", 1)[1].split("\nensure-resembl:", 1)[0]
        assert "exit 1" in recipe
        assert "ERROR: uv" in recipe
        # ensure-uv must probe that a present uv runs, not only exists:
        # every recipe shells out to ``uv run``, so a broken stub that
        # passed ``command -v`` failed opaquely in the first recipe.
        ensure_uv = text.split("\nensure-uv:\n", 1)[1].split("\n\n", 1)[0]
        assert "uv --version" in ensure_uv
        assert "launcher present but broken" in ensure_uv
        result = subprocess.run(
            ["make", "--no-print-directory", "warn-uv-version", "UV_VERSION=9.9.9"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert result.returncode != 0, (result.stdout, result.stderr)
        assert "differs from CI pin" in result.stdout + result.stderr

    def test_uv_target_discovery_finds_every_recipe_caller(self) -> None:
        """The derived set must not silently go empty and pass the gate above."""
        discovered = _makefile_uv_targets()
        assert {"test", "test-one", "types", "build", "release-check", "sdist-check"} <= discovered

    def test_dev_group_gates_install_their_own_binaries(self) -> None:
        """``--no-default-groups`` alone leaves a clean clone without ruff/pytest.

        ``uv run --no-default-groups`` syncs no default groups, so a fresh
        checkout with no ``.venv`` from ``make setup`` has neither ruff nor
        pytest: ``make lint`` fails with "Failed to spawn: ruff" and
        ``make platforms`` with "No module named pytest", naming neither
        the missing venv nor the fix. CI never sees it because its sync
        steps install the default groups first; ``make test-one`` already
        spelled ``--group dev``, so the day-to-day gates now mirror it.
        The documented Windows/macOS ``platforms`` line in CONTRIBUTING
        carries the same flag or it fails the same way.
        """
        text = _makefile_text()
        for target, binary in (
            ("lint:", "ruff check ."),
            ("format:", "ruff format ."),
            ("format-check:", "ruff format --check ."),
            ("check:", "pre-commit run --all-files"),
            ("cli-contract:", "pytest -q -rs"),
            ("platforms:", "python -m pytest tests/test_platforms.py"),
            ("gen-skills-check:", "pytest tests/test_skills_sync.py"),
        ):
            recipe = text.split("\n" + target, 1)[1].split("\n\n", 1)[0]
            assert "--no-default-groups --group dev" in recipe, target
            assert binary in recipe, target
        contributing = _repo_text(ROOT / "CONTRIBUTING.md")
        assert (
            "uv run --frozen --managed-python --python 3.15.3 "
            "--no-default-groups --group dev python -m pytest "
            "tests/test_platforms.py"
        ) in contributing

    def test_platforms_spellings_agree_on_the_pinned_interpreter(self) -> None:
        """``make platforms``, CI, and the no-make line run one interpreter.

        The Makefile pins `--managed-python --python $(PYTHON_PIN)` so a
        system CPython reporting the same version string (different zlib)
        cannot silently change what the gate runs; the spelled-out CI step
        and the CONTRIBUTING no-make line (the Windows/macOS route) spelled
        a bare `uv run --frozen`, so the same tree ran a different
        interpreter and dependency set after push than locally. All three
        spellings now carry the managed pin and the dev group; the CI step
        reads the pin from `.python-version` so it cannot drift from the
        Makefile pin on an interpreter bump.
        """

        recipe = _makefile_text().split("\nplatforms:", 1)[1].split("\n\n", 1)[0]
        assert "--managed-python --python $(PYTHON_PIN)" in recipe
        assert "--no-default-groups --group dev" in recipe
        job = _ci_yml()["jobs"]["platforms"]
        step = next(s for s in job["steps"] if s["name"] == "Run the platform tests")
        # The CI step derives the pin from .python-version at run time
        # (like the Makefile's PYTHON_PIN) instead of spelling the patch
        # literal: a copied literal drifts from .python-version on the
        # next interpreter bump and silently runs the old pin.
        assert '_python_pin="$(cat .python-version)"' in step["run"], step["run"]
        assert '--managed-python --python "$_python_pin"' in step["run"], step["run"]
        assert "--no-default-groups --group dev" in step["run"], step["run"]

    def test_precommit_hook_uv_runs_use_the_dev_group(self) -> None:
        """Hook ``uv run`` lines resolve like the Makefile day-to-day gates.

        Every Makefile gate that spawns a dev-group binary spells
        ``--no-default-groups --group dev`` so a clone without the sibling
        ``../resembl`` checkout (or without ``make setup`` yet) runs
        ``make lint``/``make check`` tools instead of dying inside uv
        resolving the full lock. The pre-commit hooks spelled a bare
        ``uv run`` (default groups), so a direct ``pre-commit run`` /
        installed hook synced a different dependency set than
        ``make lint`` on the same tree and failed on the missing
        sibling where the Makefile gate passed; the CI pre-commit job
        skips the ruff hooks and always clones the sibling, so only
        local runs saw it. Pin every hook ``uv run`` to the dev group.
        """

        config = _pre_commit_config()
        entries = [
            (hook["id"], hook["entry"])
            for repo in config["repos"]
            for hook in repo.get("hooks", [])
            if "uv run" in hook.get("entry", "")
        ]
        assert entries, "no uv entries scanned in .pre-commit-config.yaml"
        for hook_id, entry in entries:
            assert entry.count("uv run") == entry.count("--no-default-groups --group dev"), (
                hook_id,
                entry,
            )

    def test_types_preflights_the_prove_extra(self) -> None:
        """Without the extra every angr reference is Any: 39 phantom ty errors, no cause."""
        assert "ensure-extras" in _makefile_prereqs("types")
        hook = _pre_commit_config_text().split("- id: ty\n", 1)[1].split("- id:", 1)[0]
        assert re.search(r"(?m)^\s*entry: make --no-print-directory types\s*$", hook)

    def test_types_fails_on_a_ty_warning(self) -> None:
        """A ty warning is a finding: ``make types`` (CI's type gate) exits non-zero on one."""
        recipe = _makefile_text().split("\ntypes:", 1)[1].split("\n\n", 1)[0]
        assert re.search(r"\bty check --error-on-warning\s*$", recipe), recipe[-200:]
        # `ty` lives in the dev group: spell it like every other dev-binary
        # gate (ruff/pytest above) so a fresh venv without `make setup`
        # spawns it from the lock instead of failing `Failed to spawn: ty`
        # (the AGENTS.md canonical form in TestContributorToolPins).
        assert "--no-default-groups --group dev ty check" in recipe, recipe[-300:]

    def test_ty_defect_rules_are_errors(self) -> None:
        """division-by-zero/disjoint-cast are errors in config, not warnings nobody reads."""
        rules = _pyproject_text().split("[tool.ty.rules]", 1)[1].split("[tool.ty.analysis]", 1)[0]
        assert 'division-by-zero = "error"' in rules
        assert 'disjoint-cast = "error"' in rules
        for rule in (
            "blanket-ignore-comment",
            "deprecated",
            "invalid-ignore-comment",
            "redundant-cast",
            "redundant-condition",
            "renamed-rule-in-ignore-comment",
            "unknown-rule-in-ignore-comment",
            "unused-ignore-comment",
            "mismatched-enum-name",
            "mismatched-namedtuple-name",
            "mismatched-newtype-name",
            "mismatched-paramspec-name",
            "mismatched-sentinel-name",
            "mismatched-type-alias-name",
            "mismatched-typeddict-name",
            "mismatched-typevar-name",
            "mismatched-typevartuple-name",
            "possibly-missing-implicit-call",
            "possibly-missing-import",
            "possibly-missing-submodule",
            "pydantic-discarded-extra-argument",
            "redundant-final-classvar",
            "single-overload",
            "subclass-of-dataclass-with-order",
            "suspicious-type-is-narrowing",
            "truthiness-test-of-callable",
            "truthiness-test-of-iterable",
            "undefined-reveal",
            "unresolved-global",
            "unsupported-base",
            "unsupported-dynamic-base",
            "unused-coroutine",
            "unused-type-ignore-comment",
            "ambiguous-protocol-member",
            "dynamic-function-decorator-return",
            "experimental-syntax",
            "ineffective-final",
            "invalid-enum-member-annotation",
            "invalid-legacy-positional-parameter",
            "invalid-named-tuple-override",
            "missing-override-decorator",
            "unsound-yield",
            "useless-overload-body",
        ):
            assert f'{rule} = "error"' in rules, rule

    def test_types_preflights_the_similarity_group(self) -> None:
        """scoring.py imports rapidfuzz/resembl, both typed: silence would hide a real gap."""
        assert "ensure-extras" in _makefile_prereqs("types")
        guard = _repo_text(ROOT / "tools" / "require_extras.py")
        assert '"rapidfuzz", "resembl"' in guard
        assert "--group similarity" in guard
        pyproject = _pyproject_text()
        overrides = pyproject.split("[tool.ty.analysis]", 1)[1]
        assert '"rapidfuzz"' not in overrides, (
            "rapidfuzz ships type information; an allowed-unresolved-imports entry would "
            "mute the check instead of asking for the group to be installed"
        )

    def test_pre_push_pytest_hook_runs_make_test(self) -> None:
        """Pre-push must hit ``ensure-nasm``; a bare pytest skips asm tests CI runs."""
        text = _pre_commit_config_text()
        hook = text.split("- id: pytest\n", 1)[1].split("- id:", 1)[0]
        assert re.search(r"(?m)\bexec make --no-print-directory test'\s*$", hook)
        assert 'unset "$name"' in hook
        assert "git rev-parse --local-env-vars" in hook
        assert "stages: [pre-push]" in hook

    def test_skill_command_validator_runs_in_the_check_gate(self) -> None:
        """The SKILL.md flag validator must run where `make check` and CI run it.

        docs/contributing/STYLE.md names `tools/validate_skill_commands.py` as a drift gate, but
        the hook sat in the `manual` stage, which no documented command
        invokes: `make check`, `make pr-check` and the CI pre-commit job all
        skipped it, so a flag a skill documents and the CLI no longer accepts
        passed every gate. Only pytest may be stage-gated away.
        """
        text = _pre_commit_config_text()
        hook = text.split("- id: validate-skill-commands\n", 1)[1]
        hook = hook.split("\n      - id:", 1)[0]
        assert "stages: [manual]" not in hook
        assert "pass_filenames: false" in hook
        # The validator's argparse takes no positional arguments, so a hook
        # that passed filenames would fail on every run. The entry carries
        # the full ambient scrub (see the header): pin its tail, not the
        # long `env -u` list, which test_python_gate_entries_pin_standard_mode
        # counts per `uv run`.
        assert re.search(
            r"RELOCATABLE(?: -u UV_TOOL_DIR)? UV_NO_CONFIG=1 RUSTFLAGS=\"--remap-path-prefix=\$PWD=\.\" RUSTC_WRAPPER=\s*\n\s*RUSTC_WORKSPACE_WRAPPER=(?: RUSTDOCFLAGS=)? uv run --frozen --managed-python\s*\n\s*--python 3\.15\.3 --no-default-groups --group dev python tools/validate_skill_commands\.py",
            hook,
        )
        config = _pre_commit_config()
        validator = next(
            h
            for repo in config["repos"]
            for h in repo["hooks"]
            if h["id"] == "validate-skill-commands"
        )
        assert validator.get("stages", ["pre-commit"]) == ["pre-commit"]
        # `make check` is `pre-commit run --all-files`, so a stage-gated hook
        # is one no gate invokes.
        assert "pre-commit run --all-files" in _makefile_text()

    def test_skills_ref_hook_covers_rendered_tree(self) -> None:
        """A rendered `.agents/skills/` SKILL.md edit must validate locally.

        The canonical tree under `src/rebrew/agent-skills/` is the one
        `skills-ref` named, but this repo checks in (and edits) the
        rendered copy under `.agents/skills/` too, pinned to the
        canonical tree by `test_skills_sync`. A broken-frontmatter
        rendered edit previously selected no hook at the commit stage
        and only failed later; the same validate command now runs on
        either tree's SKILL.md (never `references/*.md`, which the
        validator rejects as not-a-directory).
        """

        config = _pre_commit_config()
        hook = next(h for repo in config["repos"] for h in repo["hooks"] if h["id"] == "skills-ref")
        pattern = hook["files"]
        assert re.search(pattern, "src/rebrew/agent-skills/rebrew-workflow/SKILL.md")
        assert re.search(pattern, ".agents/skills/rebrew-workflow/SKILL.md")
        # Nested skills validate too: the shipped tree is walked
        # recursively, so a nested SKILL.md committed under
        # either root must select the hook, not slip past both.
        assert re.search(pattern, "src/rebrew/agent-skills/group/nested/SKILL.md")
        assert re.search(pattern, ".agents/skills/group/nested/SKILL.md")
        assert not re.search(
            pattern, "src/rebrew/agent-skills/rebrew-workflow/references/round-trip.md"
        )
        assert not re.search(pattern, ".agents/skills/rebrew-workflow/references/round-trip.md")

    def test_ruff_config_hook_covers_pyproject_toml(self) -> None:
        """A ruff-config-only edit must run ruff, not skip both ruff hooks.

        pyproject.toml carries [tool.ruff]/[tool.ruff.format], but it is
        not a python file: ruff-check/ruff-format (types: [python]) report
        "(no files to check) Skipped" for it, so a typo'd key (unknown
        field, bad type) passed locally and only failed CI's `make lint`
        (`ruff check .`, exit 2). The ruff-config hook names the file and
        runs both commands over the whole tree; this pin fails if the
        `files:` pattern or either command drops out, mirroring the
        .shellcheckrc pin. Whole-tree, not the config file alone: a
        tightening edit (a newly selected rule, a dropped per-file
        ignore) parses clean yet flags untouched files, and judging
        only the config read green until CI's lint job. uv.lock is a
        carrier too: `uv run --frozen` resolves the ruff binary from
        the lock, so a lock-only version bump changes the ruleset
        judging the tree while touching no python file or config.
        """
        text = _pre_commit_config_text()
        hook = text.split("- id: ruff-config\n", 1)[1].split("- id:", 1)[0]
        assert (
            r"files: ^(Makefile|uv\.lock|((src|tests|tools|scripts|benchmarks)/([^/]+/)*)?"
            r"(pyproject\.toml|ruff\.toml|\.ruff\.toml))$" in hook
        ), (
            "ruff-config hook files must name every ruff config carrier"
            " (pyproject.toml ([tool.ruff] lives there), ruff.toml and"
            " .ruff.toml, which ruff reads in preference to pyproject,"
            " Makefile, whose lint/format-check recipes carry the"
            " scope: a Makefile-only narrowing reached no ruff hook,"
            " and uv.lock, which pins the ruff binary itself under"
            " --frozen: a lock-only bump reached no ruff hook)."
            " Hierarchical carriers under src/, tests/, tools/,"
            " scripts/ or benchmarks/ match too: ruff resolves the"
            " nearest config upward per file, so a nested carrier"
            " judges its subtree in CI while the root-only pattern"
            " triggered no hook"
        )
        # Fixture trees stay out: a pyproject.toml under tests/fixtures/
        # is test data the gate reads as input, never a live carrier.
        assert "exclude: ^tests/fixtures/" in hook, (
            "ruff-config must exclude tests/fixtures/ (fixture"
            " pyproject.toml files are test data, not config carriers)"
        )
        # The ambient scrub wraps the entry; compare on whitespace-folded
        # text so the wrapped `ruff` / `format` split still reads as one command.
        folded = " ".join(hook.split())
        assert "ruff check ." in folded and "ruff format --check ." in folded, (
            "ruff-config must run both commands the lint job runs, over the tree"
        )
        assert "pass_filenames: false" in hook, (
            "ruff-config must not pass the config file as the only input: "
            "judging it alone misses every tightening edit"
        )

    def test_ruff_hooks_cover_pyi_stubs(self) -> None:
        """A stub-only edit must reach ruff locally, not only in CI.

        identify tags ``.pyi`` files ``pyi``, not ``python``, so
        ``types: [python]`` never passed one to either ruff hook;
        ``ruff check .`` in CI's ``make lint`` reads stubs, so a broken
        stub passed every local hook and failed only after push.
        ``types_or`` is required: ``types: [python, pyi]`` would demand
        both tags on one file (no file qualifies) and skip everything.
        """

        config = _pre_commit_config()
        hooks = {h["id"]: h for r in config["repos"] for h in r["hooks"]}
        for hook_id in ("ruff-check", "ruff-format"):
            assert hooks[hook_id].get("types_or") == ["python", "pyi"], hook_id
            assert "types" not in hooks[hook_id], hook_id

    def test_ruff_format_hook_checks_without_rewriting(self) -> None:
        """``ruff-format`` hook must check like CI, not rewrite in place.

        CI's lint job runs ``make lint`` (which depends on
        ``format-check``: ``ruff format --check``), which fails without
        mutating the tree. The hook spelled a bare
        ``ruff format``, so ``make check``/pre-commit rewrote drifted files
        and failed with "files were modified by this hook" while the same
        tree passed on rerun — a first-run local failure CI never sees,
        and dirty state between runs. The fix is ``make format``; the hook
        only reports, like the ``ruff-config`` hook's ``--check`` half.
        """

        config = _pre_commit_config()
        hooks = {h["id"]: h for r in config["repos"] for h in r["hooks"]}
        entry = " ".join(hooks["ruff-format"]["entry"].split())
        assert "ruff format --check" in entry, entry[-200:]

    def test_shellcheck_hook_is_installed_before_it_runs(self) -> None:
        """The hook exits 0 without shellcheck, so CI must install it or the gate is silent."""
        text = _pre_commit_config_text()
        hook = text.split("- id: shellcheck\n", 1)[1].split("- id:", 1)[0]
        assert "command -v shellcheck" in hook
        assert "SKIPPED-shellcheck: not on PATH" in hook, (
            "bare SKIPPED token names no reason; the skip must say why"
        )
        assert "SKIPPED-shellcheck: launcher present but broken" in hook, (
            "a broken shellcheck on PATH must name its skip like warn-shellcheck does"
        )
        assert "types: [shell]" in hook
        # .shellcheckrc is the rule set (enable=all) but carries no
        # pre-commit shell type, so types:[shell] never passes it to the
        # shellcheck hook and an rc-only edit triggered no shellcheck
        # run locally (only the shellcheckrc presence hook below). The
        # shellcheck-rules hook names the rc and re-judges every tracked
        # shell file under the edited rules in the same commit, so a
        # tightening that flags a tools/*.sh fails here, not only in CI.
        rules_hook = text.split("- id: shellcheck-rules\n", 1)[1].split("- id:", 1)[0]
        assert (
            r"files: ^(\.shellcheckrc|Makefile|tools/ci_apt_install\.sh"
            r"|.*\.(sh|bash))$" in rules_hook
        ), (
            "shellcheck-rules hook files must name .shellcheckrc (enable=all lives there),"
            " Makefile (warn-shellcheck's SKIPPED lines live there, so a"
            " Makefile-only edit to them must re-run this re-judgement locally),"
            " tools/ci_apt_install.sh (it pins the exact shellcheck version"
            " CI installs, so a pin-only bump must re-judge the set locally), and"
            " every tracked shell file in any directory (the entry re-judges"
            r" `git ls-files | grep -E '\.(sh|bash)$'`, so a tools/-only selector"
            " would miss a shell file outside tools/)"
        )
        rules_match = re.search(r"(?m)^\s+files: (.+)$", rules_hook)
        assert rules_match is not None, "shellcheck-rules hook must declare a files: pattern"
        rules_files = rules_match.group(1)
        for consumer in (
            "tools/ci_install_bun.sh",
            "tools/ci_install_biome.sh",
            "scripts/helper.sh",
        ):
            assert re.match(rules_files, consumer), consumer
        # The apt pin carrier is already matched by the shell glob;
        # named so a tools/-only narrowing cannot drop it silently:
        # it pins the exact shellcheck version these sets are judged by.
        assert re.match(rules_files, "tools/ci_apt_install.sh")
        assert "pass_filenames: false" in rules_hook, (
            "shellcheck-rules hook must ignore staged filenames and re-judge the tracked shell set"
        )
        assert "git ls-files" in rules_hook and r"\.(sh|bash)$" in rules_hook, (
            "shellcheck-rules hook must derive the shell-file set from the tree, not a hand-kept list"
        )
        assert "SKIPPED-shellcheck: not on PATH" in rules_hook
        assert "SKIPPED-shellcheck: launcher present but broken" in rules_hook
        # The shellcheckrc hook names it and fails closed, and this pin
        # fails if a typo'd directive (shellcheck silently ignores
        # unknown rc keys, dropping enable=all so style-class findings
        # vanish) or a dropped enable reaches the tree: the gate must
        # say it weakened, not pass quietly.
        rc_hook = text.split("- id: shellcheckrc\n", 1)[1].split("- id:", 1)[0]
        assert r"files: ^(\.shellcheckrc|Makefile|.*\.(sh|bash))$" in rc_hook, (
            "shellcheckrc hook files must name .shellcheckrc (enable=all lives there),"
            " Makefile (warn-shellcheck's SKIPPED lines live there, so a"
            " Makefile-only edit to them must re-run this pin locally), and"
            " every tracked shell file in any directory (consumed under the rc)"
        )
        rc_match = re.search(r"(?m)^\s+files: (.+)$", rc_hook)
        assert rc_match is not None, "shellcheckrc hook must declare a files: pattern"
        rc_files = rc_match.group(1)
        for consumer in (
            "tools/ci_install_bun.sh",
            "tools/ci_install_biome.sh",
            "scripts/helper.sh",
        ):
            assert re.match(rc_files, consumer), consumer
        assert "pass_filenames: false" in rc_hook and ".shellcheckrc || true" in rc_hook, (
            "shellcheckrc hook must read the fixed .shellcheckrc, not $@,"
            " or a Makefile trigger would grep the Makefile as directives"
        )
        assert 'grep -qx "enable=all"' not in rc_hook, (
            "shellcheckrc hook must not pass on enable=all presence alone:"
            " a disable= line riding beside it would weaken the gate silently"
        )
        assert '"$directives" = "enable=all"' in rc_hook, (
            "shellcheckrc hook must fail closed unless enable=all is the"
            " only directive (comments/blanks excluded)"
        )
        rc_directives = [
            line.strip()
            for line in _repo_text(ROOT / ".shellcheckrc").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        assert rc_directives == ["enable=all"], (
            ".shellcheckrc must carry exactly enable=all: shellcheck silently"
            " ignores a typo'd directive key, so any other content weakens"
            " the gate with no red step"
        )
        ci = _ci_yml_text()
        pre_commit_job = next(
            block
            for block in _JOB_BLOCKS_RE.split(ci)
            if block.splitlines()[0].strip().rstrip(":") == "pre-commit"
        )
        assert "shellcheck" in pre_commit_job
        assert pre_commit_job.index("shellcheck") < pre_commit_job.index("make check")
        # Probe the binary after install: the hook exits 0 without it, so
        # an install leaving shellcheck off PATH must fail here, not skip
        # the gate green.
        assert "shellcheck --version" in pre_commit_job, (
            "CI must probe shellcheck after installing it or the hook skips green"
        )

    def test_tools_shell_scripts_pass_shellcheck_enable_all(self) -> None:
        """Every tools/*.sh must pass shellcheck under .shellcheckrc enable=all.

        CI's pre-commit job installs shellcheck and runs the hook on these
        files; a local SC1007/SC2312 slip would turn that gate red after push.
        Skip when shellcheck is absent (the hook itself skips the same way).
        """
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            pytest.skip("shellcheck not on PATH (CI installs it)")
        scripts = list(_tools_sh_files())
        assert scripts, "expected tools/*.sh helpers"
        result = subprocess.run(
            [shellcheck, "-x", *map(str, scripts)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
            cwd=ROOT,
        )
        assert result.returncode == 0, result.stdout + result.stderr

    def test_shell_syntax_hook_covers_makefile_and_uv_env(self, tmp_path: Path) -> None:
        """Recipes and workflow/action run blocks parse locally, or the defect ships.

        ``types: [shell]`` never selects the Makefile and no YAML gate
        parses the shell inside a ``run:`` block, so without this hook
        an unbalanced ``if`` in any body passes every local gate
        and fails only when that target/job next runs. The hook
        parse-checks (full ShellCheck is unsound on make idioms) via
        ``tools/check_shell_syntax.py``; pin the selector, the tool,
        and that the extracted bodies actually parse on a clean tree.
        """
        text = _pre_commit_config_text()
        hook = text.split("- id: shell-syntax\n", 1)[1].split("- id:", 1)[0]
        assert (
            r"files: ^(Makefile|\.pre-commit-config\.yaml|\.shellcheckrc|\.github/actions/[^/]+/action\.y(a)?ml|\.github/workflows/[^/]+\.y(a)?ml|tools/check_shell_syntax\.py|tools/([^/]+/)*[^/]+\.(sh|bash)|promo/([^/]+/)*[^/]+\.(sh|bash)|tests/([^/]+/)*[^/]+\.(sh|bash))$"
            in hook
        ), (
            "shell-syntax hook must select the Makefile, its own config, .shellcheckrc, composite actions, workflows, tool scripts (nested included: the parser globs recursively), promo and tests tracked shell scripts (the parser default globs them too) and its parser"
        )
        assert "tools/check_shell_syntax.py" in hook
        # The entry runs the tool's no-argument default (the parser is
        # a trigger, not an input check_files accepts); the default
        # globs every gate file on disk, pinned against disk below.
        assert "python tools/check_shell_syntax.py' --" in hook
        assert "SKIPPED-shell-syntax:" in hook, (
            "a missing parser must name its skip, not pass silently"
        )
        from tools.check_shell_syntax import (
            DEFAULT_GATE_FILES,
            check_files,
            extract_yaml_run_blocks,
        )

        assert {
            Path("Makefile"),
            Path(".pre-commit-config.yaml"),
            UV_ENV_ACTION.relative_to(ROOT),
            CI_YML.relative_to(ROOT),
            SYNC_YML.relative_to(ROOT),
        } <= set(DEFAULT_GATE_FILES)
        # The tool's default and the hook selector both glob: a .yaml
        # workflow/action or a tools/ script must be parse-checked
        # without editing either list, or the selector drift passes
        # green. Pin the default against every gate file on disk and
        # the selector against each extension the default globs.
        from tools.check_shell_syntax import gate_files

        assert set(gate_files(ROOT)) == set(DEFAULT_GATE_FILES), (
            "gate_files(ROOT) drifted from DEFAULT_GATE_FILES (import-time cwd)"
        )
        on_disk = {
            Path("Makefile"),
            Path(".pre-commit-config.yaml"),
            *(path.relative_to(ROOT) for path in _tools_sh_files()),
            *(p.relative_to(ROOT) for p in (ROOT / "tools").rglob("*.bash")),
            *(p.relative_to(ROOT) for p in (ROOT / "promo").rglob("*.sh")),
            *(p.relative_to(ROOT) for p in (ROOT / "promo").rglob("*.bash")),
            *(p.relative_to(ROOT) for p in (ROOT / "tests").rglob("*.sh")),
            *(p.relative_to(ROOT) for p in (ROOT / "tests").rglob("*.bash")),
            *(path.relative_to(ROOT) for path in _github_workflow_files()),
            *(path.relative_to(ROOT) for path in _github_action_files()),
        }
        assert set(DEFAULT_GATE_FILES) == on_disk, (
            "DEFAULT_GATE_FILES drifted from the gate files on disk; "
            "add the new gate file to Makefile BUILD_INPUTS"
        )
        assert ".y(a)?ml" in hook and "tools/([^/]+/)*" in hook, hook
        # A nested tools/ script is a gate file too: the default glob
        # and the selector both reach it, so it parse-checks locally
        # instead of failing only when a recipe next runs it.
        selector = re.search(r"(?m)^        files: (.+)$", hook)
        assert selector is not None and re.search(selector.group(1), "tools/lib/helper.sh")
        nested = tmp_path / "tools" / "lib"
        nested.mkdir(parents=True)
        (nested / "helper.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        assert Path("tools/lib/helper.sh") in gate_files(tmp_path)
        (nested / "helper.bash").write_text("#!/bin/bash\necho hi\n", encoding="utf-8")
        assert Path("tools/lib/helper.bash") in gate_files(tmp_path)
        # promo/ and tests/ scripts are in the no-argument default too:
        # the selector names them, so a default that never globbed them
        # triggered the hook but parse-checked none of them.
        assert Path("promo/encode.sh") in DEFAULT_GATE_FILES
        promo_nested = tmp_path / "promo" / "sub"
        promo_nested.mkdir(parents=True)
        (promo_nested / "enc.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        assert Path("promo/sub/enc.sh") in gate_files(tmp_path)
        # .bash helpers are in the default too (rglob "*.bash" above);
        # the selector must name them or a broken helper parse-checks
        # nowhere locally.
        assert re.search(selector.group(1), "promo/sub/enc.bash")
        assert re.search(selector.group(1), "tests/helper.bash")
        assert re.search(selector.group(1), "tools/lib/helper.bash")
        assert check_files(list(DEFAULT_GATE_FILES), ROOT) == []
        # A broken workflow run block must fail the parse, not be skipped
        # by a selector that only ever looked at the composite action.
        broken = (
            "name: x\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - name: Bad\n        shell: bash\n        run: |\n"
            "          if true; then echo hi\n"
        )
        blocks = extract_yaml_run_blocks(broken, Path("ci.yml"))
        assert blocks and blocks[0][1] == "bash"

    def test_shell_syntax_fails_closed_on_broken_bodies(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Broken, empty, and missing inputs error; none reads as a pass."""
        from tools.check_shell_syntax import check_files

        (tmp_path / "Makefile").write_text("x:\n\tif true; then echo hi\n", encoding="utf-8")
        errors = check_files([Path("Makefile")], tmp_path)
        assert any("syntax error" in e for e in errors), errors
        (tmp_path / "Makefile").write_text("# no targets\n", encoding="utf-8")
        errors = check_files([Path("Makefile")], tmp_path)
        assert any("no shell bodies" in e for e in errors), errors
        errors = check_files([Path("Makefile")], tmp_path / "missing-root")
        assert any("unreadable" in e for e in errors), errors
        (tmp_path / "Makefile").write_text("x:\n\techo hi\n", encoding="utf-8")
        assert check_files([Path("Makefile")], tmp_path) == []
        # The same fail-closed contract on a workflow-shaped file, and a
        # non-sh/bash step is a named skip, never a false POSIX parse.
        workflow = tmp_path / "ci.yml"
        workflow.write_text(
            "name: x\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - name: Bad\n        shell: bash\n        run: |\n"
            "          if true; then echo hi\n",
            encoding="utf-8",
        )
        errors = check_files([Path("ci.yml")], tmp_path)
        assert any("syntax error" in e for e in errors), errors
        workflow.write_text(
            "name: x\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - name: Win\n        shell: pwsh\n        run: |\n"
            "          if ($true) { Write-Host hi }\n",
            encoding="utf-8",
        )
        assert check_files([Path("ci.yml")], tmp_path) == []
        # The gate's own config carries shell in hook entries: a broken
        # bash -c body there fails the parse, and a non-shell entry is
        # a named skip (its program runs; there is no shell body).
        config_path = tmp_path / ".pre-commit-config.yaml"
        config_path.write_text(
            "repos:\n  - repo: local\n    hooks:\n"
            "      - id: bad\n        entry: bash -c 'if true; then echo hi' --\n"
            "      - id: plain\n        entry: rebrew --version\n",
            encoding="utf-8",
        )
        errors = check_files([Path(".pre-commit-config.yaml")], tmp_path)
        assert any("syntax error" in e for e in errors), errors
        config_path.write_text(
            "repos:\n  - repo: local\n    hooks:\n"
            "      - id: ok\n        entry: bash -c 'echo hi' --\n"
            "      - id: plain\n        entry: rebrew --version\n",
            encoding="utf-8",
        )
        assert check_files([Path(".pre-commit-config.yaml")], tmp_path) == []
        # A .yaml workflow parses the same way (the selector widened past
        # .yml), and a tools/ script is one whole-file bash body: a broken
        # conditional in either fails here, not on the next CI run.
        workflow.write_text(
            "name: x\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - name: Bad\n        shell: bash\n        run: |\n"
            "          if true; then echo hi\n",
            encoding="utf-8",
        )
        workflow.rename(tmp_path / "ci.yaml")
        errors = check_files([Path("ci.yaml")], tmp_path)
        assert any("syntax error" in e for e in errors), errors
        script = tmp_path / "helper.sh"
        script.write_text("#!/usr/bin/env bash\nif true; then echo hi\n", encoding="utf-8")
        errors = check_files([Path("helper.sh")], tmp_path)
        assert any("syntax error" in e for e in errors), errors
        script.write_text("#!/usr/bin/env bash\necho hi\n", encoding="utf-8")
        assert check_files([Path("helper.sh")], tmp_path) == []
        # Two bodies whose open quotes borrow across a concatenated
        # batch probe parse clean together but fail alone; each body
        # must fail here, not pass on its neighbour's closing quote.
        (tmp_path / "ci.yaml").unlink(missing_ok=True)
        workflow.write_text(
            "name: x\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - name: Open1\n"
            '        run: echo "unterminated\n'
            "      - name: Open2\n"
            '        run: trailing"\n',
            encoding="utf-8",
        )
        errors = check_files([Path("ci.yml")], tmp_path)
        assert errors and all("syntax error" in e for e in errors), errors
        assert len(errors) == 2, errors
        # The pwsh skip is named on stderr, not stdout: pre-commit shows
        # only stderr of a passing hook, so a stdout skip would read as
        # a silent pass in `make check` (verbose-only otherwise).
        err = capsys.readouterr().err
        assert "SKIPPED-shell-syntax" in err, err

    def test_yamllint_hook_is_installed_before_it_runs(self) -> None:
        """The YAML gate is only real if CI installs the binary it skips without.

        Same contract as shellcheck: the hook exits 0 when yamllint is absent,
        so a green local `make check` says nothing about a workflow's YAML.
        """
        text = _pre_commit_config_text()
        hook = text.split("- id: yamllint\n", 1)[1].split("- id:", 1)[0]
        assert "command -v yamllint" in hook
        assert "SKIPPED-yaml: not on PATH" in hook, (
            "bare SKIPPED token names no reason; the skip must say why"
        )
        assert "SKIPPED-yaml: launcher present but broken" in hook
        assert "SKIPPED-yaml-config: launcher present but broken" in text
        # doctor/setup run warn-yamllint, not the make check recipe: both
        # hooks skip without yamllint, so the warn must name yaml-config
        # too or a green doctor log never says the rule set went unchecked.
        warn_yaml = _makefile_text().split("\nwarn-yamllint:\n", 1)[1].split("\n\n", 1)[0]
        assert "SKIPPED-yaml-config: yamllint not on PATH" in warn_yaml, (
            "warn-yamllint must name the yamllint-config skip, not only SKIPPED-yaml"
        )
        assert "SKIPPED-yaml-config: yamllint launcher present but broken" in warn_yaml
        assert "types: [yaml]" in hook
        # The binary fuzz seed crashes both YAML hooks on decode; dropping
        # either exclude makes `make check` fail on a clean tree.
        assert "exclude: ^tests/fixtures/review_fixes/garbage\\.yaml$" in hook, (
            "yamllint hook must exclude the binary garbage.yaml seed"
        )
        config = _pre_commit_config_text()
        check_yaml = config.split("- id: check-yaml\n", 1)[1].split("- id:", 1)[0]
        assert "exclude: ^tests/fixtures/review_fixes/garbage\\.yaml$" in check_yaml, (
            "check-yaml hook must exclude the binary garbage.yaml seed"
        )
        ci = _ci_yml_text()
        pre_commit_job = next(
            block
            for block in _JOB_BLOCKS_RE.split(ci)
            if block.splitlines()[0].strip().rstrip(":") == "pre-commit"
        )
        assert "yamllint" in pre_commit_job
        assert pre_commit_job.index("yamllint") < pre_commit_job.index("make check")
        assert "yamllint --version" in pre_commit_job, (
            "CI must probe yamllint after installing it or the hook skips green"
        )
        # .yamllint.yml IS yaml-typed, so this hook receives it, but only as
        # data: an unknown rule key or bad-typed rule value passes that
        # check (exit 0) and fails only when a later run loads the file as
        # config (exit 255), so a broken rule set would reach CI. The
        # yamllint-config hook names the file and runs yamllint with it as
        # config; this pin fails if the pattern or the -c run drops out.
        yml_hook = text.split("- id: yamllint-config\n", 1)[1].split("- id:", 1)[0]
        yml_files_pat = (
            r"files: ^(Makefile|\.yamllint\.yml|\.pre-commit-config\.yaml"
            r"|tools/ci_apt_install\.sh|.*\.y(a)?ml)$"
        )
        assert yml_files_pat in yml_hook, (
            "yamllint-config hook files must name .yamllint.yml (the rule set lives there),"
            " Makefile (make check's SKIPPED-yaml scanners read the recipes there),"
            " .pre-commit-config.yaml (this hook lints it plus the whole tree),"
            " tools/ci_apt_install.sh (it pins the exact yamllint version CI"
            " installs, so a pin-only bump must re-lint the tree locally), and"
            " every tracked YAML file (the entry tree-lints `git ls-files"
            ' "*.yml" "*.yaml"`; a CI-only selector missed dependabot/docs YAML)'
        )
        yml_match = re.search(r"(?m)^\s+files: (.+)$", yml_hook)
        assert yml_match is not None, "yamllint hook must declare a files: pattern"
        yml_files = yml_match.group(1)
        for wf in (
            ".github/workflows/ci.yml",
            ".github/actions/uv-env/action.yml",
            ".github/dependabot.yml",
            "docs/dashboard-api.yaml",
        ):
            assert re.match(yml_files, wf), wf
        # The apt pin carrier pins the exact yamllint version CI
        # installs: a pin-only bump must re-lint the tree locally.
        assert re.match(yml_files, "tools/ci_apt_install.sh")
        assert "yamllint --strict -c .yamllint.yml .yamllint.yml" in yml_hook, (
            "yamllint-config must run yamllint with the config as config, on itself"
        )
        # Whole tree, not the config alone: a tightening edit (a newly
        # enabled rule) parses clean yet flags untouched YAML, and
        # judging only .yamllint.yml read green until CI. The fuzz seed
        # crashes the tree run on decode, so it stays excluded.
        assert "git ls-files" in yml_hook and "garbage" in yml_hook, (
            "yamllint-config must re-judge every YAML file on a config edit"
        )
        # Distinct token: the generic SKIPPED-yaml line belongs to the data
        # hook above; reusing it here let a config-only skip read as the
        # data gate skipping (and vice versa) in a merged log.
        assert "SKIPPED-yaml-config: not on PATH" in yml_hook, (
            "yamllint-config skip must not reuse the yamllint data-hook token"
        )

    def test_make_check_names_skipped_hooks_and_c_checks(self) -> None:
        """A skip inside `make check` prints what it skipped and why.

        pre-commit reports a SKIP-env hook only under --verbose, and the
        C targets warn-and-exit-0 without their tools, so a bare
        `make check` log reads as every gate ran. The check recipe echoes
        SKIPPED-hooks for a SKIP env and SKIPPED-* for each absent C tool
        before running pre-commit, so the log names the skips CI does not
        make. The pre-commit CI job echoes the same line for its own
        SKIP, since its lint-job reason is not in the Makefile recipe.
        """
        makefile = _makefile_text()
        recipe = makefile.split("\ncheck:", 1)[1].split("\n#", 1)[0]
        assert "SKIPPED-hooks:" in recipe
        # A SKIP env must also name that `make check` itself adds no
        # gate for the skipped hooks (SKIPPED-check-hooks), not only
        # that pre-commit skipped them.
        assert "SKIPPED-check-hooks:" in recipe
        # The shellcheck/yamllint/biome hooks self-skip (exit 0 with their
        # own line) exactly like the C checks; the recipe names them too.
        assert "SKIPPED-shellcheck:" in recipe
        # shellcheck-rules self-skips under its own token when shellcheck
        # is absent/broken and when the tracked set is empty; the
        # SKIPPED-shellcheck line names only the data hook, so without
        # these lines a shellcheck-less `make check` log never says the
        # `.shellcheckrc` re-judgement itself went unchecked.
        assert "SKIPPED-shellcheck-rules:" in recipe
        # shell-syntax exits 0 before its tool runs when no sh/bash is on
        # PATH (the tool would then fail closed on its own); the recipe
        # names that skip too, or a parser-less `make check` reads green.
        assert "SKIPPED-shell-syntax:" in recipe
        assert "SKIPPED-yaml:" in recipe
        # The yamllint-config hook self-skips under its own token; the
        # SKIPPED-yaml line above names only the data hook, so without
        # this line a yamllint-less `make check` log never says the
        # `.yamllint.yml` rule set itself went unchecked.
        assert "SKIPPED-yaml-config:" in recipe
        assert "SKIPPED-biome:" in recipe
        assert "SKIPPED-clang-format:" in recipe
        assert "SKIPPED-clang-tidy:" in recipe
        # Under SKIP=clang-config (the CI pre-commit job) the recipe must
        # not also warn the tools are missing: those gates are not run by
        # `make check` at all, and the warn-* prerequisites name the skip.
        assert '*",clang-config,"*' in recipe
        warn_fmt = makefile.split("\nwarn-clang-format:\n", 1)[1].split("\n\n", 1)[0]
        warn_tidy = makefile.split("\nwarn-clang-tidy:\n", 1)[1].split("\n\n", 1)[0]
        assert "SKIPPED-clang-config:" in warn_fmt and "SKIPPED-clang-config:" in warn_tidy
        # The compile modes are not `check` prerequisites (see the
        # c-*-check prereq pins): the recipe names them under one
        # SKIPPED-c-checks line instead of running them; never make
        # them prerequisites without also re-owning the duplicate build.
        assert "SKIPPED-c-checks:" in recipe
        assert "SKIPPED-c-unoptimized:" not in recipe
        assert "SKIPPED-c-optimized:" not in recipe
        assert "SKIPPED-c-sanitizer:" not in recipe
        assert "SKIPPED-unshare:" in recipe
        # Broken launchers pass ``command -v`` while their hooks still
        # skip (the warn-* prerequisites probe ``--version``): the
        # inline block must name them too or ``make check`` reads green.
        for broken in (
            "SKIPPED-shellcheck: shellcheck launcher present but broken",
            "SKIPPED-shellcheck-rules: shellcheck launcher present but broken",
            "SKIPPED-yaml: yamllint launcher present but broken",
            "SKIPPED-yaml-config: yamllint launcher present but broken",
            "SKIPPED-biome: biome launcher present but broken",
            "SKIPPED-clang-format: clang-format launcher present but broken",
            "SKIPPED-clang-tidy: clang-tidy launcher present but broken",
        ):
            assert broken in recipe, broken
        # The ty hook hard-fails without the sibling/extras (make types
        # preflights them), so the recipe probes them up front, names the
        # skip with the fix, and adds ty to this run's SKIP instead of
        # failing the hook late after every other hook passed.
        assert "SKIPPED-ty:" in recipe
        assert "ensure-resembl ensure-extras" in recipe
        # Same late-failure shape for ruff: a venv without the dev group
        # (bare `uv sync`) dies inside the ruff hooks with "Failed to
        # spawn: ruff" after every other hook passed. The recipe probes
        # ruff up front, names the skip with the fix, and adds the three
        # ruff hooks to this run's SKIP instead of failing late.
        assert "SKIPPED-ruff-hooks:" in recipe
        assert "SKIPPED-check-hooks: $$ruff_missing" in recipe
        assert "tools/ruff_runnable.py" in recipe
        assert "for hook in ruff-check ruff-format ruff-config" in recipe
        assert 'SKIP="$${SKIP:-}"' in recipe
        assert "SKIPPED-pre-push: $$missing" in recipe
        ci = _ci_yml_text()
        pre_commit_job = ci.split("\n  pre-commit:\n", 1)[1].split("\n  package:", 1)[0]
        assert "SKIPPED-hooks: ruff-check,ruff-format,ruff-config,ty" in pre_commit_job
        assert "SKIPPED-check-hooks:" in pre_commit_job
        assert "SKIPPED-clang-config:" in pre_commit_job
        # The lint job owns each compile mode once; this job must name
        # the skip instead of silently recompiling them via `make check`.
        assert "SKIPPED-c-checks:" in pre_commit_job
        assert "c-unoptimized-check" in pre_commit_job
        assert "c-optimized-check" in pre_commit_job
        assert "c-sanitizer-check" in pre_commit_job

    def test_make_check_names_pre_push_skips_under_any_skip_env(self) -> None:
        """``make check`` must name its pre-push skips even when SKIP is set.

        The CI pre-commit job runs ``make check`` with
        ``SKIP=ruff-check,ruff-format,ruff-config,ty,clang-config``. The old recipe suppressed the
        ``SKIPPED-pre-push`` naming whenever ``SKIP`` was non-empty, so that
        job's log never named ``pytest,idempotency-check`` as not run by
        ``make check`` (only the SKIPPED-hooks line printed). The recipe now
        derives the still-unnamed pre-push hooks from ``SKIP``: each of
        ``pytest``/``idempotency-check`` absent from ``SKIP`` is named,
        and hooks already in ``SKIP`` stay named by ``SKIPPED-hooks``.
        """
        makefile = _makefile_text()
        recipe = makefile.split("\ncheck:", 1)[1].split("\n#", 1)[0]
        assert 'missing=""' in recipe
        assert 'missing="pytest"' in recipe
        assert "SKIPPED-pre-push: $$missing" in recipe
        # The hint must not claim `make test` exercises idempotency-check:
        # it does not (CI runs it as its own step), so following it left
        # that half of the named skip unexercised.
        assert "'make idempotency-check' to exercise idempotency-check" in recipe
        assert 'if [ "$${SKIP:-}" ]; then :;' not in recipe

    def test_test_one_keeps_per_test_times(self) -> None:
        """``make test-one`` must not discard its pytest timings.

        Every other gate pytest (`test`, `cli-contract`, `platforms`,
        `gen-skills-check`, coverage shards) keeps ``--durations`` plus a
        junit record under ``build/coverage``; ``test-one`` was the only one
        spelled bare, so a growing test in the edit loop left only a log
        line. ``$(FLAGS)`` follows every default so a caller's
        ``--junitxml=``/``--durations=``/``--tb=``/``-q`` in FLAGS still
        wins (pytest keeps the last value), and the record path is
        overridable.
        """
        makefile = _makefile_text()
        recipe = makefile.split("\ntest-one:", 1)[1].split("\n\n", 1)[0]
        assert "TEST_ONE_JUNITXML ?=" in makefile
        assert "--junitxml=$(TEST_ONE_JUNITXML)" in recipe
        assert "--durations=20" in recipe
        assert "mkdir -p build/coverage" in recipe
        assert recipe.index("--junitxml=$(TEST_ONE_JUNITXML)") < recipe.index("$(FLAGS)"), (
            "FLAGS junitxml must be able to override the default record"
        )
        assert recipe.index("--tb=short") < recipe.index("$(FLAGS)"), (
            "FLAGS --tb must be able to override the default short form"
        )

    def test_test_one_refuses_empty_target(self) -> None:
        """``make test-one T=`` must refuse instead of running the full suite.

        With no path argument pytest collects ``testpaths`` from
        pyproject.toml, so an empty ``T`` silently turned the single-file
        loop into a full-suite run. The recipe names the usage and the
        ``make test`` spelling before pytest starts. ``ensure-test-one-t``
        runs first so host soft-warns cannot bury that usage error.
        """
        makefile = _makefile_text()
        recipe = makefile.split("\ntest-one:", 1)[1].split("\n\n", 1)[0]
        early = makefile.split("\nensure-test-one-t:\n", 1)[1].split("\n\n", 1)[0]
        assert '[ -z "$(T)" ]' in recipe
        assert '[ -z "$(T)" ]' in early
        assert "make test-one needs a target" in recipe
        assert "make test-one needs a target" in early
        assert "For the full suite use 'make test'." in recipe
        assert recipe.index('[ -z "$(T)" ]') < recipe.index('pytest "$$@"')
        assert "ensure-test-one-t" in _makefile_prereqs("test-one")
        dep_line = re.search(r"(?m)^test-one:(?P<deps>[^\n]*)$", makefile)
        assert dep_line is not None
        assert dep_line.group("deps").split()[0] == "ensure-test-one-t"
        # Bare `make test-one` must refuse the same way: a `T ?=` default
        # file made the documented no-argument refusal a silent run of a
        # file the caller never named (CONTRIBUTING.md promises it refuses).
        assert re.search(r"(?m)^T \?=\s*$", makefile), "T must have no default value"
        assert "bare `make test-one` refuses" in _repo_text(ROOT / "CONTRIBUTING.md")

    def test_lint_covers_format_check(self) -> None:
        """``make lint`` must run the formatter check CI runs.

        CI's lint job runs ``make lint`` only: ``lint`` depends on
        ``format-check``, so one command covers both halves (a former
        contributor-only ``make lint`` passed while ``format-check``
        failed after push). A separate ``make format-check`` step
        re-ran that dependency verbatim — same verdict, second wall
        time on the critical chain — so the job must not spell it.
        Drift must name ``make format`` so a clean-tree failure is not
        a wall of ruff diffs with no fix.
        """
        assert "format-check" in _makefile_prereqs("lint")
        recipe = _makefile_text().split("\nformat-check:", 1)[1].split("\n\n", 1)[0]
        assert "Fix with: make format" in recipe
        ci = _ci_yml_text()
        lint_job = ci.split("\n  lint:\n", 1)[1].split("\n  test:\n", 1)[0]
        assert "make lint" in lint_job
        assert "make format-check" not in lint_job, (
            "lint job re-runs format-check verbatim; `make lint` already depends on it"
        )

    def test_lint_job_keeps_per_step_timings(self) -> None:
        """``make lint``'s halves must leave a retained time record.

        The test job keeps per-test junit times (see the coverage-timings
        upload), but the lint job kept no step record: a growing ruff,
        clang-tidy, C-mode, ty or audit step read only as a longer job.
        Each gate step records seconds and exit code to
        ``build/ci-timings/lint-steps.tsv`` and the step summary, and an
        ``always()`` upload keeps failed/cancelled runs' records. Timing
        must not change verdicts: a failed gate still exits nonzero.
        """
        ci = _ci_yml_text()
        lint_job = ci.split("\n  lint:\n", 1)[1].split("\n  test:\n", 1)[0]
        for step in (
            "ruff-lint-format",
            "clang-format-check",
            "clang-tidy-check",
            "c-unoptimized-check",
            "c-optimized-check",
            "c-sanitizer-check",
            "c-compile-cost",
            "ty-types",
            "uv-audit",
        ):
            assert f"printf '{step}\\t%s\\t%s\\n'" in lint_job, step
            assert 'exit "$_rc"' in lint_job, step
        assert "name: lint-step-timings" in lint_job
        assert "if: ${{ always() }}" in lint_job
        assert "build/ci-timings/lint-steps.tsv" in lint_job

    def test_gate_jobs_keep_per_step_timings(self) -> None:
        """Pre-commit, test-tail, package and cli-contract gates keep times.

        The lint job, coverage shards and platforms kept records, but
        ``make check`` (the whole pre-commit suite), the fixture /
        idempotency tail of the test job, the package job's five
        build cycles and the cli-contract step recorded no seconds:
        a growing hook, sweep or build read only as a longer job
        with no step named. Each now appends seconds+exit to a
        ``build/ci-timings/*.tsv`` and uploads it under ``always()``,
        timing only (a failed gate still exits nonzero after its
        record line, same posture as the lint steps). The test-tail
        upload warns on a missing record like its siblings: the tail
        gates never run after a failed/cancelled coverage step, so
        requiring the file would mask that verdict.
        """
        ci = _ci_yml_text()
        wrapped = ci.split("name: test-step-timings", 1)[1].split("- name:", 1)[0]
        assert "if-no-files-found: warn" in wrapped
        for step_tsv in (
            "pre-commit-steps.tsv",
            "test-steps.tsv",
            "package-steps.tsv",
            "cli-steps.tsv",
            "platform-steps.tsv",
        ):
            assert step_tsv in ci, step_tsv
        for record_name in (
            "name: pre-commit-step-timings",
            "name: test-step-timings",
            "name: package-step-timings",
            "name: cli-step-timings",
            "name: Upload platform step timings",
        ):
            assert record_name in ci, record_name
        assert "printf 'pre-commit-check\\t%s\\t%s\\n'" in ci
        assert "printf 'coverage\\t%s\\t%s\\n'" in ci
        assert "printf 'gen-fixtures-check\\t%s\\t%s\\n'" in ci
        assert "printf 'gen-dispatch-schema-check\\t%s\\t%s\\n'" in ci
        assert "printf 'idempotency-check\\t%s\\t%s\\n'" in ci
        assert "printf 'package-build\\t%s\\t%s\\n'" in ci
        assert "printf 'package-build-repro\\t%s\\t%s\\n'" in ci
        assert "printf 'package-smoke-wheel\\t%s\\t%s\\n'" in ci
        assert "printf 'package-sdist-check\\t%s\\t%s\\n'" in ci
        assert "printf 'package-sbom\\t%s\\t%s\\n'" in ci
        assert "printf 'cli-contract\\t%s\\t%s\\n'" in ci
        assert "printf 'skills-sync-check\\t%s\\t%s\\n'" in ci
        assert "printf 'platforms-tests\\t%s\\t%s\\n'" in ci
        # Package build must still verify dist and list it: the timed
        # block wraps all three commands (an `exit` before them would
        # silently drop the verify).
        assert "_rc=0; { make build && make verify-dist && ls -la dist/; } || _rc=$?" in ci

    def test_documented_uv_run_lines_pin_the_managed_interpreter(self) -> None:
        """Copy-paste ``uv run`` lines execute on the interpreter CI runs.

        The Makefile gates pin ``--managed-python --python $(PYTHON_PIN)``
        so a system CPython reporting the same version string cannot change
        the gate; the documented one-off lines in STYLE/DEVELOPMENT/
        ADDING_A_COMMAND and the ``tools/`` docstring one-offs spelled a
        bare ``uv run --frozen``, which syncs the default groups on
        whatever interpreter uv discovers. Align them on the
        ``.python-version`` pin, as CONTRIBUTING's no-make platforms
        line already does.
        """
        pin = _python_version_text().strip()
        for rel in (
            "docs/contributing/STYLE.md",
            "docs/contributing/DEVELOPMENT.md",
            "docs/contributing/ADDING_A_COMMAND.md",
            "docs/PERFORMANCE.md",
            "docs/FLIRT_SIGNATURES.md",
            "docs/contributing/CORDIS.md",
            "docs/contributing/CORDIS_TUTORIAL.md",
            "docs/TOOLCHAIN.md",
            "tools/bench_hotpaths.py",
            "tools/bench_source_scans.py",
            "tools/validate_skill_commands.py",
            "tools/sync_decomp_flags.py",
            "tools/generate_sbom.py",
            "tools/normalize_sdist.py",
            "tools/listing_corpus.py",
        ):
            text = _repo_text(ROOT / rel)
            # Runnable spellings: a line starting with the command, or a
            # backticked command token (DEVELOPMENT embeds one mid-sentence).
            # The prose anti-pattern mention ("Bare `uv run --frozen pytest`
            # syncs only...") stays exempt.
            lines = [
                line
                for line in text.splitlines()
                if (
                    line.lstrip().startswith("uv run --frozen")
                    or line.lstrip().startswith("uv run --no-project")
                    or "`uv run --frozen" in line
                    or "uv run --no-project" in line
                    or "uv run --frozen" in line
                )
                and "Bare `uv run" not in line
            ]
            assert lines, rel
            for line in lines:
                assert f"--managed-python --python {pin}" in line, (rel, line.strip())

    def test_flirt_guide_pins_the_inspected_revision(self) -> None:
        """The FLIRTDB quick-start must check out the revision it measured.

        The guide reports a 596-path search at ``c0889810…``; a bare
        ``git clone`` of the default branch follows HEAD, so the copy-paste
        quick-start scanned whatever the repo publishes that day while the
        inventory text described a fixed tree. The example checks out the
        inspected commit before scanning.
        """
        text = _repo_text(ROOT / "docs" / "FLIRT_SIGNATURES.md")
        assert "git -C .scratch/FLIRTDB checkout c0889810e6ec8aea58d9793fbfd3518f6126b8c9" in text
        assert text.index("git clone https://github.com/Maktm/FLIRTDB.git") < text.index(
            "git -C .scratch/FLIRTDB checkout c0889810e6ec8aea58d9793fbfd3518f6126b8c9"
        )

    def test_test_one_refuses_option_shaped_target(self) -> None:
        """``make test-one T=-k`` must refuse instead of feeding pytest an option.

        A contributor who puts the filter in ``T`` (``T=-k roundtrip``) used
        to get pytest's bare ``argument -k: expected one argument`` usage
        error with no pointer at ``FLAGS=``; a valid bare option such as
        ``T=--collect-only`` would instead run a collection-only pass over
        the whole tree. The recipe names the ``FLAGS=`` spelling before
        pytest starts, like the empty-target guard above.
        """
        makefile = _makefile_text()
        recipe = makefile.split("\ntest-one:", 1)[1].split("\n\n", 1)[0]
        assert 'case "$(T)" in' in recipe
        assert "-*)" in recipe
        assert "must be a path or nodeid, not a pytest option" in recipe
        assert "FLAGS=" in recipe
        assert recipe.index('case "$(T)" in') < recipe.index('pytest "$$@"')
        # A nonexistent path must fail before pytest with usage, not
        # pytest's bare "file or directory not found" collection error.
        assert "does not exist (checked" in recipe
        assert "ls tests/test_*.py" in recipe
        assert recipe.index("does not exist (checked") < recipe.index('pytest "$$@"')
        # A bare basename (``T=test_foo.py``) resolves under tests/, so the
        # natural single-file spelling runs instead of refusing.
        assert '[ -e "tests/$$t_path" ]' in recipe
        assert 't_path="tests/$$t_path"' in recipe
        # A bare nonexistent name (``T=nonexistent``, no slash/``.py``)
        # missed the path branch above and fell through to pytest's cryptic
        # "file or directory not found"; the fallthrough branch must name
        # the same usage before pytest starts.
        assert "'tests/$$t_path'" in recipe
        assert recipe.rindex("does not exist (checked") < recipe.index('pytest "$$@"')
        # A nodeid into an existing file (``T=...::NoSuchClass``) must fail
        # with the same usage, not pytest's bare "not found: ...::NoSuchClass".
        assert "does not define" in recipe
        assert "t_head" in recipe
        assert recipe.rindex("does not define") < recipe.index('pytest "$$@"')
        # A parametrized nodeid (``T=...::test_x[STATUS-EXACT]``) must run:
        # the head check strips the ``[...]`` suffix before grepping, so the
        # parameter id pytest prints never has to be a defined name. The
        # full suffix still reaches pytest via ``$$t_item``.
        assert "cut -d'[' -f1" in recipe
        assert 't_item="$$t_path::$$t_suffix"' in recipe
        # A parametrized id containing spaces/parens (e.g. the BLOCKER
        # round-trip value "register allocation (eax/ecx swap)") must reach
        # pytest as ONE argument: T is copied into T_VAL first so make does
        # not expand raw parentheses into the for-loop arm (which the shell
        # would parse even when the ``::`` branch is taken). Plain path
        # lists (``T="a.py b.py"``, no ``::``) still word-split via
        # ``for t_only in $$T_VAL`` so ADDING_A_COMMAND.md's multi-file
        # edit loop runs.
        assert "t_items_file" in recipe and "read -r t_only" in recipe
        assert 'pytest "$$@"' in recipe
        assert "T_VAL='$(T)'" in recipe
        assert '*"::"*)' in recipe
        assert "for t_only in $$T_VAL" in recipe
        assert recipe.index('*"::"*)') < recipe.index("for t_only in $$T_VAL")
        assert "printf '%s\\n' \"$$T_VAL\"" in recipe
        # Never put unquoted ``$(T)`` in the for-list: parens in a nodeid
        # would syntax-error the recipe before the case arm is chosen.
        assert "for t_only in $(T)" not in recipe

    def test_test_one_fails_loud_on_zero_collected(self) -> None:
        """A filter matching nothing must not read as a passing edit loop.

        pytest exits 5 when a ``-k`` filter deselects everything; the
        recipe keeps that code but names the cause (T/FLAGS/junit) so a
        wrong filter is visible instead of a bare "119 deselected".
        """
        makefile = _makefile_text()
        recipe = makefile.split("\ntest-one:", 1)[1].split("\n\n", 1)[0]
        assert "collected no tests" in recipe
        assert "pytest_rc" in recipe
        assert recipe.index('pytest "$$@"') < recipe.index("pytest_rc")
        assert recipe.index("collected no tests") < recipe.index("exit $$pytest_rc")

    def test_test_one_hints_unquoted_k_expression(self) -> None:
        """Bare ``FLAGS=-k foo or bar`` must not die as a cryptic path error.

        Make word-splits ``$(FLAGS)``, so an unquoted ``or``/``and``/``not``
        becomes an extra pytest path (``file or directory not found: or``).
        The recipe keeps the pytest exit code and names the nested-quote
        spelling after any non-zero that is not the empty-collection case.
        """
        makefile = _makefile_text()
        recipe = makefile.split("\ntest-one:", 1)[1].split("\n\n", 1)[0]
        assert "nested quotes" in recipe
        assert "FLAGS='-k \\\"foo or bar\\\"'" in recipe
        # FLAGS with embedded quotes must not expand inside " $(FLAGS) ".
        assert "flags_val='$(FLAGS)'" in recipe
        assert 'case " $$flags_val " in' in recipe
        assert recipe.index("collected no tests") < recipe.index("nested quotes")
        assert recipe.index("nested quotes") < recipe.index("exit $$pytest_rc")

    def test_test_one_refuses_dangling_flags_option(self) -> None:
        """Bare ``FLAGS=-k`` must refuse before pytest's usage error.

        ``make test-one ... FLAGS=-k single_value`` assigns ``FLAGS=-k`` and
        treats ``single_value`` as another make goal, so pytest used to die
        on ``argument -k: expected one argument`` with no quote hint.
        ``ensure-flags-value`` names the quoted spelling before soft-warns
        and is shared with ``test-failed``.
        """
        makefile = _makefile_text()
        early = makefile.split("\nensure-flags-value:", 1)[1].split("\n\n", 1)[0]
        assert "ends with" in early
        assert 'FLAGS=\\"-k single_value\\"' in early
        assert "Unquoted FLAGS=-k" in early
        # Copy FLAGS through a single-quoted shell var so nested
        # FLAGS='-k "foo or bar"' does not break "$(FLAGS)" expansion.
        assert "flags_val='$(FLAGS)'" in early
        assert "ensure-flags-value" in _makefile_prereqs("test-one")
        assert "ensure-flags-value" in _makefile_prereqs("test-failed")
        # Before host soft-warns, like ensure-test-one-t.
        deps = re.search(r"(?m)^test-one:(?P<deps>[^\n]*)$", makefile)
        assert deps is not None
        dep_line = deps.group("deps")
        assert dep_line.index("ensure-flags-value") < dep_line.index("warn-resembl")
        recipe = makefile.split("\ntest-one:", 1)[1].split("\n\n", 1)[0]
        assert "flags_val='$(FLAGS)'" in recipe
        assert 'case " $$flags_val " in' in recipe
        assert 'case " $(FLAGS) " in' not in recipe

    def test_test_failed_reruns_recorded_failures(self) -> None:
        """``make test-failed`` reruns ``--lf`` instead of the whole suite.

        ``test``/``test-one`` keep the default cacheprovider, so
        rebuilding the recorded failures lives behind FLAGS="--lf" on a
        named T; the loop target turns it into one command, refuses
        before pytest when lastfailed is absent or empty (else ``--lf``
        falls back to the full suite), and keeps the same scrubbed env
        and junit/durations record as test-one, FLAGS last. A stale id
        (renamed test, parametrize size moved) falls back the same way,
        so the recipe re-collects the failing files first and refuses
        when no cached id survives; nodeids is equally stale and proves
        nothing. The final run names the live ids and truncates
        lastfailed first: pytest's own pruning drops only selected ids,
        so a `--lf` run over a mixed live/stale record would pass while
        leaving the stale tail to refuse the next invocation.
        """
        makefile = _makefile_text()
        recipe = makefile.split("\ntest-failed:", 1)[1].split("\n\n", 1)[0]
        assert 'pytest "$$@"' in recipe
        assert "printf '{}' > .pytest_cache/v/cache/lastfailed" in recipe
        assert ".pytest_cache/v/cache/lastfailed" in recipe
        assert "found no recorded failures" in recipe
        # A passing run deletes lastfailed (nodeids remains), so the
        # missing-file branch must not tell a green contributor to run
        # the suite first; only a cache with no nodeids was never run.
        assert ".pytest_cache/v/cache/nodeids" in recipe
        assert "The last pytest run passed (a passing run records no failures)" in recipe
        assert "mkdir -p build/coverage" in recipe
        assert recipe.index(".pytest_cache/v/cache/lastfailed") < recipe.index("printf '{}'")
        assert recipe.index("--junitxml=$(TEST_ONE_JUNITXML)") < recipe.index("$(FLAGS)")
        assert "test-failed" in _makefile_prereqs("help") or "make test-failed" in makefile
        assert "--collect-only" in recipe
        assert "no longer exist (stale lastfailed" in recipe
        assert "SKIPPED-stale-failures" in recipe
        assert recipe.index("--collect-only") < recipe.index('pytest "$$@"')
        assert recipe.index("printf '{}'") < recipe.index('pytest "$$@"')
        # Collect-only is the same interpreter as the rerun: a short
        # ``env -u CPATH -u PYTHONPATH`` scrub left ambient
        # PYTHONOPTIMIZE/PYTHONSTARTUP/UV_*/compiler knobs into the
        # nodeid filter while the final pytest ran scrubbed.
        collect = recipe.split("--collect-only", 1)[0]
        assert "-u PYTHONOPTIMIZE" in collect
        assert "-u PYTHONSTARTUP" in collect
        assert "UV_NO_CACHE=1 SOURCE_DATE_EPOCH=" in collect
        assert collect.count("env -u CPATH") >= 1
        # File list order must not follow the caller's locale.
        assert "LC_ALL=C sort -u" in collect

    def test_all_warns_before_shipped_c_gates_skip(self) -> None:
        """``make all`` must name a missing shipped-C tool before its gate skips.

        The five C gates exit 0 with a SKIPPED line when their tool is
        absent, and their skip lines defer to warn-* targets that
        ``make check`` carries but ``all`` did not, so a clean ``make
        all``/``make pr-check`` read as having run gates CI's lint job
        installs the tools for. ``all`` carries the same warns.
        """
        prereqs = _makefile_prereqs("all")
        for warn in ("warn-clang-format", "warn-clang-tidy", "warn-gcc", "warn-unshare-build"):
            assert warn in prereqs, warn

    def test_clang_format_is_installed_before_make_check(self) -> None:
        """The lint job installs the C gates' tools; the pre-commit job must not.

        Same contract as shellcheck/yamllint: `clang-format-check` warns
        and exits 0 when the binary is absent, so a job that runs the
        gate without installing it reports green having never run it.
        The lint job runs both gates directly and installs both tools.
        The pre-commit job SKIPs the clang-config hook (the only local
        consumer), so it installs neither binary: apt time for tools no
        step in that job executes, and a dead install reads as a gate
        that ran. The hook itself is pinned here too: it must name both
        gates and both config files, mirroring the ruff-config hook, so
        a .clang-format/.clang-tidy-only edit re-judges the shipped C
        instead of triggering no gate at the commit stage.
        """

        ci = _ci_yml_text()
        pre_commit_job = next(
            block
            for block in _JOB_BLOCKS_RE.split(ci)
            if block.splitlines()[0].strip().rstrip(":") == "pre-commit"
        )
        assert "ci_apt_install.sh clang-format" not in pre_commit_job
        assert "ci_apt_install.sh clang-tidy" not in pre_commit_job
        lint_job = ci.split("\n  lint:\n", 1)[1].split("\n  test:\n", 1)[0]
        # One consolidated install names build-essential and both clang tools.
        assert "bash tools/ci_apt_install.sh build-essential clang-format clang-tidy" in lint_job
        assert "make clang-format-check" in lint_job
        assert "make clang-tidy-check" in lint_job
        assert "make c-compile-cost" in lint_job
        # docs/contributing/CI.md must not promise clang tools in the pre-commit job
        # (it installs neither) and must name the lint job's C gates,
        # including compile-cost, so a reader cannot treat that job as
        # format-only.
        docs = _repo_text(ROOT / "docs" / "contributing" / "CI.md")
        pre_commit_docs = docs.split("The pre-commit job installs", 1)[1].split("\n\n", 1)[0]
        assert "shellcheck" in pre_commit_docs and "yamllint" in pre_commit_docs
        assert "Biome" in pre_commit_docs
        assert "does not install `clang-format`" in pre_commit_docs
        assert "clang-tidy" in pre_commit_docs  # named only in the "does not install" sentence
        assert "c-compile-cost" in docs
        config = _pre_commit_config()
        hooks = {h["id"]: h for r in config["repos"] for h in r["hooks"]}
        hook = hooks["clang-config"]
        assert "make --no-print-directory clang-format-check" in hook["entry"]
        assert "make --no-print-directory clang-tidy-check" in hook["entry"]
        # The three compile modes judge the same shipped set format/tidy
        # derive: a .c/.h edit breaking only -O2 fortify or -O1 ASan/UBSan
        # passed every local hook while CI's lint job caught it, since
        # format/tidy/cost never compile those modes. Each warns-and-skips
        # without cc/gcc/pkg-config/json-c (SKIPPED-c-*), so the hook
        # still passes a host without them while CI installs them.
        for mode in (
            "make --no-print-directory c-unoptimized-check",
            "make --no-print-directory c-optimized-check",
            "make --no-print-directory c-sanitizer-check",
        ):
            assert mode in hook["entry"], mode
        # Shipped .c/.h edits trigger the hook too: the shipped C
        # sources are in the files list, and both gates derive their
        # set from `find src -name '*.c'`, so a C edit reformatting or
        # breaking its own file must not pass every local hook while
        # only CI's lint job catches it after push. Headers match too:
        # clang-tidy reads the headers a shipped source includes, so a
        # header-only edit must re-judge the includers. Makefile matches
        # too: the gates' own recipes live there, so a recipe-only edit
        # that loosened a flag or widened the set must re-run the gates
        # instead of passing the commit stage untouched.
        assert hook["files"] == (
            r"^(Makefile|\.clang-format|\.clang-tidy"
            r"|tools/ci_apt_install\.sh|src/.*\.(c|h)"
            r"|src/.*\.(clang-format|clang-tidy)"
            r"|src/(.*/)?\.clang-tidy"
            r"|tools/([^/]+/)*\.clang-(format|tidy)"
            r"|src/rebrew/compiler/unshare\.py|tools/c_compile_cost\.py"
            r"|tests/test_c_compile_cost\.py"
            r"|tools/c-compile-baseline/.*\.(c|h|clang-format|clang-tidy))$"
        ), hook["files"]
        # The compile-cost tool and its baseline copy are inputs the
        # format/tidy gates never read: c-compile-cost times each
        # shipped source against that copy, so loosening MAX_GROWTH in
        # the tool or copying a slower source into the baseline passed
        # every local hook (nothing matched) while only CI's lint job
        # caught it. Widening to the tool/baseline alone would re-run
        # format/tidy, which judge neither, so the hook runs the cost
        # gate itself; its verdict stays opt-in outside CI/`make all`,
        # and a host without gcc/cc names SKIPPED-c-compile-cost.
        assert "make --no-print-directory c-compile-cost" in hook["entry"]
        tool_pat = hook["files"]
        assert re.match(tool_pat, "tools/c_compile_cost.py")
        assert re.match(tool_pat, "tests/test_c_compile_cost.py")
        assert re.match(
            tool_pat,
            "tools/c-compile-baseline/src/rebrew/compiler/unshare_runner.c",
        )
        assert re.match(tool_pat, "src/rebrew/compiler/unshare_runner.c")
        # A baseline header beside its .c is compiled with it: a
        # header-only baseline edit must re-run the cost gate.
        assert re.match(
            tool_pat,
            "tools/c-compile-baseline/src/rebrew/compiler/unshare_runner.h",
        )
        # compiler/unshare.py carries the shipped -O2/fortify flag set
        # the C gates and c_compile_cost mirror: editing a flag there
        # changes what the gates must exercise, so it triggers the hook.
        assert re.match(tool_pat, "src/rebrew/compiler/unshare.py")
        # Nested style files match too: clang-format resolves the
        # nearest .clang-format upward per source, so a nested style
        # judges its subtree in CI while a root-only pattern triggered
        # no hook.
        assert re.match(tool_pat, "src/rebrew/compiler/.clang-format")
        assert re.match(tool_pat, "src/sub/.clang-tidy")
        assert re.match(tool_pat, "src/rebrew/compiler/.clang-tidy")
        # Baseline style files match too: clang-format resolves the
        # nearest .clang-format upward per baseline copy, so a nested
        # style beside a baseline copy judges it in CI while a
        # .c/.h-only baseline pattern triggered no hook.
        assert re.match(tool_pat, "tools/c-compile-baseline/src/sub/.clang-format")
        assert re.match(tool_pat, "tools/c-compile-baseline/.clang-tidy")
        # A .clang-tidy/.clang-format in any other tools/ subtree (not
        # only c-compile-baseline/) judges whatever C lives there via
        # clang's upward lookup, so it must trigger the hook too.
        assert re.match(tool_pat, "tools/other/.clang-tidy")
        assert re.match(tool_pat, "tools/other/sub/.clang-format")
        # tools/ci_apt_install.sh pins the exact clang-format /
        # clang-tidy / gcc payload versions the gates run: a pin-only
        # bump there changes their verdicts tree-wide while touching
        # no C source or style file, so it must trigger the hook.
        assert re.match(tool_pat, "tools/ci_apt_install.sh")
        check_recipe = _makefile_text().split("\ncheck:", 1)[1].split("\n#", 1)[0]
        assert "SKIPPED-c-compile-cost:" in check_recipe
        # The pre-commit job's named skip must say the lint job owns the
        # cost verdict too, or a skipped hook reads as format/tidy only.
        assert (
            'echo "SKIPPED-clang-config: lint job runs clang-format-check,"' in _ci_yml_text()
            and "clang-tidy-check and c-compile-cost" in _ci_yml_text()
        )
        assert hook["pass_filenames"] is False

    def test_profiling_recipes_use_shipped_standard_mode(self) -> None:
        """Docs must not prescribe ``python -O`` for profiles/benchmarks.

        The shipped interpreter is standard mode (asserts live); ``-O``
        strips them repo-wide, so an ``-O`` cProfile measures a different
        program. Every ``tools/bench_*`` runner refuses ``-O`` outright
        and labels ``build_mode`` beside its figures; a docs recipe
        prescribing ``python -O -m cProfile`` as shipped-mode profiling
        would send the next measurement to the wrong mode with no gate
        to catch it. Scan the build files and docs that carry recipes
        (not prose mentions of ``-O`` in the refusal text itself).

        Ambient leak: explicit ``-O`` is the loud case; an exported
        ``PYTHONOPTIMIZE=1`` silently optimizes any recipe that does not
        drop it. ``perf stat``/``perf record``, hyperfine of the
        ``rebrew`` entry point, shell ``time`` of a python/pytest/rebrew
        command, ``python -m timeit``, and ``-m cProfile`` inherit it
        with no runner refusal between recipe and figure, so those
        lines must pin standard mode on the line itself
        (``PYTHONOPTIMIZE=0`` / ``env -u PYTHONOPTIMIZE``, in any
        position of an ``env`` chain or assignment list, or inside
        hyperfine's quoted command).
        Coverage figures take the same pin: a bare
        ``python -m slipcover ... -m pytest`` recipe (the
        ``[tool.slipcover]`` comment's one-off spelling) has no
        runner refusal in between, so an ambient ``PYTHONOPTIMIZE=1``
        or explicit ``-O`` would strip asserts and undercount the
        coverage a floor gate reads. ``tools/coverage_shards.py``
        refuses ``-O`` for its own entry, so its lines fail closed
        and need no pin; the bare slipcover spelling and the
        pyproject comment now pin standard mode on the line.
        Bench and pytest runners refuse ``-O`` fail-closed, so their
        lines need no pin; prose about holding time is not a ``time``
        recipe (only command-position ``time`` counts). A ``perf stat``
        or ``hyperfine`` fragment naming no timed command (``counted
        retired instructions``) is still an invocation a reader copies
        with its flags, inheriting an ambient ``PYTHONOPTIMIZE=1`` with
        no refusal in between, so it needs the pin on the fragment line
        too; a version listing (``hyperfine 2.0.0``) names no invocation
        and stays clean. A fragment naming its timed
        command (``on `rebrew status```) or a timed table (``-r 15``
        beside ``same host:``) likewise needs the pin. An
        ``export ... PYTHONOPTIMIZE=0`` above a loop counts for the
        loop body only until a later ``export ... PYTHONOPTIMIZE=[12]``
        assignment replaces it. Packaged skills join the scanned
        surfaces: they ship recipes other projects copy verbatim.
        """
        surfaces = [
            MAKEFILE,
            CI_YML,
            SYNC_YML,
            UV_ENV_ACTION,
            # Globbed, not hand-named: a new workflow or composite
            # action carrying an unpinned timed recipe (ambient
            # ``PYTHONOPTIMIZE=1`` or explicit ``-O``) escaped this
            # ambient-pin check while the sibling bench gate already
            # globbed workflows. Pin every file on disk instead.
            *_github_workflow_files(),
            *_github_action_files(),
            *_github_other_files(),
            ROOT / "README.md",
            ROOT / "CONTRIBUTING.md",
            ROOT / "AGENTS.md",
            ROOT / ".pre-commit-config.yaml",
            ROOT / "pyproject.toml",
            *_docs_md_files(),
            # Every tools script, not only ``bench_*``/``ci_*``: a timed
            # recipe in a docstring or usage example of another tool
            # (``corpus_sweep.py``, ``audit_projects.py``) prescribed an
            # unpinned mode while the sibling bench gate already
            # globbed all of tools. Mirror that surface here.
            *_tools_py_files(),
            *_tools_sh_files(),
            *_agent_skills_md_files(),
            *_package_agents_md_files(),
            # Same promo/tests + root-instruction surfaces as the
            # sibling bench gate (see there): an unpinned timed recipe
            # in promo/encode.sh or SECURITY.md inherited an ambient
            # PYTHONOPTIMIZE=1 unscanned while tools/ was globbed.
            *_promo_sh_files(),
            *(
                ROOT / name
                for name in ("CLAUDE.md", "PRINCIPLES.md", "SECURITY.md")
                if (ROOT / name).is_file()
            ),
        ]
        # A recipe is a command line: ``python -O`` / ``python3 -O`` /
        # ``PYTHONOPTIMIZE=1 python`` before ``-m cProfile``, a bench
        # runner, or the ``rebrew`` entry point. The refusal/scan text
        # in this test and the runners names ``-O`` without invoking it
        # as a profiling command, so match the invocation shape only.
        # Patterns live at module scope (``_PROFILING_*``) so the probe
        # tests reuse them without recompiling or AST-mining this body.
        recipe = _PROFILING_OPTIMIZED_RECIPE_RE
        timed = _PROFILING_TIMED_RE
        standard_pin = _PROFILING_STANDARD_PIN_RE
        timed_hint = _PROFILING_TIMED_HINT_RE
        export_re = _PROFILING_EXPORT_RE

        def optimized_recipe(line: str) -> bool:
            # Cheap prefilter: every recipe shape holds a capital O
            # (``PYTHONOPTIMIZE`` or a flag cluster such as ``-BO``)
            # and a Python driver (``python`` or ``uv run … python``).
            return "O" in line and "python" in line and recipe.search(line) is not None

        for combined in (
            "python -BO .venv/bin/rebrew status",
            "python -sO tools/bench_hotpaths.py",
            "uv run python -bO -m cProfile -o out .venv/bin/rebrew",
        ):
            assert optimized_recipe(combined), combined
        offenders = []
        for path in surfaces:
            if not path.is_file():
                continue
            lines = _repo_text(path).splitlines()
            # Join backslash continuations: env pins sit on the first
            # physical line of a multi-line recipe.
            joined: list[tuple[int, str]] = []
            buf = ""
            start = 1
            for lineno, line in enumerate(lines, 1):
                if not buf:
                    start = lineno
                buf += line
                if line.rstrip().endswith("\\"):
                    buf = buf.rstrip()[:-1] + " "
                    continue
                joined.append((start, buf))
                buf = ""
            if buf:
                joined.append((start, buf))
            exported_standard = False
            allexport = False
            pyopt_exported = False
            for lineno, line in joined:
                # A later optimized assignment replaces an earlier
                # standard export for every recipe after it. The mode
                # is CPython's (``_pythonoptimize_mode``): ``=yes`` /
                # ``=0junk`` optimize just like ``=1``, and only a true
                # standard value pins. ``set -a``/``set -o allexport``
                # exports a bare assignment the same way (once exported
                # a variable stays exported; ``unset`` clears it), so
                # walk ``;`` segments left to right like the figure gate.
                for _seg in _SEGMENTS_RE.split(line):
                    # Both shapes name ``set``; skip their searches without it.
                    _ton = _SET_ALLEXPORT_RE.search(_seg) if "set" in _seg else None
                    _toff = _SET_NOALLEXPORT_RE.search(_seg) if "set" in _seg else None
                    if _toff is not None and (_ton is None or _toff.start() < _ton.start()):
                        allexport = False
                    elif _ton is not None:
                        allexport = True
                    if "PYTHONOPTIMIZE" not in _seg:
                        continue
                    if re.search(r"\bunset\s+PYTHONOPTIMIZE\b", _seg):
                        exported_standard = False
                        pyopt_exported = False
                    elif export_re.search(_seg):
                        pyopt_exported = True
                        mode = _pythonoptimize_mode(_seg)
                        if mode == "optimized":
                            exported_standard = False
                        elif mode == "standard":
                            exported_standard = True
                    elif allexport or pyopt_exported:
                        pyopt_exported = pyopt_exported or allexport
                        mode = _pythonoptimize_mode(_seg)
                        if mode == "optimized":
                            exported_standard = False
                        elif mode == "standard":
                            exported_standard = True
                if optimized_recipe(line):
                    offenders.append(f"{path.relative_to(ROOT)}:{lineno}: {line.strip()}")
                    continue
                if (
                    timed_hint.search(line)
                    and timed.search(line)
                    and not (
                        (standard_pin.search(line) and _pythonoptimize_mode(line) != "optimized")
                        or _pythonoptimize_mode(line) == "standard"
                        or exported_standard
                    )
                ):
                    offenders.append(f"{path.relative_to(ROOT)}:{lineno}: {line.strip()}")
        assert not offenders, "optimized-mode profiling recipes:\n" + "\n".join(offenders)

    def test_python_gate_entries_pin_standard_mode(self) -> None:
        """Every Python-running gate entry drops ambient ``PYTHONOPTIMIZE``.

        ``make check`` scrubs it before ``pre-commit run``, but a direct
        ``pre-commit run`` / installed hook inherits the caller's export;
        ``PYTHONOPTIMIZE=1`` then strips asserts and ``__debug__``
        branches from the gate tools (detect_cycles, check_layering,
        validate_skill_commands) — the same silent mode mix the Makefile
        scrubs for its own recipes. The toolchain-sync workflow likewise
        ran ``rebrew`` verdict code unscrubbed. Pin the scrub on each
        entry so a new Python hook cannot reintroduce the mix silently.
        """

        config = _pre_commit_config()
        entries = [
            hook["entry"]
            for repo in config["repos"]
            for hook in repo.get("hooks", [])
            # `--managed-python` is a uv interpreter pin, not a Python
            # invocation: ruff/agentskills are native binaries needing no
            # scrub (see .pre-commit-config.yaml header). Match a real
            # interpreter/tool invocation instead of any `python` substring.
            if re.search(r"(?:^|[\s'\"])(?:python3?)\b", hook.get("entry", ""))
        ]
        assert entries, "no python entries scanned in .pre-commit-config.yaml"
        for entry in entries:
            if "make " in entry or "make --" in entry:
                continue  # Makefile recipes scrub their own env.
            assert "-u PYTHONOPTIMIZE" in entry, entry
        # Direct `uv run` entries (ruff/agentskills included: uv itself
        # reads the ambient knobs) carry the Makefile's full ambient
        # scrub, not only PYTHONOPTIMIZE: an exported UV_CACHE_DIR to a
        # dead path or UV_INDEX_URL away from the lock breaks/shadows a
        # direct `pre-commit run` while `make check` stays green. Every
        # `uv run` invocation in the entry must sit behind an `env -u`
        # scrub naming UV_CACHE_DIR and PYTHONPATH.
        uv_entries = [
            hook["entry"]
            for repo in config["repos"]
            for hook in repo.get("hooks", [])
            if "uv run" in hook.get("entry", "")
        ]
        assert uv_entries, "no uv entries scanned in .pre-commit-config.yaml"
        for entry in uv_entries:
            assert entry.count("uv run") == entry.count("-u UV_CACHE_DIR"), entry
            assert entry.count("uv run") == entry.count("-u PYTHONPATH"), entry
            assert entry.count("uv run") == entry.count("-u PYTHONOPTIMIZE"), entry
        sync = _sync_yml_text()
        # The `rebrew` token sits on the continuation line of the `uv run`
        # invocation; match the two-line window so the scan is not vacuous.
        scrubbed = [
            line
            for line, nxt in zip(sync.splitlines(), sync.splitlines()[1:] + [""], strict=False)
            if "uv run" in line and "rebrew" in line + nxt
        ]
        # Pin the scan: deleting the verdict run must fail, not pass vacuously.
        assert scrubbed, "no `uv run` rebrew line scanned in toolchain-sync.yml"
        scrub = re.search(r"unset[^\n]*\bPYTHONOPTIMIZE\b", sync)
        assert scrub is not None, "toolchain-sync.yml must drop PYTHONOPTIMIZE"
        for line in scrubbed:
            # The scrub drops PYTHONOPTIMIZE on a multi-var `unset` line
            # (not `env -u`), matching every other ambient drop in the
            # step, and it must precede the run it scrubs.
            assert scrub.start() < sync.index(line), line
        # The verdict run also pins the reproducible clock/locale/hash
        # seed the Makefile recipes and ci.yml export, so its bytes do
        # not depend on the runner's clock or locale.
        assert 'export SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)"' in sync
        assert "export TZ=UTC LC_ALL=C PYTHONHASHSEED=0" in sync
        # Scrub then force the cargo/ccache pins: unsetting RUSTFLAGS /
        # CCACHE_DISABLE alone re-enables ~/.cargo/config.toml and a
        # cache wrapper under one recorded pin (ci_uv_sync.sh posture).
        assert "unset LDFLAGS CXXFLAGS CCACHE_DISABLE SCCACHE_DISABLE" in sync
        assert "unset CARGO_ENCODED_RUSTFLAGS" in sync
        assert "export CCACHE_DISABLE=1 SCCACHE_DISABLE=1" in sync
        assert "export ZERO_AR_DATE=1" in sync
        assert 'export BUILD_PATH_PREFIX_MAP="$PWD=."' in sync
        assert 'export RUSTFLAGS="--remap-path-prefix=$PWD=."' in sync
        assert "export RUSTC_WRAPPER=" in sync
        assert "export RUSTC_WORKSPACE_WRAPPER=" in sync
        assert "export RUSTDOCFLAGS=" in sync
        assert "unset RUSTFLAGS" not in sync, (
            "toolchain-sync must pin RUSTFLAGS to the path remap, not leave it unset"
        )
        assert sync.index("unset LDFLAGS CXXFLAGS CCACHE_DISABLE") < sync.index(
            "export CCACHE_DISABLE=1 SCCACHE_DISABLE=1"
        )
        assert sync.index("export RUSTFLAGS=") < sync.index(
            "uv run --frozen --offline --managed-python"
        )

    def test_shipped_c_compiles_unoptimized_in_a_gate(self) -> None:
        """The shipped C helper must build at -O0 in a gate, not only -O2.

        ``compiler/unshare.py`` builds ``unshare_runner.c`` at -O2 with
        ``-D_FORTIFY_SOURCE=2`` (fortify needs an optimization level), so
        an error or compiler crash only the unoptimized mode hits would
        reach the edit loop first. The gate derives its file set from
        ``find src -name '*.c'`` rather than a hand-kept name, so a new
        shipped .c cannot miss it; this pins that derivation, the -O0
        mode, and the wiring into ``all``. It runs the gate itself when
        cc/pkg-config/json-c are present, mirroring the yaml gate above.
        """
        text = _makefile_text()
        assert "c-unoptimized-check" in _makefile_prereqs("all")
        assert "c-unoptimized-check" not in _makefile_prereqs("check")
        recipe = text.split("\nc-unoptimized-check:\n", 1)[1].split("\n\n", 1)[0]
        assert "-O0" in recipe
        # Full code generation, not -fsyntax-only: syntax-only stops
        # before the backend, so an -O0-only codegen error or compiler
        # crash would pass the gate unchecked. The object lands in a
        # temp dir, so the gate still installs nothing.
        assert "-fsyntax-only" not in recipe
        assert " -c " in recipe
        assert "mktemp -d" in recipe
        assert '-o "$$tmp/' in recipe
        assert "env -u CPATH" in recipe
        assert "LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH)" in recipe
        assert "BUILD_PATH_PREFIX_MAP=$(CURDIR)=." in recipe
        assert "-ffile-prefix-map=$(CURDIR)=." in recipe
        assert "-fdebug-prefix-map=$(CURDIR)=." in recipe
        assert "-fmacro-prefix-map=$(CURDIR)=." in recipe
        # Strip the compiler ident comment: without -fno-ident the .o
        # embeds the toolchain version string, so a host clang/gcc bump
        # changes object bytes under one SOURCE_DATE_EPOCH.
        assert "-fno-ident" in recipe
        assert "-Wdate-time" in recipe
        # find -> list file first: the piped form took sort's status, so
        # a failing find passed as an empty set (no pipefail in sh).
        assert "find src -name '*.c' -print > \"$$tmp/c.list\"" in recipe
        assert 'set -- $$(LC_ALL=C sort "$$tmp/c.list")' in recipe
        shipped = _shipped_c_names()
        assert shipped, "no shipped C source under src/"
        # No file the wheel ships is named by hand: a second hard-coded
        # .c would be the hand-kept list this gate exists to replace.
        for name in shipped:
            assert name not in recipe, f"{name} hard-coded in c-unoptimized-check"
        if not (
            shutil.which("cc")
            and shutil.which("pkg-config")
            and subprocess.run(["pkg-config", "--exists", "json-c"], capture_output=True).returncode
            == 0
        ):
            pytest.skip("cc/pkg-config/json-c not available")
        result = subprocess.run(
            ["make", "--no-print-directory", "c-unoptimized-check"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=ROOT,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        for name in shipped:
            assert name in result.stdout, name

    def test_shipped_c_format_and_tidy_gates_derive_their_file_set(self) -> None:
        """clang-format/tidy must cover every shipped .c, not one hand-kept name.

        ``c-unoptimized-check`` derives its set from ``find src -name '*.c'``;
        the format and tidy gates named ``unshare_runner.c`` by hand, so a
        second shipped .c would pass both unformatted and unanalysed while
        every gate stayed green. Pin the same derivation here, and that no
        shipped file is hard-coded in either recipe.
        """
        text = _makefile_text()
        shipped = _shipped_c_names()
        assert shipped, "no shipped C source under src/"
        for target in ("clang-format-check", "clang-tidy-check"):
            assert target in _makefile_prereqs("all"), target
            # Not `check` prerequisites: the clang-config hook runs both
            # on a config or shipped-.c edit, and a prerequisite
            # would pay each twice on exactly that edit.
            assert target not in _makefile_prereqs("check"), target
            recipe = text.split(f"\n{target}:\n", 1)[1].split("\n\n", 1)[0]
            # find -> list file first: piped into sort it reported
            # sort's status (no pipefail in sh), so a failing find
            # passed as an empty set.
            assert "find src -name '*.c' -print > \"$$tmp/c.list\"" in recipe, target
            assert 'set -- $$(LC_ALL=C sort "$$tmp/c.list")' in recipe, target
            # Both C gates scrub the ambient compiler/cache env like every
            # sibling compile gate: an inherited CPATH/CFLAGS/CC wrapper
            # must not be able to change the verdict under one pin.
            assert "env -u CPATH" in recipe, target
            if target == "clang-tidy-check":
                assert (
                    "LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) clang-tidy" in recipe
                ), target
            else:
                assert (
                    "LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) clang-format" in recipe
                ), target
            for name in shipped:
                assert name not in recipe, f"{name} hard-coded in {target}"

    def test_c_fast_edit_loop_is_wired_unoptimized(self) -> None:
        # The edit loop for shipped C is ``make c-fast``: -O0 compile of
        # one shipped source (C_SRC=<file>, default the shipped binary;
        # C_SRC=all reuses c-unoptimized-check), link+usage smoke only
        # for the shipped binary, one named test. It must stay
        # discoverable (help line + .PHONY) and install nothing: no cp
        # into the tree, no -O2/-O1 in the loop recipe, no helper cache.
        # Every -o path stays under the recipe's mktemp dir so an empty
        # project output directory stays empty (the contract the comment
        # above the target states).
        text = _makefile_text()
        phony = text.split(".PHONY:", 1)[1].split("\n\n", 1)[0]
        assert "c-fast" in phony
        assert "make c-fast" in text.split("\nhelp:", 1)[1].split("\n\n", 1)[0]
        # CONTRIBUTING's quick-commands edit loop must name c-fast beside
        # test-one/lint so a contributor who starts from that page (not
        # make help) still finds the shipped-C loop.
        assert "make c-fast" in _repo_text(ROOT / "CONTRIBUTING.md")
        preamble = text.split("\nc-fast:", 1)[0].rsplit("\n# Edit loop", 1)[-1]
        assert "empty output directory stays empty" in preamble
        recipe = text.split("\nc-fast:", 1)[1].split("\n# Per-source compile cost", 1)[0]
        assert "c-unoptimized-check" in recipe
        assert "C_SRC=all" in recipe or '"$(C_SRC)" = "all"' in recipe
        assert "C_SRC ?=" in text
        assert "test-one" in recipe
        assert "cc -O0" in recipe
        assert "mktemp -d" in recipe
        assert " -O1" not in recipe and " -O2" not in recipe, recipe
        assert "cp " not in recipe and "install " not in recipe, recipe
        assert "compiler/cache" not in recipe
        # Installs-nothing: every -o operand is under $$tmp (mktemp), never
        # a tree path (dist/, src/, build/) that would fill an empty output
        # directory or overwrite the cached -O2 helper.
        for dest in re.findall(r"-o\s+(\S+)", recipe):
            assert dest.startswith(('"$$tmp/', "$$tmp/")), dest
        assert "-o dist/" not in recipe and "-o src/" not in recipe
        assert "-o build/" not in recipe
        # Object compile must carry the same -Walloca/-Wstack-protector the
        # -O0 gate uses, or the edit loop accepts what CI rejects. It must
        # also strip the compiler ident like c-unoptimized-check, or the
        # edit-loop .o embeds a host toolchain string the gate does not.
        obj = recipe.split("cc -O0", 1)[1].split(" -c ", 1)[0]
        assert "-Walloca" in obj and "-Wstack-protector" in obj, obj
        assert "-fno-ident" in obj and "-Wdate-time" in obj, obj
        # Link smoke must pin -Wdate-time like the object compile and the
        # shipped helper, or a __DATE__/__TIME__ slip compiles only there.
        link = recipe.split("cc -O0", 2)[2].split(" src/rebrew/compiler/unshare_runner.c", 1)[0]
        assert "-Wdate-time" in link, link
        # Link smoke must carry the shipped hardening subset that applies
        # without fortify at -O0 (stack protector, PIE, full RELRO,
        # noexecstack, CET), or a hardening-flag break compiles only
        # where CI does not run the edit loop.
        for flag in (
            "-fstack-protector-strong",
            "-fPIE",
            "-pie",
            "-Wl,-z,relro,-z,now",
            "-Wl,-z,noexecstack",
            "-fcf-protection",
        ):
            assert flag in link, (flag, link)

    def test_c_compile_cost_records_per_source_cpu(self) -> None:
        """Per-source C compile cost must be recorded, not guessed.

        ``tools/c_compile_cost.py`` compiles each shipped C source at
        -O0 and -O2 to a temp dir beside its checked-in copy, records
        child CPU per side, and ``--check`` blocks >25% CPU growth over
        the copy (new/removed sources and a short source×mode row set
        are refused). The Makefile target and the CI lint job must both
        run it, and the tool must refuse -O figures.
        """
        text = _makefile_text()
        assert "c-compile-cost" in text.split(".PHONY:", 1)[1].split("\n\n", 1)[0]
        recipe = text.split("\nc-compile-cost:", 1)[1].split("\nc-unoptimized-check:", 1)[0]
        assert "tools/c_compile_cost.py" in recipe
        assert recipe.count("$(UV_RUN_TOOLS) python tools/c_compile_cost.py") == 2
        assert "unset UV_PYTHON_INSTALL_DIR" in recipe
        assert "--check" in recipe
        assert "C_COMPILE_BASELINE" in recipe
        # The recipe must neutralize ambient PYTHONPATH/GIT_*/uv knobs and
        # pin locale/hash seed like every other generator gate: the tool
        # strips CFLAGS for the timed cc child, but the Python process
        # itself used to inherit the caller's shell.
        assert "env -u CPATH" in recipe
        assert "-u PYTHONPATH" in recipe and "-u GIT_DIR" in recipe
        assert (
            recipe.count(
                "SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) TZ=UTC LC_ALL=C PYTHONHASHSEED=0 "
                "PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1"
            )
            == 2
        )
        tool = _repo_text(ROOT / "tools/c_compile_cost.py")
        assert "RUSAGE_CHILDREN" in tool
        assert "def growth_report" in tool
        assert '"-O0"' in tool and '"-O2"' in tool
        # The measured compile carries the same reproducibility pins as
        # the Makefile C gates, and strips the same ambient knobs, so a
        # caller env cannot change the timings it records. Cache wrappers
        # must stay forced off after that strip, or the deciding min times
        # a hit instead of the compile.
        assert "-ffile-prefix-map=" in tool
        assert "-fdebug-prefix-map=" in tool
        assert "-fmacro-prefix-map=" in tool
        assert "-fno-ident" in tool
        assert "-Wdate-time" in tool
        # Same dialect pin as the shipped helper / Makefile C gates: without
        # it the timed compile would follow the host cc default and drift
        # from the bytes those gates produce.
        assert "-std=c11" in tool
        assert "SOURCE_DATE_EPOCH" in tool
        assert "BUILD_PATH_PREFIX_MAP" in tool
        assert "ZERO_AR_DATE" in tool
        assert '"CCACHE_DISABLE": "1"' in tool
        assert '"SCCACHE_DISABLE": "1"' in tool
        lint_job = _ci_yml_text().split("\n  lint:\n", 1)[1].split("\n  test:\n", 1)[0]
        assert "make c-compile-cost" in lint_job
        # One check per lint run, required to verdict: re-timing and
        # diffing the baseline failed every run (timings never repeat
        # to the microsecond), and a skip would leave CI ungated.
        assert lint_job.count("make c-compile-cost") == 1, lint_job
        # The timed step captures the exit code (`|| _rc=$?`) so it can
        # record the step time; the invocation itself must still carry
        # the verdict requirement, named once.
        assert "make c-compile-cost C_COMPILE_REQUIRE_VERDICT=1 || _rc=$?" in lint_job, lint_job

    def test_c_compile_cost_baseline_is_checked_in(self) -> None:
        """The blocking compile-cost baseline must be committed copies.

        ``build/`` is gitignored, so a baseline refreshed only under
        ``build/`` could never be committed: ``--check`` against it exits
        2 (missing directory) on every clean checkout and the >25% CPU
        budget blocks nothing. The baseline therefore lives checked-in
        under ``tools/c-compile-baseline/``, one copy per shipped C
        source; the Makefile default checks it, ``C_COMPILE_REFRESH=1``
        rewrites it in place for a reviewable commit, and CI only checks it.
        """
        text = _makefile_text()
        assert "C_COMPILE_BASELINE ?= tools/c-compile-baseline\n" in text
        assert "--check" in text
        baseline = ROOT / "tools/c-compile-baseline"
        assert baseline.is_dir(), "checked-in compile-cost baseline missing"
        shipped = {p.relative_to(ROOT) for p in ROOT.glob("src/**/*.c")}
        copies = {p.relative_to(baseline) for p in baseline.rglob("*.c")}
        assert shipped and copies == shipped
        ci = _ci_yml_text()
        lint_job = ci.split("\n  lint:\n", 1)[1].split("\n  test:\n", 1)[0]
        assert "make c-compile-cost C_COMPILE_REFRESH" not in lint_job
        assert "git diff --exit-code -- tools/c-compile-baseline" not in lint_job
        assert "build/c-compile-baseline" not in lint_job and "build/c-compile-baseline" not in text
        assert "c-compile-cost" in _makefile_prereqs("all")

    def test_c_unoptimized_check_runs_in_the_lint_job(self) -> None:
        """The -O0 gate must run in CI, not only under local `make all`.

        `make all` is not a CI command: the lint job runs its gates
        individually, and this recipe warns and skips without
        cc/pkg-config/json-c. A lint job that never installs
        pkg-config/libjson-c-dev (build-essential already provides cc)
        reports green having never compiled the shipped C at -O0, so
        an -O0-only error reaches the edit loop first. Pin the install
        before the step.
        """
        ci = _ci_yml_text()
        lint_job = ci.split("\n  lint:\n", 1)[1].split("\n  test:\n", 1)[0]
        assert "make c-unoptimized-check" in lint_job
        assert lint_job.index(
            "bash tools/ci_apt_install.sh build-essential clang-format clang-tidy pkg-config libjson-c-dev"
        ) < lint_job.index("make c-unoptimized-check")

    def test_c_compile_modes_fail_closed_in_ci_and_all(self) -> None:
        """A C gate that skips green in CI never ran.

        The three shipped-C modes warn-and-skip without cc/gcc/
        pkg-config/json-c. CI probes the install, but a probe naming
        gcc only left ``cc`` (the -O0/-O2 gates' compiler) unprobed,
        and nothing turned a skip into a failure: an install that
        left a mode's inputs missing read green. Pin the fail-closed
        switch (``C_REQUIRE_VERDICT=1``) in the lint job and in
        ``all`` (the local parity gate, like C_COMPILE_REQUIRE_VERDICT),
        and the ``cc`` probe beside the ``gcc`` one.
        """
        text = _makefile_text()
        assert "C_REQUIRE_VERDICT ?=" in text
        for target in ("c-unoptimized-check", "c-optimized-check", "c-sanitizer-check"):
            recipe = text.split(f"\n{target}:\n", 1)[1].split("\n\n", 1)[0]
            assert '[ -z "$(C_REQUIRE_VERDICT)" ] || exit 2' in recipe, target
            assert recipe.count("C_REQUIRE_VERDICT") >= 1, target
        assert "all: C_REQUIRE_VERDICT := 1\n" in text
        ci = _ci_yml_text()
        lint_job = ci.split("\n  lint:\n", 1)[1].split("\n  test:\n", 1)[0]
        for target in ("c-unoptimized-check", "c-optimized-check", "c-sanitizer-check"):
            assert f"make {target} C_REQUIRE_VERDICT=1" in lint_job, target
        install = lint_job.split("Install native build and C gate prerequisites", 1)[1].split(
            "Install dependencies", 1
        )[0]
        assert "gcc --version" in install
        assert "cc --version" in install

    def test_shipped_c_compiles_optimized_in_a_gate(self) -> None:
        """Every shipped C source must compile at -O2 in a gate, from the graph.

        ``compiler/unshare.py`` builds ``unshare_runner.c`` at ``-O2`` with
        ``-D_FORTIFY_SOURCE=2``; ``c-unoptimized-check`` only compiles
        at ``-O0`` without fortify and ``c-sanitizer-check`` links at
        ``-O1`` with sanitizers, so an ``-O2``-only error (fortify, link,
        hardening flags) reached the first unshare-backend build first —
        and the native unshare tests that would catch it skip where
        namespaces are unavailable. Pin the find-derived set (a second
        shipped .c must not miss the shipped mode), the compile-only
        branch for non-binary sources, the shipped flags, the temp-dir
        output (the gate installs nothing), the usage-exit smoke, and the
        wiring into ``all`` and the CI lint job (`check` repeats no mode);
        run the gate itself when cc/pkg-config/json-c are present.
        """
        text = _makefile_text()
        assert "c-optimized-check" in _makefile_prereqs("all")
        assert "c-optimized-check" not in _makefile_prereqs("check")
        recipe = text.split("\nc-optimized-check:\n", 1)[1].split("\n\n", 1)[0]
        assert "-O2" in recipe
        assert "-D_FORTIFY_SOURCE=2" in recipe
        # Every shipped flag, read from unshare.py's build list, must
        # appear in the gate: a hardening flag dropped from the recipe
        # (or added to the shipped build without reaching the gate)
        # would otherwise pass on -O2/fortify alone while no longer
        # exercising the shipped mode.
        shipped_src = _repo_text(ROOT / "src/rebrew/compiler/unshare.py")
        # native_compiler_env pins TZ=UTC0; the helper must not reassign
        # TZ=UTC after that call or the shipped binary diverges from every
        # other native compile that shares the same rule.
        assert "native_compiler_env" in shipped_src
        assert '"TZ": "UTC"' not in shipped_src
        assert 'env["TZ"] = "UTC0"' in _repo_text(ROOT / "src/rebrew/compiler/toolchain.py")
        # The gate alone fails on warnings: a user's newer gcc or a json-c
        # header outside the system dirs must not fail the shipped build.
        assert "-Werror" in recipe
        assert '"-Werror"' not in shipped_src
        for flag in (
            "-Wall",
            "-Wextra",
            "-fstack-protector-strong",
            "-fPIE",
            "-pie",
            "-Wl,-z,relro,-z,now",
            "-Wl,-z,noexecstack",
            "-fcf-protection",
            "-ffile-prefix-map=",
            "-fdebug-prefix-map=",
            "-fmacro-prefix-map=",
            "-fno-ident",
            "-Wdate-time",
            "-Wl,--build-id=none",
            "-s",
            "-std=c11",
        ):
            assert f'"{flag}"' in shipped_src or f'"{flag}...' in shipped_src, flag
            assert flag in recipe, f"shipped flag {flag} missing from c-optimized-check"
        # -s is deliberate on the linked smoke (and the shipped helper): the
        # preamble must name what a stripped binary loses (file/line in
        # crashes, function names in profiles), or a later edit can drop
        # the strip — or keep it — with no record of the trade-off.
        opt_preamble = text.split("\nc-optimized-check:", 1)[0].rsplit(
            "\n# Compile every shipped C source", 1
        )[-1]
        assert "file/line" in opt_preamble and "function names" in opt_preamble
        assert "no file/line" in shipped_src and "no function names" in shipped_src
        assert "pkg-config --cflags --libs json-c" in recipe
        assert "unshare_runner.c" in recipe
        assert "find src -name '*.c' -print > \"$$tmp/c.list\"" in recipe
        assert 'set -- $$(LC_ALL=C sort "$$tmp/c.list")' in recipe
        assert "-c" in recipe
        assert '-o "$$tmp/runner"' in recipe
        assert "env -u CPATH" in recipe
        assert "LC_ALL=C TZ=UTC ZERO_AR_DATE=1 SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH)" in recipe
        # Recipe re-pins CCACHE_DISABLE (Makefile also exports it outside scrub lists).
        assert "CCACHE_DISABLE=1 SCCACHE_DISABLE=1" in recipe
        assert '[ "$$rc" -eq 125 ]' in recipe
        # Exit 125 alone is ambiguous (every helper error path exits
        # 125): the smoke must also require the usage line, so a
        # helper that exits 125 without printing usage fails here.
        assert '"usage: rebrew-unshare"' in recipe
        assert "helper usage run did not print usage" in recipe

        job = _ci_yml()["jobs"]["lint"]
        step = next(step for step in job["steps"] if step["name"] == "C optimized check")
        assert "make c-optimized-check" in step["run"]
        install = next(
            step
            for step in job["steps"]
            if step["name"] == "Install native build and C gate prerequisites"
        )
        assert "pkg-config libjson-c-dev" in install["run"]
        assert job["steps"].index(install) < job["steps"].index(step)
        if not (
            shutil.which("cc")
            and shutil.which("pkg-config")
            and subprocess.run(["pkg-config", "--exists", "json-c"], capture_output=True).returncode
            == 0
        ):
            pytest.skip("cc/pkg-config/json-c not available")
        result = subprocess.run(
            ["make", "--no-print-directory", "c-optimized-check"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=ROOT,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "unshare_runner.c" in result.stdout
        assert "usage: rebrew-unshare" in result.stdout

    def test_json_c_headers_are_installed_before_clang_tidy(self) -> None:
        """clang-tidy parses `unshare_runner.c`, which includes `<json-c/json.h>`.

        Without libjson-c-dev the header is missing and `clang-tidy-check`
        fails with a compiler error (run 47753778610). The lint job installs
        the headers in its one consolidated C-gate install step before the
        gate. The pre-commit job no longer runs the gate at all
        (clang-config is SKIPPED there), so it installs neither clang-tidy
        nor the headers.
        """
        ci = _ci_yml_text()
        lint_job = ci.split("\n  lint:\n", 1)[1].split("\n  test:\n", 1)[0]
        tidy = lint_job.index("make clang-tidy-check")
        install = lint_job[:tidy].index("Install native build and C gate prerequisites")
        assert "libjson-c-dev" in lint_job[install:tidy]
        # Both C gates warn-and-skip without their binary, so the install
        # step must probe each: an install leaving clang-format off PATH
        # would otherwise read green having never run the format gate.
        assert "clang-format --version" in lint_job[install:tidy]
        assert "clang-tidy --version" in lint_job[install:tidy]
        # The three compile modes warn-and-skip without gcc/pkg-config/
        # json-c, so the install must probe those inputs too (the test
        # job already probes cc + pkg-config --modversion json-c).
        assert "gcc --version" in lint_job[install:tidy]
        assert "pkg-config --modversion json-c" in lint_job[install:tidy]
        pre_commit_job = ci.split("\n  pre-commit:\n", 1)[1].split("\n  package:", 1)[0]
        assert "libjson-c-dev" not in pre_commit_job
        assert "clang-tidy" not in pre_commit_job.split("make check")[0].rsplit("- name:", 1)[-1]

    def test_every_tracked_yaml_passes_the_configured_rules(self) -> None:
        """`.yamllint.yml` is the rule set; the tree must already pass it.

        Runs the real binary on the tracked YAML (skipped when it is absent,
        as the pre-commit hook is) so a workflow edit that a new rule rejects
        fails here instead of on the runner.  ``--strict`` matches the hook:
        a warning has to fail, or the severity is decoration.
        """
        if shutil.which("yamllint") is None:
            pytest.skip("yamllint not on PATH")

        def _is_text(path: Path) -> bool:
            # Fuzz seeds named *.yaml are not always YAML text: review_fixes'
            # garbage.yaml starts with NUL/0xFF bytes, which crashes yamllint's
            # UTF-8 decode instead of reporting a lint finding. Exclude binary
            # seeds; every decodable file still runs the full --strict sweep.
            try:
                path.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                return False
            return True

        targets = [
            p
            for p in [
                ROOT / ".pre-commit-config.yaml",
                ROOT / ".yamllint.yml",
                *sorted((ROOT / ".github").rglob("*.yml")),
                *sorted((ROOT / ".github").rglob("*.yaml")),
                *sorted((ROOT / "docs").rglob("*.yaml")),
                *sorted((ROOT / "tests").rglob("*.yaml")),
            ]
            if _is_text(p)
        ]
        # Non-vacuity: both root configs are tracked text files, so an
        # empty target list means the ROOT/glob wiring broke; yamllint
        # must not be handed nothing and pass.
        assert ROOT / ".pre-commit-config.yaml" in targets
        assert ROOT / ".yamllint.yml" in targets
        result = subprocess.run(
            ["yamllint", "--strict", "-f", "parsable", *[str(p) for p in targets]],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=ROOT,
        )
        assert result.returncode == 0, result.stdout

    def test_yamllint_ignores_exactly_one_fixture(self) -> None:
        """`--strict` is only affordable while the exclude list stays this narrow.

        A blank `ignore:` would let every future warning pass unnoticed, which
        is the failure mode strict mode was adopted to remove.  One fixture
        reproduces `splat create_config` output verbatim and cannot pass
        `truthy`; anything else in the list is an unreviewed hole.
        """
        config = _repo_text(ROOT / ".yamllint.yml")
        block = re.search(r"(?m)^ignore: \|\n(?P<body>(?:  .*\n)+)", config)
        assert block is not None, "no `ignore:` block in .yamllint.yml"
        entries = [
            line.strip()
            for line in block.group("body").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        assert entries == ["**/splat_config/win32_app.yaml"]
        assert (ROOT / "tests/fixtures/splat_config/win32_app.yaml").is_file()

    def test_pre_commit_job_skips_exactly_the_lint_jobs_hooks(self) -> None:
        """``SKIP`` is a hand-written list; a renamed or new hook id makes it lie.

        The pre-commit job runs ``make check`` with the lint job's hooks
        skipped, because the lint job already runs the same commands. Two
        failures come from the list drifting: a hook whose id is renamed
        leaves the skip as a no-op and the pre-commit job silently duplicates
        (or, with a missing extra installed, fails on) work the lint job owns,
        and a hook added to the config that the lint job also covers never
        gets skipped. Both are invisible in a green run, so the list is
        pinned here: every id must exist, and it must be exactly the set the
        lint job runs.
        """

        skipped = {"ruff-check", "ruff-format", "ruff-config", "ty", "clang-config"}
        ci = _ci_yml_text()
        pre_commit_job = ci.split("\n  pre-commit:\n", 1)[1].split("\n  # Package build:", 1)[0]
        match = re.search(r"(?m)^\s*SKIP: (?P<ids>[^\n#]+)$", pre_commit_job)
        assert match is not None, "the pre-commit job no longer declares SKIP"
        assert {name.strip() for name in match.group("ids").split(",")} == skipped

        config = _pre_commit_config()
        ids = {hook["id"] for repo in config["repos"] for hook in repo["hooks"]}
        assert not skipped - ids, f"SKIP names hooks the config no longer defines: {skipped - ids}"
        # Every Ruff/ty target the lint job runs is one of the skipped hooks, so the
        # pre-commit job never re-runs a gate rather than dropping one.
        # `make clang-format-check` is the lint job's directly and the
        # clang-config hook's locally (the hook is in the skip set above,
        # so this job never re-runs it); `make check` / `make all` run it
        # locally.
        lint_job = ci.split("\n  lint:\n", 1)[1].split("\n  test:\n", 1)[0]
        # `make format-check` is reached through `make lint`'s
        # prerequisite, not spelled as its own step (see
        # test_lint_covers_format_check), so it must not appear here.
        for target in ("make lint", "make types", "make clang-format-check"):
            assert target in lint_job, target
        assert "make format-check" not in lint_job

    def test_pre_commit_job_installs_only_what_its_hooks_need(self) -> None:
        """The extras exist for the ty hook, and this job skips ty.

        ``uv sync --locked --group dev --all-extras --group similarity`` installs the
        ``prove`` extra (angr, claripy, pyvex, the largest tree in the lock)
        and the ``resembl`` path dependency, which the pre-commit job then
        never uses: its ``SKIP`` list removes the ty hook, the only hook
        that type-checks against the extras, and the rest are file hygiene,
        the two SKILL.md validators, the AST import checks (stdlib ``ast``,
        no rebrew import), and shellcheck/yamllint. On a cold cache that is
        minutes of install time for a gate that never runs.

        A hook that later does need an extra has to come back here rather than
        failing the job, so the install step and the skipped-hook list are
        checked against each other.
        """

        ci = _ci_yml_text()
        job = ci.split("\n  pre-commit:\n", 1)[1].split("\n  # Package build:", 1)[0]
        installs = re.findall(r"(?m)^\s*(?:run: )?bash tools/ci_uv_sync\.sh (.*)$", job)
        # Retried by the helper (run 46510346097): still no extra.
        assert installs == ["--locked --group dev"], installs

        # The sibling checkout is still cloned: [tool.uv.sources] resolves
        # resembl for any uv command, and the action's own default does it.
        assert "clone-resembl" not in job

        # Nothing this job runs may reach an extra. `agentskills` comes from
        # skills-ref (a dev-group pin), and the AST tools import nothing from
        # rebrew, so a hook added to the skip list is the only way the install
        # shape has to change.
        config = _pre_commit_config()
        skipped = {"ruff-check", "ruff-format", "ruff-config", "ty", "clang-config"}
        ran = [h for r in config["repos"] for h in r["hooks"] if h["id"] not in skipped]
        assert "angr" not in str(ran) and "claripy" not in str(ran)
        assert re.search(r"(?m)^\s*SKIP: ruff-check,ruff-format,ruff-config,ty,clang-config$", job)

    @pytest.mark.parametrize(
        "path",
        [
            CI_YML,
            SYNC_YML,
            MAKEFILE,
            ROOT / ".pre-commit-config.yaml",
            ROOT / "docs" / "contributing" / "ADDING_A_COMMAND.md",
            ROOT / "docs" / "contributing" / "DEVELOPMENT.md",
            ROOT / "docs" / "contributing" / "CI.md",
            ROOT / "docs" / "TOOLCHAIN.md",
            ROOT / "docs" / "FLIRT_SIGNATURES.md",
            ROOT / "tools" / "generate_sbom.py",
            ROOT / "tools" / "normalize_sdist.py",
            ROOT / "tools" / "bench_hotpaths.py",
            ROOT / "tools" / "validate_skill_commands.py",
            ROOT / "tools" / "sync_decomp_flags.py",
        ],
    )
    def test_uv_run_preserves_lockfile(self, path: Path) -> None:
        commands = [
            match.group(1)
            for line in _repo_text(path).splitlines()
            if not line.lstrip().startswith("#")
            for match in re.finditer(r"\buv run\s+(\S+)", line)
        ]
        # leading flag scan: --managed-python/--python may follow --frozen
        # A workflow delegates to the Makefile / tools/ and may legitimately
        # carry no `uv run` at all; the guard is that none is lock-unsafe.
        if path.suffix == ".yml":
            return
        assert commands, path
        # --no-project never reads or writes uv.lock (uv warns that --frozen
        # is a no-op beside it).
        allowed = {"--frozen", "--locked", "--no-sync", "--no-project"}
        assert all(command in allowed for command in commands), (
            f"{path.relative_to(ROOT)} has uv run commands that can rewrite uv.lock"
        )


class TestCiAptInstall:
    """CI apt steps share the retry policy in ``tools/ci_apt_install.sh``."""

    HELPER = ROOT / "tools" / "ci_apt_install.sh"

    def test_binutils_probes_its_tools(self, tmp_path: Path) -> None:
        bash = shutil.which("bash")
        if not bash or os.name != "posix":
            pytest.skip("requires Bash and POSIX executable bits")
        source = _repo_text(self.HELPER)
        probe = source.split("\npackage_available() {", 1)[1].split("\n}", 1)[0]
        args = [bash, "-c", f"package_available() {{{probe}\n}}\npackage_available binutils"]
        for name in ("objdump", "nm", "strip"):
            tool = tmp_path / name
            tool.touch(mode=0o755)
        assert subprocess.run(args, env={"PATH": str(tmp_path)}, check=False).returncode == 0
        (tmp_path / "strip").unlink()
        assert subprocess.run(args, env={"PATH": str(tmp_path)}, check=False).returncode == 1

    def test_helper_retries_and_reports_the_package(self) -> None:
        assert self.HELPER.is_file()
        text = _repo_text(self.HELPER)
        assert "MAX_ATTEMPTS=3" in text
        assert "RETRY_BASE_DELAY_SECONDS=5" in text
        assert (
            'retry "apt-get update" run_bounded 300 apt-get update -qq "${apt_sources[@]}"' in text
        )
        assert "run_bounded 600 env DEBIAN_FRONTEND=noninteractive" in text
        assert "timeout" in text and "run_bounded()" in text
        assert "GITHUB_ACTIONS:-}" in text
        assert "Dir::Etc::sourcelist=/etc/apt/sources.list.d/ubuntu.sources" in text
        assert "Dir::Etc::sourceparts=-" in text
        assert '"${apt_sources[@]}" "${missing[@]}"' in text
        assert "DEBIAN_FRONTEND=noninteractive" in text
        assert "--no-install-recommends" in text
        # Success is proven by the required capability, not apt's exit code alone.
        assert "is still unavailable" in text
        # A job installing in several steps reuses lists fresher than an
        # hour instead of refreshing before every step; the reuse prints
        # itself, and lists at or past that age still refresh.
        assert "apt lists fresh (<60 min): reusing without update" in text
        assert "-mmin -60" in text

    def test_every_metapackage_pin_covers_its_payload(self) -> None:
        """Every metapackage pin names its payload packages.

        ``build-essential``, ``clang``, ``clang-format``, ``clang-tidy``,
        ``pkg-config``, ``cmake``, ``binutils``, ``jq`` and
        ``libjson-c-dev`` resolve their payloads (``gcc-13``, ``clang-18``,
        ``cmake-data``, ``pkgconf`` …) at whatever noble-updates is
        current, so a compiler or helper bump moved the build with every
        pin green.
        Each row must expand (APT_PINS_EXTRA) and verify
        (APT_PINS_VERIFIED) at exact versions.
        """
        text = _repo_text(self.HELPER)
        for payload in (
            "gcc-13=13.3.0-6ubuntu2~24.04.2",
            "g++-13=13.3.0-6ubuntu2~24.04.2",
            "libc6-dev=2.39-0ubuntu8.14",
            "clang-18=1:18.1.3-1ubuntu1",
            "clang-format-18=1:18.1.3-1ubuntu1",
            "clang-tidy-18=1:18.1.3-1ubuntu1",
            "pkgconf=1.8.1-2build1",
            "cmake-data=3.28.3-1build7",
            "binutils-x86-64-linux-gnu=2.42-4ubuntu2.12",
            "libjq1=1.7.1-3ubuntu0.24.04.4",
            "libjson-c5=0.17-1build1",
        ):
            assert payload in text, payload
        for verified in (
            '[build-essential]="gcc-13"',
            '[clang]="clang-18"',
            '[clang-format]="clang-format-18"',
            '[clang-tidy]="clang-tidy-18"',
            '[pkg-config]="pkgconf"',
            '[cmake]="cmake-data"',
            '[binutils]="binutils-x86-64-linux-gnu"',
            '[jq]="libjq1"',
            '[libjson-c-dev]="libjson-c5"',
        ):
            assert verified in text, verified

    def test_helper_names_a_missing_privilege_or_package_manager(self) -> None:
        """A host without apt-get (or sudo, when not root) fails every retry
        identically, so the loop burns its backoff and exits naming a dead
        mirror instead of the missing prerequisite. Same preflight shape as
        the Makefile's ensure-uv / ensure-nasm, and checked before the first
        `retry` call so the message is the one the reader gets.
        """
        text = _repo_text(self.HELPER)
        assert "apt-get not on PATH" in text
        assert "not root and no sudo on PATH" in text
        assert text.index("apt-get not on PATH") < text.index('retry "apt-get update"')
        assert text.index("not root and no sudo on PATH") < text.index('retry "apt-get update"')

    def test_helper_sudo_never_prompts(self) -> None:
        """No TTY in CI: a sudo that wants a password blocks on the prompt
        until the job timeout, which reads as an infra outage rather than a
        misconfigured runner. -n fails it immediately instead.
        """
        text = _repo_text(self.HELPER)
        assert 'sudo -n "$@"' in text
        assert re.search(r'(?m)^\s*sudo\s+"', text) is None

    def test_snapshot_log_reads_deb822_and_one_line_sources(self, tmp_path: Path) -> None:
        """The archive URI must be logged on the runner CI actually uses.

        ubuntu-24.04 ships deb822 (`URIs:` on its own line in
        ``ubuntu.sources``). A pattern that only matches the one-line
        ``deb <uri>`` form prints nothing there, so the one floating build
        input has no record of which snapshot a run resolved.
        """
        text = _repo_text(self.HELPER)
        match = re.search(
            r"snapshot=\"\$\(\n\s*awk '\n(?P<body>.*?)\n\s*' ",
            text,
            re.DOTALL,
        )
        assert match is not None, "snapshot log must be an awk program"
        program = textwrap.dedent(match.group("body"))
        assert "URIs:" in program
        assert "/^deb /" in program

        def logged(sources: str) -> str:
            listed = tmp_path / "sources"
            listed.write_text(sources, encoding="utf-8")
            result = subprocess.run(
                ["awk", program.strip(), str(listed)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert result.returncode == 0, result.stderr
            return result.stdout.strip()

        deb822 = (
            "Types: deb\n"
            "URIs: http://archive.ubuntu.com/ubuntu/\n"
            "Suites: noble noble-updates noble-backports\n"
            "Components: main universe restricted multiverse\n"
            "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
        )
        assert logged(deb822) == "http://archive.ubuntu.com/ubuntu/ noble"
        assert logged("deb http://azure.archive.ubuntu.com/ubuntu noble main\n") == (
            "http://azure.archive.ubuntu.com/ubuntu noble"
        )
        assert logged("Types: deb\nURIs: http://mirror.example/debian\n") == ""
        # A deb822 block whose next line is not Suites still names the URI.
        assert (
            logged("Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nComponents: main\n")
            == "http://archive.ubuntu.com/ubuntu/"
        )

    def test_every_apt_step_uses_the_helper(self) -> None:
        """No workflow may inline `apt-get install`: the retrying helper is the
        one place the mirror-flake policy lives, and the drift result gate's
        `jq` is as much a host dependency as nasm, shellcheck, and yamllint.
        """
        for path in (CI_YML, SYNC_YML):
            text = _repo_text(path)
            assert "apt-get install" not in text, (
                f"{path.name}: call tools/ci_apt_install.sh instead"
            )
        ci = _ci_yml_text()
        ci_joined = re.sub(r"\\\n[ \t]*", " ", ci)
        assert ci.count("bash tools/ci_apt_install.sh") == 4, ci
        ci_apt_lines = re.findall(
            r"(?m)^ *bash tools/ci_apt_install\.sh (?P<pkgs>[^\n#]*)$", ci_joined
        )
        ci_apt_pkgs = {pkg for line in ci_apt_lines for pkg in line.split()}
        for pkg in (
            "nasm",
            "shellcheck",
            "yamllint",
            "clang-format",
            "clang-tidy",
            "pkg-config",
            "libjson-c-dev",
            "build-essential",
            "jq",
            "gh",
        ):
            assert pkg in ci_apt_pkgs, pkg
        sync = _sync_yml_text()
        assert "bash tools/ci_apt_install.sh jq" in sync

    def test_documented_packages_match_the_installed_ones(self) -> None:
        """The helper's docstring and docs/contributing/CI.md must name what the jobs install.

        A package added to a job without a line in the helper's header leaves
        the next reader (and the next failure triage) believing the mirror
        policy covers fewer host dependencies than it does; a package dropped
        from a job leaves both documents promising a retry loop nothing calls.
        The installed set is read from the workflows, not restated here.
        """
        installed = {
            pkg
            for path in (CI_YML, SYNC_YML)
            for pkg in re.findall(
                r"(?m)^ *bash tools/ci_apt_install\.sh (?P<pkgs>[^\n#]*)$",
                re.sub(r"\\\n[ \t]*", " ", _repo_text(path)),
            )
            for pkg in pkg.split()
        }
        assert installed, "no ci_apt_install.sh call found in the workflows"
        header = _repo_text(self.HELPER).split("\n\n", 1)[0]
        undocumented = sorted(pkg for pkg in installed if pkg not in header)
        assert undocumented == [], f"tools/ci_apt_install.sh header omits {undocumented}"
        docs = _repo_text(ROOT / "docs" / "contributing" / "CI.md")
        assert "tools/ci_apt_install.sh" in docs
        assert not [pkg for pkg in installed if pkg not in docs], (
            "docs/contributing/CI.md does not name every package the jobs install"
        )

    def test_install_is_skipped_when_the_binary_exists(self, tmp_path: Path) -> None:
        """A runner image that already ships the package needs no apt round trip.

        The stub dpkg-query reports the APT_PINS version: with dpkg-query on
        the real PATH but no shellcheck row this host would route to apt and
        the test would pass or fail on host state, not on the helper.
        """
        bindir = tmp_path / "bin"
        bindir.mkdir()
        fake = bindir / "apt-get"
        fake.write_text(
            "#!/usr/bin/env python3\nimport sys\n"
            "print('apt-get ran: ' + ' '.join(sys.argv[1:]), file=sys.stderr)\n"
            "raise SystemExit(1)\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        dpkg = bindir / "dpkg-query"
        dpkg.write_text("#!/bin/sh\nprintf '0.9.0-1\\n'\n", encoding="utf-8")
        dpkg.chmod(0o755)
        stub = bindir / "shellcheck"
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)
        env = {**os.environ, "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}"}
        result = subprocess.run(
            ["bash", str(self.HELPER), "shellcheck"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "already available: shellcheck" in result.stdout
        assert "apt-get ran" not in result.stderr

    @pytest.mark.parametrize(
        "package", ["build-essential", "libjson-c-dev", "shellcheck", "ant", "gh"]
    )
    @pytest.mark.parametrize("capability", ["present", "installed", "missing"])
    def test_packages_check_provided_capabilities_after_apt_success(
        self, tmp_path: Path, package: str, capability: str
    ) -> None:
        bindir = tmp_path / "bin"
        bindir.mkdir()
        ready = tmp_path / "ready"
        calls = tmp_path / "calls"
        commands = {
            "build-essential": ("cc", "make"),
            "libjson-c-dev": (),
            "shellcheck": ("shellcheck",),
            "ant": ("ant",),
            "gh": ("gh",),
        }[package]
        for command in ("env", "seq"):
            source = shutil.which(command)
            assert source is not None, command
            (bindir / command).symlink_to(source)
        for command, body in {
            "sudo": '[ "$1" = -n ] && shift; exec "$@"',
            "sleep": "exit 0",
            "pkg-config": '[ "$1" = --exists ] && [ "$2" = json-c ] && [ -f "$NATIVE_READY" ]',
        }.items():
            path = bindir / command
            path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
            path.chmod(0o755)
        if capability in {"present", "installed"}:
            if capability == "present":
                ready.touch()
                for command in commands:
                    path = bindir / command
                    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    path.chmod(0o755)
            # Report the pinned version so capability checks are decided
            # by the stub, not host dpkg state (fail-closed helper):
            # `present` exercises the fast path, `installed` the apt path.
            pins = {
                "build-essential": "12.10ubuntu1",
                "libjson-c-dev": "0.17-1build1",
                "shellcheck": "0.9.0-1",
                "ant": "1.10.14-1",
                "gh": "2.45.0-1ubuntu0.3",
            }
            dpkg = bindir / "dpkg-query"
            # Metapackages (build-essential, libjson-c-dev):
            # the helper also verifies the payload row at its pinned
            # version, so the stub answers per-package.
            payloads = {
                "build-essential": (
                    ("gcc-13", "g++-13"),
                    "13.3.0-6ubuntu2~24.04.2",
                ),
                "libjson-c-dev": (("libjson-c5",), "0.17-1build1"),
            }
            if package in payloads:
                payload_pkgs, payload_ver = payloads[package]
                # Every payload spec the helper expanded must row at its
                # pin too (apt-path version check), so answer per-package.
                cases = "".join(f"  {p}) printf '{payload_ver}\\n' ;;\n" for p in payload_pkgs)
                if package == "build-essential":
                    cases += "  libc6-dev) printf '2.39-0ubuntu8.14\\n' ;;\n"
                dpkg.write_text(
                    "#!/bin/sh\n"
                    'for a in "$@"; do last="$a"; done\n'
                    'case "$last" in\n'
                    + cases
                    + f"  *) printf '{pins[package]}\\n' ;;\n"
                    + "esac\n",
                    encoding="utf-8",
                )
            else:
                dpkg.write_text(f"#!/bin/sh\nprintf '{pins[package]}\\n'\n", encoding="utf-8")
            dpkg.chmod(0o755)
        apt = bindir / "apt-get"
        apt.write_text(
            f"#!{sys.executable}\n"
            "import os, sys\nfrom pathlib import Path\n"
            "Path(os.environ['APT_CALLS']).open('a').write(' '.join(sys.argv[1:]) + '\\n')\n"
            "if sys.argv[1] == 'install' and os.environ['CAPABILITY'] == 'installed':\n"
            "    Path(os.environ['NATIVE_READY']).touch()\n"
            f"    for command in {commands!r}:\n"
            "        p = Path(os.environ['PATH']) / command\n"
            "        p.write_text('#!/bin/sh\\nexit 0\\n')\n"
            "        p.chmod(0o755)\n",
            encoding="utf-8",
        )
        apt.chmod(0o755)
        result = subprocess.run(
            ["/bin/bash", str(self.HELPER), package],
            env={
                "PATH": str(bindir),
                "APT_CALLS": str(calls),
                "NATIVE_READY": str(ready),
                "CAPABILITY": capability,
            },
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert result.returncode == (1 if capability == "missing" else 0), (
            result.stdout + result.stderr
        )
        if capability == "present":
            assert not calls.exists(), "available capabilities should avoid apt entirely"
        else:
            lines = calls.read_text().splitlines()
            assert lines[0] == "update -qq"
            # Pinned installs carry `=version`; bare names in the assertion
            # still match the capability the helper was called with.
            assert lines[1].startswith(
                f"install -y --no-install-recommends --allow-downgrades {package}="
            )
        if capability == "missing":
            # Either refusal (pin mismatch or missing capability) fails
            # closed; the pin check runs first on the apt path.
            assert (
                f"apt-get reported success but {package} is still unavailable" in result.stderr
                or "differing from its pin" in result.stderr
            ), result.stderr

    # Wrong version (runner image floats past APT_PINS) and no dpkg row
    # (hand-placed binary) are both unpinned presence: apt must run.
    @pytest.mark.parametrize(
        "dpkg_body",
        ["#!/bin/sh\nprintf '0.0.0-wrong\\n'\n", "#!/bin/sh\nexit 1\n"],
        ids=["wrong-version", "unreported"],
    )
    def test_unpinned_presence_is_not_accepted(self, tmp_path: Path, dpkg_body: str) -> None:
        """Unpinned presence (wrong version or no dpkg row) routes to apt."""
        bindir = tmp_path / "bin"
        bindir.mkdir()
        calls = tmp_path / "calls"
        stub = bindir / "shellcheck"
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)
        dpkg = bindir / "dpkg-query"
        dpkg.write_text(dpkg_body, encoding="utf-8")
        dpkg.chmod(0o755)
        apt = bindir / "apt-get"
        apt.write_text(
            "#!/usr/bin/env python3\nimport os, sys\n"
            "from pathlib import Path\n"
            "Path(os.environ['APT_CALLS']).open('a').write(' '.join(sys.argv[1:]) + '\\n')\n",
            encoding="utf-8",
        )
        apt.chmod(0o755)
        passthrough = bindir / "sudo"
        passthrough.write_text(
            '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -n ] && shift || break; done\nexec "$@"\n',
            encoding="utf-8",
        )
        passthrough.chmod(0o755)
        nap = bindir / "sleep"
        nap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nap.chmod(0o755)
        env = {
            **os.environ,
            "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}",
            "APT_CALLS": str(calls),
        }
        result = subprocess.run(
            ["bash", str(self.HELPER), "shellcheck"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        assert "already available" not in result.stdout, result.stdout + result.stderr
        assert calls.exists() and "install" in calls.read_text(encoding="utf-8")

    def test_persistent_apt_failure_fails_the_step(self, tmp_path: Path) -> None:
        """Every attempt failing must exit non-zero instead of looping on success."""
        bindir = tmp_path / "bin"
        bindir.mkdir()
        calls = tmp_path / "calls"
        fake = bindir / "apt-get"
        fake.write_text(
            "#!/usr/bin/env python3\nimport os, sys\n"
            "from pathlib import Path\n"
            f"Path({str(calls)!r}).open('a').write(' '.join(sys.argv[1:]) + '\\n')\n"
            "raise SystemExit(100)\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        # The helper retries with a backoff sleep and elevates through sudo;
        # stub both so the test asserts the retry contract, not the wall clock.
        # The sudo stub drops -n rather than exec'ing it, matching a real sudo.
        passthrough = bindir / "sudo"
        passthrough.write_text(
            '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -n ] && shift || break; done\nexec "$@"\n',
            encoding="utf-8",
        )
        passthrough.chmod(0o755)
        nap = bindir / "sleep"
        nap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nap.chmod(0o755)
        # The helper's one `find` looks for apt lists under an hour old and skips the
        # update when it finds one; finding none keeps a host that just ran apt on the
        # update path this test asserts.
        stale = bindir / "find"
        stale.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stale.chmod(0o755)
        env = {**os.environ, "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}"}
        # Explicit `pkg=version` override: bare names must carry an APT_PINS
        # entry (the helper refuses floating installs), already asserted below.
        result = subprocess.run(
            ["bash", str(self.HELPER), "definitely-not-installed=1.0"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
        assert result.returncode == 1
        assert "apt-get update failed after 3 attempts" in result.stderr
        # install must not run when update never succeeded
        assert "install" not in calls.read_text(encoding="utf-8")
        # A bare name with no pin is refused before apt runs at all, so a new
        # CI package cannot silently float to the mirror's current version.
        floating = subprocess.run(
            ["bash", str(self.HELPER), "definitely-not-installed"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
        assert floating.returncode == 1
        assert "no APT_PINS entry for definitely-not-installed" in floating.stderr

    def test_installed_version_must_match_its_pin(self, tmp_path: Path) -> None:
        """apt success at the wrong version is not a pinned install.

        The helper verified the pin only on its pre-install fast path:
        after apt ran it reported the requested specs without re-checking
        dpkg rows, so a payload resolving off-pin read as success.
        """
        text = _repo_text(self.HELPER)
        assert "version_matches_pin" in text
        assert "refusing to report success" in text
        bindir = tmp_path / "bin"
        bindir.mkdir()
        stub = bindir / "shellcheck"
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)
        dpkg = bindir / "dpkg-query"
        dpkg.write_text("#!/bin/sh\nprintf '0.0.0-wrong\\n'\n", encoding="utf-8")
        dpkg.chmod(0o755)
        apt = bindir / "apt-get"
        apt.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        apt.chmod(0o755)
        passthrough = bindir / "sudo"
        passthrough.write_text(
            '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -n ] && shift || break; done\nexec "$@"\n',
            encoding="utf-8",
        )
        passthrough.chmod(0o755)
        nap = bindir / "sleep"
        nap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nap.chmod(0o755)
        seq_src = shutil.which("seq")
        assert seq_src is not None
        (bindir / "seq").symlink_to(seq_src)
        result = subprocess.run(
            ["bash", str(self.HELPER), "shellcheck"],
            env={
                **os.environ,
                "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}",
            },
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        assert result.returncode == 1, result.stdout + result.stderr
        assert "differing from its pin" in result.stderr


class TestCiUvSync:
    """Every CI ``uv sync`` retries through ``tools/ci_uv_sync.sh``, with the apt helper's policy.

    GitHub's release storage now and then answers a hash-pinned wheel's release URL with a
    success status and an XML body (run 46510346097), which uv cannot tell from the wheel.
    The lock's hashes refuse wrong bytes on every attempt, so a retry is safe.
    """

    HELPER = ROOT / "tools" / "ci_uv_sync.sh"

    def _run(self, tmp_path: Path, failures: int) -> tuple[subprocess.CompletedProcess[str], Path]:
        """The helper under a fake ``uv`` that fails *failures* times, and a fake ``sleep``."""
        bindir = tmp_path / "bin"
        bindir.mkdir()
        calls = tmp_path / "calls"
        count = tmp_path / "count"
        count.write_text("0", encoding="utf-8")
        fake = bindir / "uv"
        fake.write_text(
            "#!/bin/sh\n"
            f'echo "uv $*" >> "{calls}"\n'
            f'n=$(( $(cat "{count}") + 1 )); echo "$n" > "{count}"\n'
            f'[ "$n" -gt {failures} ]\n',
            encoding="utf-8",
        )
        fake.chmod(0o755)
        nap = bindir / "sleep"
        nap.write_text(f'#!/bin/sh\necho "sleep $*" >> "{calls}"\n', encoding="utf-8")
        nap.chmod(0o755)
        env = {**os.environ, "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}"}
        result = subprocess.run(
            ["bash", str(self.HELPER), "--locked", "--all-extras"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
        return result, calls

    def test_a_failed_sync_is_retried_after_a_growing_pause(self, tmp_path: Path) -> None:
        result, calls = self._run(tmp_path, failures=2)
        assert result.returncode == 0, result.stderr
        # Success names the attempt count: bare exit 0 left a retried
        # sync reading as a clean first try.
        assert "uv sync succeeded (attempt 3/3)" in result.stderr
        pin = _python_version_text().strip()
        assert calls.read_text(encoding="utf-8").splitlines() == [
            f"uv sync --managed-python --python {pin} --locked --all-extras",
            "sleep 5",
            f"uv sync --managed-python --python {pin} --locked --all-extras",
            "sleep 10",
            f"uv sync --managed-python --python {pin} --locked --all-extras",
        ]

    def test_a_sync_failing_every_attempt_fails_the_step(self, tmp_path: Path) -> None:
        result, calls = self._run(tmp_path, failures=3)
        assert result.returncode == 1
        assert "uv sync failed after 3 attempts" in result.stderr
        assert calls.read_text(encoding="utf-8").count("uv sync") == 3

    def test_ambient_rustup_toolchain_cannot_shadow_the_pin(self, tmp_path: Path) -> None:
        """An exported RUSTUP_TOOLCHAIN must not select the sdist compiler.

        The helper must override it with the rust-toolchain.toml channel:
        an ambient older channel outranks `rustup default`, so without
        the pin the sync builds python-flirt with a different compiler
        than buildinfo records, and the installer's own pin check in
        tools/ci_install_rust.sh never runs in the sync's shell.
        """
        bindir = tmp_path / "bin"
        bindir.mkdir()
        calls = tmp_path / "calls"
        fake = bindir / "uv"
        fake.write_text(
            "#!/bin/sh\n"
            f'echo "toolchain=$RUSTUP_TOOLCHAIN auto=$RUSTUP_AUTO_INSTALL" >> "{calls}"\n',
            encoding="utf-8",
        )
        fake.chmod(0o755)
        env = {
            **os.environ,
            "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}",
            "RUSTUP_TOOLCHAIN": "1.83.0",
        }
        result = subprocess.run(
            ["bash", str(self.HELPER), "--locked"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        toolchain = _repo_text(ROOT / "rust-toolchain.toml")
        channel = re.search(r'(?m)^channel = "(\S+)"$', toolchain)
        assert channel is not None
        assert calls.read_text(encoding="utf-8").strip() == (f"toolchain={channel.group(1)} auto=0")

    def test_ambient_uv_python_git_and_c_env_cannot_reach_the_sync(self, tmp_path: Path) -> None:
        """Ambient UV_*/PYTHON*/GIT_*/C vars must not reach `uv sync`.

        CI steps invoke the helper directly, bypassing the Makefile scrub,
        so the helper owns the full cut: an exported UV_INDEX_URL or
        PYTHONPATH would change what resolves while the step records only
        the pin. UV_PROJECT_ENVIRONMENT stays (smoke-wheel sets it).
        """
        bindir = tmp_path / "bin"
        bindir.mkdir()
        calls = tmp_path / "calls"
        fake = bindir / "uv"
        fake.write_text(
            "#!/bin/sh\n"
            f'echo "index=${{UV_INDEX_URL:-unset}} python=${{UV_PYTHON:-unset}} '
            f"path=${{PYTHONPATH:-unset}} git=${{GIT_DIR:-unset}} "
            f'cflags=${{CFLAGS:-unset}} projenv=${{UV_PROJECT_ENVIRONMENT:-unset}}" >> "{calls}"\n',
            encoding="utf-8",
        )
        fake.chmod(0o755)
        env = {
            **os.environ,
            "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}",
            "UV_INDEX_URL": "https://evil.example/simple",
            "UV_PYTHON": "3.11",
            "PYTHONPATH": "/evil",
            "GIT_DIR": "/evil/.git",
            "CFLAGS": "-O0",
            "UV_PROJECT_ENVIRONMENT": ".venv-pkg",
        }
        result = subprocess.run(
            ["bash", str(self.HELPER), "--locked"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert calls.read_text(encoding="utf-8").strip() == (
            "index=unset python=unset path=unset git=unset cflags=unset projenv=.venv-pkg"
        )

    def test_every_workflow_sync_goes_through_the_helper_with_the_apt_policy(self) -> None:
        for path in (CI_YML, SYNC_YML):
            text = _repo_text(path)
            assert not re.search(r"(?m)^\s*(- )?run:.*\buv sync\b", text), path.name
            assert "bash tools/ci_uv_sync.sh --locked" in text, path.name
        helper = _repo_text(self.HELPER)
        apt = _ci_apt_install_text()
        for name in ("MAX_ATTEMPTS", "RETRY_BASE_DELAY_SECONDS"):
            value = _shell_assign_value_re(name).search(helper)
            apt_match = _shell_assign_value_re(name).search(apt)
            assert value is not None and apt_match is not None, name
            assert apt_match.group(1) == value.group(1), name

    def test_locked_syncs_name_the_dev_group(self) -> None:
        """``default-groups = []`` installs no group unless named, so every gate sync names ``dev``.

        Without it the test job's venv had no slipcover and coverage died with
        ``No module named slipcover`` on every shard.
        """
        pyproject = tomllib.loads(_repo_text(ROOT / "pyproject.toml"))
        assert pyproject["tool"]["uv"]["default-groups"] == []
        workflows = _ci_yml_text() + _sync_yml_text()
        locked = re.findall(r"(?m)^\s*(?:run: )?bash tools/ci_uv_sync\.sh (--locked.*)$", workflows)
        assert locked, "no locked uv sync step found in the workflows"
        assert [step for step in locked if "--group dev" not in step] == []
        assert "bash tools/ci_uv_sync.sh --locked --group dev " in _makefile_text()

    @pytest.mark.skipif(shutil.which("make") is None, reason="make not on PATH")
    def test_make_setup_syncs_through_the_helper(self) -> None:
        """A contributor's or a landing script's ``make setup`` meets the same failed download as CI."""
        result = subprocess.run(
            ["make", "-n", "setup"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=True,
        )
        commands = result.stdout.splitlines()
        # The setup recipe pins the reproducible env (`env -u ...`), so the
        # helper invocation is a wrapped line, not a line start.
        assert any(
            "bash tools/ci_uv_sync.sh --locked --group dev --all-extras --group similarity --group m2c"
            in line
            for line in commands
        ), commands
        assert not [line for line in commands if line.startswith("uv sync")], commands
        assert "ensure-bash" in _makefile_prereqs("setup")
        # Hooks install is skipped (not a bare failure after a successful
        # sync) outside a git work tree: a downloaded archive checkout
        # has no hooks dir, and `pre-commit install` there died with a
        # bare FatalError that read as a broken sync.
        assert any("SKIPPED-pre-commit-hooks" in line for line in commands), commands
        assert any("is-inside-work-tree" in line for line in commands), commands

    def test_no_uv_call_resolves_or_syncs_outside_the_helper(self) -> None:
        """Only the helper syncs; every `uv run` and `uv export` reads uv.lock as it is.

        A `uv run --locked` re-checks the lock on every call, revalidating each
        release-URL artifact, and in resembl one such check read GitHub's 501
        page after the job's retried sync had passed (Code Coverage run
        46577099815). A Makefile recipe, workflow line or tools/ shell script
        that runs `uv run` or `uv export` without `--frozen` (or `--no-project`,
        which reads no lock), or `uv sync` or `uv lock` directly, is a download
        no retry covers. `uv build` and `uv pip install` fetch from PyPI, not a
        release URL, and are not matched here.
        """
        # An invocation starts a line (after env assignments), a `run:` value or a
        # shell list; prose that only names a command (help text, an echo) does not.
        paths = [MAKEFILE, CI_YML, SYNC_YML]
        paths += [p for p in _tools_sh_files() if p != self.HELPER]
        offending = [
            f"{path.name}: {line.strip()}"
            for path in paths
            for line in _repo_text(path).splitlines()
            if not line.lstrip().startswith("#") and _UV_RESOLVING_RE.search(line)
        ]
        assert not offending, offending


class TestToolchainSync:
    def test_drift_gate_parses_with_a_declared_host_dependency(self) -> None:
        """``jq`` gates the drift verdict, so the job installs it before use.

        Assuming the runner image keeps shipping ``jq`` makes a nightly
        failure mode the repo cannot fix by re-running: a dropped package
        fails every run until the image is pinned differently. Same posture
        as the shellcheck install in ci.yml's pre-commit job.
        """
        sync = _sync_yml_text()
        _, _, rest = sync.partition("      - name: Install jq (drift result gate)")
        assert rest, "no jq install step in toolchain-sync.yml"
        step, _, drift = rest.partition("      - name: Check toolchain source drift\n")
        assert step, "the jq install is not its own step"
        assert "bash tools/ci_apt_install.sh jq" in step, step
        assert "jq --version" in step, step
        assert "jq -e" in drift, drift

    def test_drift_gate_allowlist_matches_the_reported_statuses(self) -> None:
        """The gate must accept exactly the statuses ``check-updates`` emits.

        A wording change in ``rebrew.toolchain_cli`` used to leave the
        ``jq`` allowlist naming an old spelling: every source then reads as
        neither current nor static and the nightly fails with a bare exit
        code. The two lists now live in the source as ``STATUS_*`` constants
        and the gate reads them from a single ``$ok`` value, so only the
        wording can drift, and this test fails when it does.
        """
        from rebrew.toolchain_cli import (
            STATUS_COMMIT_SNAPSHOT,
            STATUS_CURRENT,
            STATUS_STATIC_ASSET,
        )

        sync = _sync_yml_text()
        m = re.search(r"(?m)^          ok='(?P<list>\[[^']*\])'$", sync)
        assert m, "no ok= allowlist in the drift step"
        assert json.loads(m.group("list")) == [
            STATUS_CURRENT,
            STATUS_STATIC_ASSET,
            STATUS_COMMIT_SNAPSHOT,
        ]
        # The diagnostic must read the same list, not restate the spellings.
        drift = sync.rsplit("name: Check toolchain source drift\n", 1)[1]
        assert drift.count('--argjson ok "$ok"') == 2, drift
        assert '"static (' not in drift.split("ok='", 1)[1].split("'", 1)[1], drift
        # check-updates exits 1 on drift/failure; the gate re-checks the
        # JSON below, so the capture must not die under set -e first.
        assert "check-updates --json" in drift, drift
        assert "|| _rc=$?" in drift, drift

    def test_drift_gate_names_the_failing_sources(self) -> None:
        """A red nightly must say which source failed, not just exit 1."""
        drift = _sync_yml_text().rsplit("name: Check toolchain source drift\n", 1)[1]
        assert "sources that are neither current nor static:" in drift
        assert "select(.value as $s | $ok | index($s) | not)" in drift

    @pytest.mark.parametrize(
        ("status", "drifted", "expected"),
        [
            ("current", [], 0),
            ("static (immutable release asset)", [], 0),
            ("static (snapshot named by its commit)", [], 0),
            ("DRIFTED old -> new", ["compiler"], 1),
            ("check failed (HTTPStatusError)", [], 1),
            ("unpinned (live abc123)", [], 1),
            ("unknown", [], 1),
            ("current", ["compiler"], 1),
            (None, [], 1),
        ],
    )
    def test_drift_gate(self, status: str | None, drifted: list[str], expected: int) -> None:
        if not shutil.which("jq"):
            pytest.skip("jq is required by the Ubuntu workflow")
        drift_block = _sync_yml_text().split("name: Check toolchain source drift\n", 1)[1]
        script = textwrap.dedent(drift_block.split("run: |\n", 1)[1].split("\n      - name:", 1)[0])
        # The workflow wraps the call in `env -u PYTHONOPTIMIZE uv ...`,
        # and `env` runs an executable, not a shell function (an exported
        # function does not survive `env` either): shadow uv with a stub
        # executable on PATH so the wrapped call still hits the stub.
        import tempfile

        with tempfile.TemporaryDirectory() as scratch:
            stub_path = Path(scratch) / "uv"
            stub_path.write_text(
                "#!/bin/sh\n"
                "[ \"$*\" = 'run --frozen --offline --managed-python --python 3.15.3 rebrew toolchain check-updates --json' ] || exit 99\n"
                "printf 'source check invoked\\n' >&2\n"
                "printf '%s\\n' \"$CHECK_RESULT\"\n",
                encoding="utf-8",
            )
            stub_path.chmod(0o755)
            path_env = scratch + os.pathsep + os.environ.get("PATH", "")
            # The drift script reads .python-version for its pin; give the
            # scratch dir that file so `cat` resolves the same 3.15.3 the
            # stub expects, independent of the caller's cwd.
            Path(scratch, ".python-version").write_text("3.15.3\n", encoding="utf-8")
            result = subprocess.run(
                ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                cwd=scratch,
                env={
                    **os.environ,
                    "PATH": path_env,
                    "CHECK_RESULT": json.dumps(
                        {"toolchains": {"compiler": status} if status else {}, "drifted": drifted}
                    ),
                },
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
        assert result.returncode == expected, result.stdout + result.stderr
        assert result.stderr.count("source check invoked") == 1
        if status is not None:
            assert status in result.stdout
        # A failing verdict names the source it is about, so a red nightly
        # says which pin to look at instead of only what the exit code was.
        from rebrew.toolchain_cli import (
            STATUS_COMMIT_SNAPSHOT,
            STATUS_CURRENT,
            STATUS_STATIC_ASSET,
        )

        passing = {STATUS_CURRENT, STATUS_STATIC_ASSET, STATUS_COMMIT_SNAPSHOT}
        if expected == 1 and status is not None and status not in passing:
            assert f"  compiler: {status}" in result.stderr, result.stderr
        else:
            assert "neither current nor static" not in result.stderr, result.stderr

    def test_checkout_fetches_full_history_for_the_epoch(self) -> None:
        """The drift step stamps SOURCE_DATE_EPOCH from `git log -1`.

        actions/checkout defaults to fetch-depth 1, so HEAD's committer
        timestamp would read as the grafted shallow boundary's instead;
        the reproducible-verdict epoch then depends on checkout depth,
        not the tree. ci.yml's bump job already pins fetch-depth: 0 for
        the same reason; the nightly must carry it too.
        """
        sync = _sync_yml()
        checkout = next(step for step in sync["jobs"]["check-updates"]["steps"] if "uses" in step)
        assert checkout["with"]["fetch-depth"] == 0, checkout
        # The package job stamps SOURCE_DATE_EPOCH (`git log -1 --pretty=%ct`
        # at its build steps) and records git reads in buildinfo; a
        # depth-1 checkout would stamp the attested artifacts with the
        # grafted boundary time, so the signed dist/ would not rebuild
        # byte-identically from a full clone of the same commit.
        package = next(
            step
            for step in _ci_yml()["jobs"]["package"]["steps"]
            if "uses" in step and "checkout" in str(step.get("uses", ""))
        )
        assert package["with"]["fetch-depth"] == 0, package
        # Lint and platforms jobs: their C-gate / platform-test steps stamp
        # SOURCE_DATE_EPOCH the same way (ci_uv_sync.sh derives it from
        # `git log -1` too); a depth-1 checkout there stamps the grafted
        # boundary instead of HEAD's, under the shared uv cache.
        # Sweep every ci.yml job instead of naming one by one: the
        # pre-commit and cli-contract jobs also sync through
        # ci_uv_sync.sh, so a newly added job that forgets fetch-depth
        # would stamp its sdist objects with the shallow boundary
        # under the same cache keys with nothing naming the skip.
        for job_name, job in _ci_yml()["jobs"].items():
            for job_checkout in job["steps"]:
                if "uses" in job_checkout and "checkout" in str(job_checkout.get("uses", "")):
                    assert job_checkout["with"]["fetch-depth"] == 0, (
                        job_name,
                        job_checkout,
                    )

    def test_ci_uv_sync_epoch_falls_back_to_the_tree_stamp(self) -> None:
        """Every epoch resolver falls back to fixed 0, never an mtime.

        The Makefile, ci_uv_sync.sh and ci.yml's four inline resolvers
        all derived `git log` -> `stat pyproject.toml` -> 0. The stat
        leg made a .git-less plain copy stamp its copy time, so
        identical source bytes normalized differently per extraction
        (the Makefile comment's stated ceiling). All resolvers now
        stop at fixed 0; `build-repro`'s git-archive still stamps
        from the real commit because that tree carries .git.
        """
        text = _ci_uv_sync_text()
        assert "stat -c %Y pyproject.toml" not in text
        assert "stat -f %m pyproject.toml" not in text
        assert "git log -1 --pretty=%ct 2>/dev/null || echo 0" in text
        assert "stat -c %Y pyproject.toml" not in _makefile_text()
        ci = _ci_yml_text()
        assert ci.count("stat -c %Y pyproject.toml") == 0
        assert "stat -f %m pyproject.toml" not in ci
        assert ci.count("git log -1 --pretty=%ct 2>/dev/null || echo 0") == 4


class TestContributorToolPins:
    """Contributor-facing tool instructions must use the locked toolchain."""

    def test_agents_ty_invocation_uses_the_lock(self) -> None:
        """`uvx ty` floats to the latest release; the lock is the pin.

        AGENTS.md told contributors to run a bare `uvx ty check`, which
        resolves whatever ty upstream currently publishes and bypasses
        uv.lock entirely (the Makefile/CI gates all run the dev-group
        ty). The documented invocation must go through the frozen
        locked environment instead.
        """
        agents = _repo_text(ROOT / "AGENTS.md")
        assert "uvx ty" not in agents
        # Omitting `--group dev` leaves `ty` uninstalled on a fresh venv
        # (`Failed to spawn: ty`); the line must spell the dev group and
        # the managed-python pin like every Makefile gate. The pin is
        # spelled literally (3.15.3) in AGENTS.md (commit dd561b418) and
        # cross-checked against `.python-version` below, so a patch bump
        # cannot drift the documented invocation from the lock.
        assert (
            "uv run --frozen --managed-python --python 3.15.3 "
            "--no-default-groups --group dev ty check"
        ) in agents
        assert _python_version_text().strip() == "3.15.3"

    def test_executable_python_tools_pin_the_interpreter(self) -> None:
        """Executable tools/*.py must not float to the host python3.

        ``tools/sync_decomp_flags.py`` is mode 100755 with a shebang, so
        direct execution took whatever ``python3`` the host has (3.12
        here: ``SyntaxError`` on ``lazy from``) instead of the pinned
        3.15.3 every Makefile gate uses. The shebang must route through
        the same locked uv invocation the docstring spells, and no other
        executable tool may carry a bare ``env python3`` shebang.
        """
        pinned = "#!/usr/bin/env -S uv run --frozen --managed-python --python 3.15.3 python"
        sync = ROOT / "tools" / "sync_decomp_flags.py"
        assert _repo_text(sync).splitlines()[0] == pinned
        assert sync.stat().st_mode & 0o111, sync
        tools = sorted((ROOT / "tools").glob("*.py"))
        # Non-vacuity: a moved tools/ tree left the glob empty and no
        # executable tool's shebang was checked.
        assert tools, "no tools/*.py found; the tree moved"
        for tool in tools:
            if tool.stat().st_mode & 0o111:
                first = _repo_text(tool).splitlines()[0]
                assert first.startswith("#!/usr/bin/env -S uv run --frozen"), (tool, first)


class TestRequireExtras:
    """tools/require_extras.py — the `ensure-extras` preflight behind `make types`.

    Without the extras, ty's failure is a wall of phantom import errors with
    no cause; this names the missing group and the command that installs it.
    """

    @pytest.mark.parametrize("relative", [False, True])
    def test_selected_environment_is_rooted_at_the_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: bool
    ) -> None:
        project = tmp_path / "project"
        environment = project / "selected env"
        environment.mkdir(parents=True)
        monkeypatch.setattr(require_extras, "__file__", str(project / "tools/require_extras.py"))
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv(
            "UV_PROJECT_ENVIRONMENT", environment.name if relative else str(environment)
        )
        monkeypatch.setattr(require_extras, "_satisfied", lambda modules: True)
        assert require_extras._venv_dir() == environment
        assert require_extras.main() == 0

    @pytest.mark.parametrize("soft", [False, True])
    def test_selected_environment_still_requires_extras(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        soft: bool,
    ) -> None:
        monkeypatch.setenv("UV_PROJECT_ENVIRONMENT", str(tmp_path))
        monkeypatch.setattr(require_extras, "_satisfied", lambda modules: False)
        assert require_extras.main(["--soft"] if soft else []) == (0 if soft else 1)
        output = capsys.readouterr().out
        # A soft (focused-run) miss exits 0 with tests skipped: name it
        # SKIPPED-extras so a log grep finds the skip, not a bare WARNING.
        assert ("SKIPPED-extras:" in output) == soft, output
        assert "'prove' extra" in output
        assert str(tmp_path) in output

    @pytest.mark.parametrize("target", ["ensure-extras", "ensure-test-extras", "warn-test-extras"])
    @pytest.mark.parametrize("selection", ["absolute", "relative", "missing", "default"])
    def test_makefile_uses_only_an_existing_selected_environment(
        self, tmp_path: Path, target: str, selection: str
    ) -> None:
        (tmp_path / "tools").mkdir()
        (tmp_path / "src").mkdir()
        shutil.copyfile(ROOT / ".python-version", tmp_path / ".python-version")
        shutil.copyfile(MAKEFILE, tmp_path / "Makefile")
        shutil.copyfile(ROOT / "tools/require_extras.py", tmp_path / "tools/require_extras.py")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        uv = bin_dir / "uv"
        # Record only the `uv run` probe: ensure-uv now also probes
        # `uv --version` (broken-launcher check), which must not read as
        # the extras run and must not overwrite/stand in for it.
        uv.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "run" ]; then printf "%s\\n" "$*" > "$PREFLIGHT_UV_CALL"; fi\n'
            "exit 0\n"
        )
        uv.chmod(0o755)
        python3 = bin_dir / "python3"
        python3.write_text('#!/bin/sh\nprintf "%s\\n" "$*" > "$PREFLIGHT_PYTHON3_CALL"\nexit 1\n')
        python3.chmod(0o755)
        calls = tmp_path / "uv-call"
        python3_calls = tmp_path / "python3-call"
        environment = tmp_path / "selected env"
        env = {
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "PREFLIGHT_UV_CALL": str(calls),
            "PREFLIGHT_PYTHON3_CALL": str(python3_calls),
        }
        env.pop("UV_PROJECT_ENVIRONMENT", None)
        if selection != "default":
            env["UV_PROJECT_ENVIRONMENT"] = (
                environment.name if selection == "relative" else str(environment)
            )
        if selection in {"absolute", "relative"}:
            environment.mkdir()
        elif selection == "missing":
            # A local environment must not override an explicitly missing selection.
            (tmp_path / ".venv").mkdir()
        result = subprocess.run(
            ["make", "--no-print-directory", target],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if selection in {"absolute", "relative"}:
            assert result.returncode == 0, result.stdout + result.stderr
            arguments = calls.read_text()
            assert arguments.startswith(
                "run --frozen --managed-python --python 3.15.3 --no-sync "
                "python tools/require_extras.py "
            )
            assert not python3_calls.exists()
            assert not (tmp_path / ".venv").exists()
        else:
            level = "SKIPPED-extras" if target == "warn-test-extras" else "ERROR"
            # make exits 2 when a recipe exits 1. warn-test-extras exits 0.
            assert result.returncode == (0 if target == "warn-test-extras" else 2), (
                result.stdout + result.stderr
            )
            assert f"{level}: no " in result.stdout
            assert "so the 'prove' and 'binsync'" in result.stdout
            assert "extras, 'similarity' and 'm2c' groups cannot be checked." in result.stdout
            assert (
                "uv sync --locked --group dev --all-extras --group similarity --group m2c"
                in result.stdout
            )
            assert "python3" not in result.stdout
            assert not calls.exists()
            assert not python3_calls.exists()
            assert not environment.exists()
            assert (tmp_path / ".venv").exists() == (selection == "missing")

    def test_missing_group_is_named_with_its_fix(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(require_extras, "_venv_dir", lambda: tmp_path)
        monkeypatch.setattr(require_extras, "_satisfied", lambda modules: False)
        assert require_extras.main([str(tmp_path / "resembl")]) == 1
        out = capsys.readouterr().out
        assert "'prove' extra" in out
        assert "uv sync --locked --group dev --all-extras" in out

    def test_absent_venv_is_reported_without_probing_the_interpreter(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A direct run still refuses a missing selected environment without
        # probing modules. The Makefile does not invoke this file, or python3,
        # for that case.
        monkeypatch.setattr(require_extras, "_venv_dir", lambda: tmp_path / "absent")
        monkeypatch.setattr(require_extras, "_satisfied", lambda modules: True)
        assert require_extras.main() == 1
        out = capsys.readouterr().out
        assert "does not exist" in out
        assert "uv sync --locked --group dev --all-extras" in out

    def test_similarity_failure_names_the_sibling_checkout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # angr with bundled Claripy resolves, the similarity group does not: the message
        # has to point at the sibling path dependency, which is the fix half
        # the prove extra's message does not mention.
        monkeypatch.setattr(require_extras, "_venv_dir", lambda: tmp_path)
        monkeypatch.setattr(
            require_extras, "_satisfied", lambda modules: "rapidfuzz" not in modules
        )
        sibling = tmp_path / "resembl"
        assert require_extras.main([str(sibling)]) == 1
        assert str(sibling) in capsys.readouterr().out

    def test_satisfied_groups_pass(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(require_extras, "_venv_dir", lambda: tmp_path)
        monkeypatch.setattr(require_extras, "_satisfied", lambda modules: True)
        assert require_extras.main() == 0
        assert capsys.readouterr().out == ""

    def test_bundled_claripy_needs_no_standalone_distribution(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(require_extras, "_venv_dir", lambda: tmp_path)
        probed: list[str] = []

        def find_spec(name: str) -> object | None:
            probed.append(name)
            return object() if name in {"angr", "declib", "rapidfuzz", "resembl", "m2c"} else None

        monkeypatch.setattr("importlib.util.find_spec", find_spec)
        assert require_extras.main() == 0
        assert probed == [
            "angr",
            "declib",
            "rapidfuzz",
            "resembl",
        ]  # default context is ty: m2c is not probed there

    def test_binsync_group_is_named_when_its_the_only_gap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A venv with prove + similarity but no declib used to pass this
        # probe, so the declib-gated binsync files collected zero tests
        # and `make test` stayed green on a suite CI does not run.
        monkeypatch.setattr(require_extras, "_venv_dir", lambda: tmp_path)
        monkeypatch.setattr(require_extras, "_satisfied", lambda modules: "declib" not in modules)
        assert require_extras.main([str(tmp_path / "resembl"), "--context=test"]) == 1
        out = capsys.readouterr().out
        assert "'binsync' extra (declib)" in out
        assert "binsync tests skip" in out

    def test_m2c_group_is_named_when_its_the_only_test_gap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # CI's test job syncs --group m2c; without it test_m2c_end_to_end
        # skips locally while `make test` stays green. ty permits its
        # absence (dynamic find_spec), so the probe gates it only for test.
        monkeypatch.setattr(require_extras, "_venv_dir", lambda: tmp_path)
        monkeypatch.setattr(require_extras, "_satisfied", lambda modules: "m2c" not in modules)
        assert require_extras.main([str(tmp_path / "resembl"), "--context=ty"]) == 0
        capsys.readouterr()
        assert require_extras.main([str(tmp_path / "resembl"), "--context=test"]) == 1
        out = capsys.readouterr().out
        assert "'m2c' group" in out
        assert "--group m2c" in out

    def test_probe_resolves_without_importing(self) -> None:
        """find_spec, not import: ty only needs the package to resolve, and
        importing angr costs seconds on every `make types`."""
        assert require_extras._satisfied(("json", "os", "re"))
        assert not require_extras._satisfied(("rebrew_no_such_module",))

    def test_makefile_probe_does_not_build_the_venv_it_reports_on(self) -> None:
        """`uv run` creates .venv, and `make doctor` is documented read-only.

        A missing selected environment is a refusal or warning and is not
        probed: no python3, and no uv run that would create .venv.
        """
        text = _makefile_text()
        block = text.split("ensure-extras: ensure-uv", 1)[1].split(
            "\n# Whole-environment preflight", 1
        )[0]
        assert block.count('if [ -d "$${UV_PROJECT_ENVIRONMENT:-.venv}" ]') == 3, block
        assert (
            block.count(
                "uv run --frozen --managed-python --python $(PYTHON_PIN) --no-sync "
                "python tools/require_extras.py"
            )
            == 3
        )
        # Scrub drops ambient UV_NO_CACHE, then the recipe sets it: a host
        # whose ~/.cache/uv is not writable otherwise fails the soft warn
        # with "Could not acquire lock" instead of naming missing extras.
        assert block.count("UV_NO_CACHE=1 SOURCE_DATE_EPOCH=") == 3, block
        assert "python3 tools/require_extras.py" not in block, block
        assert "command -v python3" not in block, block
        assert (
            block.count("ERROR: no $${UV_PROJECT_ENVIRONMENT:-.venv}, so the 'prove' and 'binsync'")
            == 2
        )
        assert (
            "SKIPPED-extras: no $${UV_PROJECT_ENVIRONMENT:-.venv}, so the 'prove' and 'binsync'"
            in block
        )
        assert block.count("extras, 'similarity' and 'm2c' groups cannot be checked.") == 3
        assert (
            block.count("uv sync --locked --group dev --all-extras --group similarity --group m2c")
            == 3
        )
        assert block.count("exit 1") == 2

    def test_edit_loop_uv_runs_set_no_cache_after_scrub(self) -> None:
        """Day-to-day frozen runs must not depend on a writable ~/.cache/uv.

        Recipes scrub ambient ``UV_CACHE_DIR`` (an empty export breaks
        ``uv build``). Without a deliberate ``UV_NO_CACHE=1`` after that
        scrub, frozen ``uv run`` / ``uv audit`` targets fail with uv's
        lock error on hosts that cannot write the default cache.
        ``make setup`` / ``make build`` keep the default cache on purpose.
        """
        text = _makefile_text()
        test_one = text.split("\ntest-one:", 1)[1].split("\ntest-failed:", 1)[0]
        test_failed = text.split("\ntest-failed:", 1)[1].split("\ncoverage:", 1)[0]
        lint_block = text.split("\nlint: format-check warn-resembl ensure-uv\n", 1)[1].split(
            "\n# Dashboard-JS gate", 1
        )[0]
        assert "UV_NO_CACHE=1 SOURCE_DATE_EPOCH=" in test_one
        assert "UV_NO_CACHE=1 SOURCE_DATE_EPOCH=" in test_failed
        assert lint_block.count("UV_NO_CACHE=1 SOURCE_DATE_EPOCH=") == 4, lint_block
        keep_cache = {
            "setup",
            "add-dep",
            "build",
            "sbom",
            "smoke-wheel",
            "sdist-check",
            "build-repro",
            "verify-dist",
            "release-check",
        }
        missing: list[str] = []
        for match in re.finditer(
            r"(?m)^([a-zA-Z0-9_.-]+):([^\n]*\n)((?:\t.*\n)*)",
            text,
        ):
            name, body = match.group(1), match.group(3)
            if name in keep_cache:
                continue
            if "-u UV_CACHE_DIR" not in body:
                continue
            if "uv run" not in body and "uv audit" not in body:
                continue
            if "UV_NO_CACHE=1 SOURCE_DATE_EPOCH=" not in body:
                missing.append(name)
        assert not missing, (
            "day-to-day frozen runs must set UV_NO_CACHE=1 after scrubbing "
            f"UV_CACHE_DIR; missing in: {missing}"
        )


class TestBenchBuildModeGate:
    """Timing/profile figures for shipped code never come from ``python -O``.

    The bench runners already refuse ``-O`` for their own JSON (asserts
    stripped, figures cannot stand in for the shipped standard
    interpreter). That refusal is per-runner: a Makefile/CI/docs command
    that wraps a bench runner, ``perf``, ``hyperfine`` or ``cProfile``
    around shipped code under ``-O``/``PYTHONOPTIMIZE=1`` would still
    record figures a gate or record reads, in the wrong mode, with no
    sign. This gate fails any such command in build files, workflows and
    scripts, apart from a short named list of unoptimized uses.
    Coverage figures count too: ``tools/coverage_shards.py`` refuses
    ``-O`` for its shard timings and coverage, and a bare
    ``python -O -m slipcover ... -m pytest`` (the pyproject comment's
    one-off spelling) has no runner refusal in between, so its
    percentages would read as shipped-mode coverage with asserts
    stripped. Slipcover/coverage spellings fail closed here as well.
    """

    # Commands that take a speed-dependent figure, and the optimized-mode
    # spellings that would silently change the measured code. Standard
    # (non-optimized) is the shipped mode here: every Makefile recipe pins
    # it by unsetting PYTHONOPTIMIZE, so -O is the mixing direction.
    _FIGURE = re.compile(
        r"(bench_\w+\b|perf\s+(?:stat|record)\b|hyperfine\b|cProfile\b"
        # A shell-``time``/``perf``/``hyperfine`` figure over the shipped
        # C helper names no Python token: ``time cc -O0 …unshare_runner.c``
        # (or ``make c-unoptimized-check`` / ``make c-fast``) read as
        # shipped-mode compile cost would stand in for the ``-O2``+fortify
        # build in ``compiler/unshare.py`` / ``c-optimized-check``. Count
        # the helper source and its unoptimized gate/edit-loop targets as
        # figure tokens; the ``-O[01]`` scan below then fails them closed.
        # ``c-fast`` is the -O0 edit loop: timing it is the same wrong-mode
        # figure as timing ``c-unoptimized-check``.
        r"|unshare_runner\b|(?:c-unoptimized-check|c-sanitizer-check|c-fast)\b"
        # ``coverage run`` (the ``coverage`` package's canonical
        # spelling, bare binary or ``-m coverage run``) takes the same
        # figure slipcover does, with no runner refusal between recipe
        # and number; anchored to ``run`` so prose about a coverage run
        # ... stays clean unless optimized mode selects it.
        # ``c_compile_cost`` times the shipped ``-O2``/``-O0`` object
        # compiles against ``tools/c-compile-baseline`` and blocks
        # >25% growth; its own entry refuses ``-O``, but a prescribed
        # ``python -O tools/c_compile_cost.py`` recipe (like the bench
        # runners', which also refuse at runtime) still records the
        # wrong intent, so the token fails closed here too. The
        # hyphenated ``make c-compile-cost`` target stays out: its
        # recipe scrubs ``PYTHONOPTIMIZE`` and compiles at shipped
        # ``-O2``, so timing it is a shipped-mode figure.
        r"|slipcover\b|coverage_shards\b|c_compile_cost\b|(?:-m\s+coverage\s+run\b|\bcoverage\s+run\b)"
        # Any ``bench_*.py`` runner, not only the three names on disk
        # when the gate was written: a new runner spelling slipped the
        # closed list whole. ``py-spy``/``py_spy`` and the other
        # sampling profilers (``memray``, ``scalene``,
        # ``line_profiler``) take the same speed figure with no runner
        # refusal in between, and ``pytest --benchmark-only`` is a
        # bench figure command, not a plain test run.
        r"|\bpy[-_]spy\b|\bmemray\b|\bscalene\b|\bline_profiler\b|\bpyinstrument\b|\bviztracer\b|\bvalgrind\b|\baustin\b|\bsamply\b|--benchmark(?:-only)?\b"
        # Any ``timeit`` figure command, not only ``python -m timeit``:
        # ``python -O -m timeit``, a path/versioned interpreter, and a
        # ``uv run`` prefix all timed shipped code under -O while the
        # old ``python -m timeit``-only shape never matched them.
        r"|\btimeit\b"
        # The stdlib ``profile`` tracer (``python -m profile``): same
        # timing figure as ``cProfile`` with no runner refusal in
        # between, so an optimized spelling timed shipped code while
        # matching no closed name. Anchored to the invocation, never
        # the bare word (docs prose names profilers without running
        # one).
        r"|-m\s+profile\b|\bprofile\s+-s\s+\S+\b)"
    )
    # Literal hint for ``_FIGURE``: every alternative above contains one
    # of these substrings, so a line matching no hint cannot be a figure.
    _FIGURE_HINT_RE = re.compile(
        r"bench_|perf|hyperfine|cProfile|unshare_runner|c-unoptimized-check"
        r"|c-sanitizer-check|c-fast|slipcover|coverage|c_compile_cost"
        r"|py-spy|py_spy|memray|scalene|line_profiler|pyinstrument"
        r"|viztracer|valgrind|austin|samply|--benchmark|timeit|profile"
    )
    # Wrong-mode C compile spellings for a figure: the shipped helper
    # builds at ``-O2`` (``compiler/unshare.py``, ``c-optimized-check``),
    # so a timed ``cc -O0``, ``cc`` with no ``-O`` (defaults to ``-O0``),
    # ``-Os``, ``-O3``/``-Ofast``/``-Og``, or a ``-O1`` sanitizer compile
    # carrying a compile-cost figure is not the shipped mode. Only a
    # figure-token line counts (see ``_FIGURE``): plain
    # ``c-unoptimized-check`` gate recipes and prose naming the modes
    # stay clean. A later ``-O`` token on the same command wins
    # (compiler flags apply left to right), so the scan takes the last
    # ``-O`` token (after ``cc``/``gcc``/``clang`` or ``$(CC)``): it
    # must be exactly ``-O2``: a trailing ``-O0``/``-O3``/``-Ofast``
    # after an ``-O2``, or a bare ``-O`` (``-O1``), is wrong-mode even
    # though an earlier ``-O2`` stands on the line.
    _C_ANY_MODE = re.compile(r"(?:^|[\s'\"])-O(?:0|1|2|3|s|z|fast|g)?(?=[\s'\"]|$)")
    _C_SHIPPED_MODE = re.compile(r"(?:^|[\s'\"])-O2(?=[\s'\"]|$)")
    # Instrumentation/debug-info spellings beyond ``-O`` that change
    # the built code: sanitizers, coverage/profiling flags, LTO, and
    # ``-g*`` debug-info emission (gcc/clang ``-g``, ``-g3``,
    # ``-ggdb``, ``-gsplit-dwarf``; ``-g0``/``-g1`` also cost time the
    # shipped ``-O2`` + ``-s`` helper never pays). The anchor keeps
    # output paths such as ``-o foo.g.o`` clean.
    _C_INSTRUMENTED = re.compile(
        r"-fsanitize(?:=|\s|$)|--coverage\b|-fprofile\b|-ftest-coverage\b|-fcoverage-mapping\b|-flto(?:=|\s|$)|-finstrument-functions\b|(?:^|[\s\"'])-pg(?=[\s\"']|$)|(?:^|[\s\"'])-g[A-Za-z0-9-]*(?=[\s'\"]|$)"
    )
    # A command taking a figure: shell ``time``, ``perf``, ``hyperfine``,
    # the compiler's own ``-ftime-*`` report, or a ``timeout``/``nice``/
    # ``taskset`` wrapper ahead of a unix-cc driver (``timeout 60 cc -O0
    # foo.c`` prices that compile the way ``time cc …`` does, but named no
    # ``time``/``perf``/``hyperfine`` token and read clean). The wrapper
    # arm requires the driver within four tokens, so prose naming the
    # wrappers and untimed ``sudo cc`` stay clean; classification below
    # (last ``-O`` token, hardening set) still decides shipped vs wrong.
    # Shared by the unix-C scan below and the MSVC/CMake timed-compile scan.
    _TIMED = re.compile(
        # ``sh -c 'time cc …'`` runs the timed command inside a nested
        # shell: a quote before the keyword opens that nested command.
        # GNU time by path (``/bin/time``) is the same wrapper: only
        # ``/usr/bin/time`` matched before, so ``/bin/time cc -O0``
        # timed a wrong-mode compile clean.
        r"(?:^|[\s`;(]|command\s+|['\"])(?:\\?time(?:\s+-p)?\s+|(?:\S*/)?time(?:\s+-p)?\s+)"
        r"|\bperf\s+(?:stat|record|bench|trace|kmem|sched|lock)\b|\bhyperfine\b|-ftime-(?:report|trace)"
        r"|\b(?:timeout|nice|taskset)\b(?:\s+\S+){0,4}?\s+(?:cc|gcc|clang|icx|icpx|emcc|tcc|g\+\+)(?:\+\+)?(?:-\d+)?\b"
        # Generic wrong-mode build spellings: a timed wrapper ahead
        # of bazel ``-c dbg``/``fastbuild``, xcodebuild ``Debug``,
        # dotnet ``-c Debug``, zig ``-Doptimize=Debug`` or swift
        # ``build -c debug`` names its own mode, so it is a figure
        # even though no C/Python/cargo token stands on the line.
        r"|\b(?:bazel|buck2?)\b[^|;&]*?(?:-c\s+(?:dbg|fastbuild)\b|compilation_mode[= ]+(?:dbg|fastbuild)\b)"
        r"|\bxcodebuild\b[^|;&]*?(?:-configuration\s+[\"']?Debug\b|CONFIGURATION\s*=\s*[\"']?Debug\b)"
        r"|\bdotnet\b[^|;&]*?(?:-c\s+Debug\b|--configuration\s+Debug\b)"
        r"|\bzig\s+build\b[^|;&]*?-Doptimize\s*=\s*(?:Debug|ReleaseSafe)\b"
        r"|\bswift\s+build\b(?![^|;&]*(?:-c|--configuration)(?:=|\s+)[\"']?release\b)"
        # Same wrapper bridge for bare-default build/test drivers: a
        # ``timeout``/``nice``/``taskset`` ahead of ``cargo build``
        # prices that build the way ``time cargo build`` does.
        r"|\b(?:timeout|nice|taskset)\b(?:\s+\S+){0,4}?\s+(?:cargo|go|swift|gradle|mvn|zig|dotnet|xcodebuild|bazel|bazelisk|buck2?|(?:\S*/)?gradlew|(?:\S*/)?mvnw)\b"
        # Same wrapper bridge for the configure-time generators and
        # test runners: ``timeout 60 ninja`` / ``nice ctest`` price
        # the planted tree the way ``time ninja`` does, so the
        # posture branches above must see them as timed too.
        r"|\b(?:timeout|nice|taskset)\b(?:\s+\S+){0,4}?\s+(?:ninja|samu|nmake|jom|meson|ctest|make|msbuild|cmake)\b"
    )
    _EXPORT_PYOPT = re.compile(
        r"\bexport\b[^|;&]*?\bPYTHONOPTIMIZE\s*="
        r"|\b(?:declare|typeset)\b[^|;&]*?\s-[A-Za-z]*x[A-Za-z]*\b[^|;&]*?\bPYTHONOPTIMIZE\s*="
    )
    _UNSET_PYOPT = re.compile(r"\bunset\s+PYTHONOPTIMIZE\b")
    # Generic timed build figures beyond the C/Python tokens: a
    # ``cargo bench`` prices its profile the way ``cmake --config``
    # prices a MSVC build, so only the shipped ``release`` profile
    # (its default) reads as shipped mode; ``--profile dev``/``test``
    # (or a dev ``CARGO_PROFILE_DEV_*`` env value priced through
    # ``cargo bench``) is a wrong-mode figure. ``swift test`` builds
    # debug by default (``-c release`` is its shipped spelling).
    # Cargo: ``cargo bench`` builds the bench profile by default
    # (inherits release: shipped), ``cargo test`` builds the dev
    # profile by default, so a bare timed ``cargo test`` prices the
    # unoptimized dev build as shipped cost. ``--release``/
    # ``--profile release`` is the shipped spelling for test.
    # ``--profile bench``/``test`` inherit release too, so they are
    # shipped spellings (``_CARGO_FIGURE`` fails only a non-release,
    # non-bench/test profile name). Env-carried profile pins are
    # handled in ``_offenders`` (tracked like ``CFLAGS``): a DEV pin,
    # a release/bench/test pin that re-prices shipped (opt-level
    # below 3, debug on, overflow/debug-assertions on, LTO on), or
    # RUSTFLAGS carrying a sub-shipped
    # opt-level/debug-assertions/overflow-checks/LTO fails a timed
    # cargo figure closed. A bench/test pin only reprices the figure
    # whose selected profile it names (``CARGO_PROFILE_BENCH_*`` for
    # ``cargo bench``, ``CARGO_PROFILE_TEST_*`` for ``cargo test
    # --profile test``; a ``RELEASE`` pin reprices all three by
    # inheritance); a pin for another profile stays inert. ``swift
    # test`` builds debug by default;
    # ``-c release``/``--configuration release`` shipped.
    _CARGO_FIGURE = re.compile(
        r"(?:\bcargo\s+(?:bench|test)\b[^|;&'\"]*--profile(?:=|\s+)[\"']?(?![Rr]elease\b|[Bb]ench\b|[Tt]est\b)[A-Za-z0-9_-]+"
        r"|\bcargo\s+bench\b[^|;&]*\bCARGO_PROFILE_DEV_\w+\s*="
        r"|\bCARGO_PROFILE_DEV_\w+\s*=[^|;&]*\bcargo\s+(?:bench|test)\b"
        r"|\bswift\s+test\b(?![^|;&]*(?:-c|--configuration)(?:=|\s+)[\"']?release\b))"
    )
    # Generic timed wrong-mode spellings naming their own mode (bazel
    # ``-c dbg``/``fastbuild``, xcodebuild ``Debug``, dotnet ``-c Debug``,
    # zig ``-Doptimize=Debug``/``ReleaseSafe``, swift ``build -c debug``):
    # ``swift test`` already fails via ``_CARGO_FIGURE``; these timed
    # builds named no C/Python/cargo figure token and read clean.
    # Bare-default forms join it: a timed ``cargo build`` builds the
    # dev profile (``opt-level=0``, debug assertions on), a timed
    # ``go test -race``/``go build -gcflags=-N`` builds the slowest
    # instrumented form, a timed ``gradlew``/``gradle``/``mvn test``
    # builds the debug configuration, and a bare timed ``zig build``
    # / ``dotnet test|build`` / ``xcodebuild`` / ``bazel|buck2 build``
    # all build their Debug/fastbuild defaults -- each priced shipped
    # compile/test cost in the unoptimized mode while naming no
    # figure token the gate classified (``cargo test``/``swift test``
    # bare defaults already failed via ``_CARGO_FIGURE``; ``cargo
    # build`` and the rest read clean). Shipped spellings
    # (``--release``/``--profile release|bench|test``, ``-c opt``/
    # ``Release``, ``-Doptimize=ReleaseFast``, ``--configuration
    # release``, uninstrumented ``go test``/``go build``) stay clean.
    # Generators inheriting a configure-time mode (``meson test``,
    # ``ninja test``, ``ctest``, bare ``cmake --build``) stay
    # unclassified here like the bare cmake form.
    _GENERIC_WRONG_MODE = re.compile(
        r"\b(?:bazel|bazelisk|buck2?)\b[^|;&]*?(?:-c\s+(?:dbg|fastbuild)\b|compilation_mode[= ]+(?:dbg|fastbuild)\b)"
        r"|\bxcodebuild\b[^|;&]*?(?:-configuration\s+[\"\']?Debug\b|CONFIGURATION\s*=\s*[\"\']?Debug\b)"
        r"|\bdotnet\b[^|;&]*?(?:-c\s+Debug\b|--configuration\s+Debug\b)"
        r"|\bzig\s+build\b[^|;&]*?-Doptimize\s*=\s*(?:Debug|ReleaseSafe)\b"
        r"|\bswift\s+build\b(?![^|;&]*(?:-c|--configuration)(?:=|\s+)[\"\']?release\b)"
        r"|\bcargo\s+build\b(?![^|;&]*(?:--release\b|--profile(?:=|\s+)[\"\']?(?:[Rr]elease|[Bb]ench|[Tt]est)\b))"
        r"|\bcargo\s+test\b(?![^|;&]*(?:--release\b|--profile(?:=|\s+)[\"\']?(?:[Rr]elease|[Bb]ench|[Tt]est)\b))"
        r"|\bswift\s+test\b(?![^|;&]*(?:-c|--configuration)(?:=|\s+)[\"\']?release\b)"
        r"|\bbuck2?\s+test\b"
        r"|\bgo\s+(?:test|build)\b[^|;&]*?(?:-race\b|-gcflags=(?:\"|'|`)?[^\s\"']*-N\b)"
        r"|\bGOFLAGS\s*=\s*(?:\"|'|`)?[^\s\"'`;|&]*-(?:race)\b[^|;&]*?\bgo\s+(?:test|build)\b"
        r"|\bgo\s+(?:test|build)\b[^|;&]*?\bGOFLAGS\s*=\s*(?:\"|'|`)?[^\s\"'`;|&]*-(?:race)\b"
        r"|\b(?:gradle|mvn)(?:\.exe)?\b"
        r"|\bgradlew\b|\bmvnw\b"
        r"|\bzig\s+build\b(?![^|;&]*?-Doptimize\s*=\s*(?:ReleaseFast|ReleaseSmall|ReleaseSafe)\b)"
        r"|\bdotnet\s+(?:test|build)\b(?![^|;&]*(?:-c\s+(?:Release|opt)\b|--configuration\s+(?:Release|opt)\b))"
        r"|\bxcodebuild\b(?![^|;&]*(?:-configuration\s+[\"\']?(?:Release|opt)\b|CONFIGURATION\s*=\s*[\"\']?(?:Release|opt)\b))"
        r"|\b(?:bazel|bazelisk|buck2?)\s+build\b(?![^|;&]*?(?:-c\s+opt\b|compilation_mode[= ]+opt\b|--compilation_mode=opt\b))"
    )
    # ``--profile <name>`` selection on a cargo figure command, for
    # deciding which ``CARGO_PROFILE_<PROFILE>_*`` env pins reprice it:
    # ``cargo bench`` defaults to the bench profile, ``cargo test``
    # to dev; ``--release`` selects release for either.
    _CARGO_PROFILE_SELECT = re.compile(
        r"\bcargo\s+(bench|test)\b[^|;&]*?(?:--profile(?:=|\s+)[\"']?([A-Za-z0-9_-]+)|--release\b)"
    )
    _CARGO_PROFILE_ENV = re.compile(
        r"\bCARGO_PROFILE_(DEV|RELEASE|TEST|BENCH)_([A-Z_]+)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s;&|]*)",
        re.IGNORECASE,
    )
    _CARGO_TEST = re.compile(r"\bcargo\s+test\b[^|;&]*")
    _CARGO_FIGURE_CMD = re.compile(r"\bcargo\s+(?:bench|test)\b")
    _RUSTFLAGS_BAD = re.compile(
        r"(?:-C\s*opt-level\s*=\s*(?![3sSzZ]\b)[0-2]\b"
        r"|-C\s*debug-assertions\s*=\s*(?:yes|on|true)\b"
        r"|-C\s*overflow-checks\s*=\s*(?:yes|on|true)\b"
        r"|-C\s*lto\s*=\s*(?:yes|on|true|fat|thin)\b)"
    )
    _RUSTFLAGS_BAD_ENCODED = re.compile(
        r"(?:opt-level\s*=\s*(?![3sSzZ]\b)[0-2]\b"
        r"|debug-assertions\s*=\s*(?:yes|on|true)\b"
        r"|overflow-checks\s*=\s*(?:yes|on|true)\b"
        r"|lto\s*=\s*(?:yes|on|true|fat|thin)\b)"
    )
    _RUSTFLAGS_ASSIGN = re.compile(
        r"\b(RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s;&|]*)"
    )
    _CARGO_BARE_ASSIGN = re.compile(
        r"^(?:export\s+)?(?:CARGO_PROFILE_[A-Z_]+|RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS)\s*="
    )
    _SET_ALLEXPORT = _SET_ALLEXPORT_RE
    _SET_NOALLEXPORT = _SET_NOALLEXPORT_RE
    _CL_DRIVER = re.compile(r"(?:\bcl(?:\.exe)?\b|build\s+driver\s+cl\b)")
    _CMAKE_CMD = re.compile(
        r"\bcmake\b[^|;&]*(?:--build\b|--preset(?:=|\s)|-B\b|-S\b|-DCMAKE_BUILD_TYPE\s*=|-DCMAKE_(?:C|CXX)_FLAGS(?:_[A-Z]+)?\s*(?::[A-Za-z_]+)?\s*=)"
    )
    # Generators that build a CMake tree without saying ``cmake --build``:
    # a timed ``ninja`` / ``samu`` / ``nmake`` / ``jom`` / ``make -C`` /
    # ``msbuild`` after a wrong-mode configure prices the same
    # Debug/flags tree as a bare ``cmake --build``. ``samu`` is the
    # ninja-compatible driver; ``nmake``/``jom``/``msbuild`` are the
    # MSVC generator rebuilds the earlier ninja-only scan missed.
    _GENERATOR_BUILD = re.compile(
        r"\b(?:ninja|samu|nmake|jom|meson\s+compile)\b|\bmake\s+-C\b|\bmsbuild(?:\.exe)?\b",
        re.IGNORECASE,
    )
    _MSBUILD = re.compile(r"\bmsbuild(?:\.exe)?\b", re.IGNORECASE)
    # Configure-time test runners over the planted tree: timed
    # ``ctest`` / ``meson test`` after a wrong-mode configure price
    # that build the way a timed ``ninja``/``cmake --build`` does.
    _GENERATOR_TEST = re.compile(
        r"\bctest\b|\bmeson\s+test\b",
        re.IGNORECASE,
    )
    # MSBuild configuration switch (``/p:Configuration=Debug`` or
    # ``-p:Configuration=Release``); last assignment wins like cmake
    # ``--config``. Timed msbuild must name Release: VS defaults to
    # Debug, so a bare timed msbuild would price the wrong mode.
    _MSBUILD_CONFIG = re.compile(
        r"(?:[/-]p:|[/-]property:)Configuration\s*=\s*['\"]?([A-Za-z]+)",
        re.IGNORECASE,
    )
    _C_EXT = re.compile(r"\.(?:c|cc|cpp|cxx|cp|C|c\+\+)(?=[\s'\"]|$)")
    _CMAKE_CONFIG = re.compile(r"--config(?:=|\s+)['\"]?([A-Za-z]+)")
    _CMAKE_BUILD_TYPE = re.compile(r"-D\s*CMAKE_BUILD_TYPE(?::[A-Za-z]+)?\s*=\s*['\"]?([A-Za-z]+)")
    # Env-carried ``CMAKE_BUILD_TYPE``: cmake initializes the cache var
    # from the environment on configure (verified: ``CMAKE_BUILD_TYPE=
    # Debug cmake -B build`` yields BT=Debug), so an env prefix/split
    # assignment prices the same Debug tree as ``-DCMAKE_BUILD_TYPE=``.
    # Command position only, so prose naming the variable stays inert.
    # ``-D`` on the same line wins over the env value.
    _CMAKE_BUILD_TYPE_ENV = re.compile(
        r"^(?:(?:time|nice|command|sudo|env|export|perf\s+(?:stat|record)|hyperfine)\s+(?:-\S+\s+)*)*"
        r"(?:[\w.]+\s*=\s*\S*\s+)*CMAKE_BUILD_TYPE\s*=\s*['\"]?([A-Za-z]+)"
    )
    _MESON_SETUP = re.compile(r"\bmeson\s+(?:setup|configure|init)\b")
    # ``cmake --preset <name>`` (configure or ``--build --preset``):
    # the preset name carries the build type the same way
    # ``CMAKE_BUILD_TYPE`` does. A name naming a non-Release
    # type (``debug``/``dev``/``sanitize``/``asan``/``ubsan``/``relwithdebinfo``,
    # Xcode ``Debug``, joined ``msvc-debug-docker``,
    # concatenated ``x64debug``/``ReleaseDebug``) prices a build
    # nobody ships; ``release``/``rel``/``optimized``/``opt``/``ship``
    # name the shipped mode. Tokens match as substrings, not whole
    # ``[-_]``-components: ``x64debug`` fullmatches neither list and
    # read clean. A name carrying both lists (``optimized-debug``,
    # ``release-relwithdebinfo``) fails closed as bad, never as an
    # inherited posture. ``no``/``non``-negated ``debug``/``sanit*``
    # tokens (``nodebug``) claim the shipped mode and stay
    # unclassified, like a bare ``--build``.
    _CMAKE_PRESET = re.compile(r"--preset(?:=|\s+)['\"]?([^\s'\"|;&]+)")
    # ``debug``/``sanitize``/``sanitizer``/``relwithdebinfo`` match as
    # substrings (``x64debug``); the short ``dev``/``asan``/``ubsan``
    # tokens need letter boundaries so ``devops``/``develop`` stay
    # unclassified instead of failing a shipped name outright.
    _CMAKE_PRESET_BAD_COMPONENT = re.compile(
        r"(?:debug|sanitize|sanitizer|relwithdebinfo)|(?<![A-Za-z])(?:dev|asan|ubsan)(?![A-Za-z])",
        re.IGNORECASE,
    )
    _CMAKE_PRESET_GOOD_COMPONENT = re.compile(
        r"(?:release|optimized|optimised|opt|rel|ship)", re.IGNORECASE
    )
    _CMAKE_PRESET_NEGATED = re.compile(
        r"(?:no|non)[-_]?debug|(?:no|non)[-_]?sanit\w*", re.IGNORECASE
    )
    _CMAKE_FLAGS = re.compile(
        r"""-D\s*(CMAKE_(?:C|CXX)_FLAGS(?:_[A-Z]+)?)(?::[A-Za-z_]+)?\s*=\s*("[^"]*"|'[^']*'|[^\s;&|]*)"""
    )
    _CC_ANY = re.compile(
        r"(?:\b(?:cc|gcc|clang|ccache|icx|icpx|emcc|tcc)(?:\+\+)?(?:-\d+)?\b|\bg\+\+(?:-\d+)?(?=[\s'\"]|$)|\bc\+\+(?=[\s'\"]|$)|\$\{?(?:CC|CXX|CPP)\b|\$\([^)]*\b(?:CC|CXX|CPP)\b)"
    )
    _CC_DRIVER = re.compile(
        r"\b(?:cc|gcc|clang|ccache|icx|icpx|emcc|tcc|g\+\+)(?:\+\+)?(?:-\d+)?\b"
    )
    _CC_VAR = re.compile(r"\$\{?(?:CC|CXX|CPP)\b|\$\([^)]*\b(?:CC|CXX|CPP)\b")
    _UNSHARE_NAME = re.compile(r"\bunshare_runner\b")
    _CC_SHORT = re.compile(r"\b(?:cc|gcc|clang|icx|g\+\+)(?:\+\+)?(?:-\d+)?\b")
    _C_GATE = re.compile(r"\b(?:c-unoptimized-check|c-sanitizer-check|c-fast)\b")
    # MSVC optimization tokens: the last one on the command wins, and
    # whole-program optimization (``/GL``) or embedded debug info
    # (``/Zi``/``/Z7``) changes the generated code like a wrong ``-O``.
    _MSVC_OPT = re.compile(r"/(?:Od|Ox|O1|O2)(?=[\s\"']|$)", re.IGNORECASE)
    _MSVC_SHIPPED_OPT = re.compile(r"/O2(?=[\s\"']|$)", re.IGNORECASE)
    _MSVC_EXTRA_MODE = re.compile(
        r"/(?:GL|Zi|Z7|RTC\d*|DEBUG(?::[A-Za-z]+)?)(?=[\s\"']|$)|/Fd\S*(?=[\s\"']|$)|/(?:MD|MT)d(?=[\s\"']|$)",
        re.IGNORECASE,
    )
    # Explicit ``-O``/``-OO`` (also bundled, e.g. ``-iO``): a ``-[OO]\b``
    # shape never matches ``-OO`` (no boundary between the two O's), so
    # match any short-flag token carrying a capital O. Lowercase ``-o``
    # (output path) is not the optimize flag and stays unmatched. A
    # versioned interpreter (``python3.15``) and a ``uv run`` prefix
    # count: both spellings run the same optimized interpreter.
    _EXPLICIT_OPT = re.compile(
        r"(?:python3?(?:\.\d+)*|uv\s+run\b[^|;&]*?\bpython3?(?:\.\d+)*)\s+-\S*O\S*(?:\s|$)"
    )
    # An ``-O``-carrying short-flag token between the interpreter and
    # the figure command: flags need not be adjacent (``python -B -O``,
    # ``python -X dev -O``, ``env -u PYTHONOPTIMIZE python -B -O`` all
    # run optimized while the adjacent-only shape above never matches).
    _OPT_BEFORE_FIGURE = re.compile(r"(?:^|\s)-\S*O\S*(?:\s|$)")
    # ``python -O`` (non-adjacent flags included) after a wrapping
    # figure token: ``perf stat -- python -O ...``,
    # ``hyperfine 'python -B -O ...'``. A flag taking a separate
    # operand (``-X dev``, ``-W ignore``) sits between the interpreter
    # and the ``-O``: the operand token is not a ``-\S+`` flag, so a
    # flag-only bridge never reaches the ``-O`` and the wrapped
    # spelling read clean while the bare one failed.
    _EXPLICIT_OPT_TAIL = re.compile(
        r"(?:python3?(?:\.\d+)*|uv\s+run\b[^|;&]*?\bpython3?(?:\.\d+)*)\s+(?:-\S+\s+|[\w.=]+\s+)*?-\S*O\S*(?:\s|$)"
    )
    # ``-O`` carried after the figure module itself: ``python -m
    # timeit -O 'x=1'`` runs the timed statement in the optimized
    # interpreter (``-O`` ahead of ``-m`` sets ``sys.flags.optimize``;
    # the arg after ``timeit`` here is the interpreter flag in the
    # prescribed recipe shape), while the prefix-only scans above
    # never look past ``timeit``. Same tail for ``-m cProfile`` /
    # ``-m profile``: their own parsers reject a trailing ``-O`` at
    # runtime, but a prescribed recipe still names the wrong mode.
    # Anchored after the module name so a ``-O`` inside the timed
    # statement string or a later operand stays unmatched unless it
    # is a flag token of this command; lowercase ``-o`` (output)
    # carries no capital ``O`` and stays clean.
    _OPT_AFTER_MODULE_FIGURE = re.compile(
        r"-m\s+(?:timeit|cProfile|profile)\b[^|;&]*?(?:^|\s)-\S*O\S*(?:\s|$)"
    )
    # Explicit ``-O`` on a timed python command naming no figure
    # token: ``time python -O x.py`` / ``time python -O -m pytest …``
    # timed shipped code optimized while the prefix scan (figure
    # first) and the ``--`` tail scan never saw the flag, unlike its
    # ``hyperfine``/``perf`` wrapped forms (already offenders via
    # the prefix scan). Anchored to the interpreter so a script
    # operand (``python x.py -O``) and the lowercase ``-o`` output
    # flag stay clean; a standard pin never excuses an explicit
    # flag. Bare ``pytest -O`` stays out: verified ``pytest --version
    # -O`` leaves ``sys.flags.optimize`` at 0 (pytest parses ``-O``
    # itself, the interpreter never sees it), so it is not a
    # wrong-mode figure; the sibling profiling gate still requires
    # its standard pin like every timed pytest line.
    _TIMED_EXPLICIT_OPT = re.compile(
        r"(?:^|[\s'\"`;(])(?:[\w.]+=(?:\"[^\"]*\"|'[^']*'|\S+)\s+)*"
        r"(?:(?:\S*/)?python3?(?:\.\d+)*|uv\s+run\b[^|;&]*?\b(?:\S*/)?python3?(?:\.\d+)*)\s+"
        r"(?:(?:-X\s+\S+|-W\s+\S+|-\S+|[\w.]+=)\s+)*?-\S*O\S*(?:\s|$)"
    )
    # Explicit ``-O`` on an untimed path/versioned-interpreter command
    # naming no figure token: ``.venv/bin/python -O -m pytest ...`` and
    # ``.venv/bin/python -vO tools/check.py`` ran the shipped code
    # optimized (verified: ``sys.flags.optimize`` is 1 for adjacent,
    # bundled (``-vO``/``-sO``) and ``-B -O``/``-X dev -O`` spellings)
    # while the prefix scan (figure first) and the timed scan above
    # never saw the flag. The bridge crosses flag/operand tokens only,
    # so a script operand (``.venv/bin/python tools/check.py -O``), a
    # ``-m`` operand's own flag (``python -m pytest -O``), and lowercase
    # ``-o`` stay clean; bare ``python -O`` naming no figure stays out
    # (no figure, no speed claim). The ``uv run`` arm covers a path
    # interpreter after the prefix (``uv run .venv/bin/python -O ...``).
    _UNTIMED_EXPLICIT_OPT = re.compile(
        r"(?:^|[\s'\"`;(])(?:[\w.]+=(?:\"[^\"]*\"|'[^']*'|\S+)\s+)*"
        r"(?:(?:\S*/python3?(?:\.\d+)*|python3\.\d+)|uv\s+run\b[^|;&]*?\b(?:\S*/python3?(?:\.\d+)*|python3\.\d+))\s+"
        r"(?:(?:-X\s+\S+|-W\s+\S+|-\S+|[\w.]+=)\s+)*?-\S*O\S*(?:\s|$)"
    )
    # Standard-mode pins: unsetting or zeroing PYTHONOPTIMIZE. A pin
    # excuses an ambient assignment only when it comes after it on the
    # command (shell assignments apply left to right); it never excuses
    # an explicit ``-O``, which the interpreter applies regardless.
    _STANDARD_PIN = re.compile(
        r"(?:env\s+(?:(?:-\S+|[\w.=]+)\s+)*?(?:-u\s+PYTHONOPTIMIZE\b|--ignore-environment\b|-\S*i\S*(?:\s|$)|-(?:\s|$))|PYTHONOPTIMIZE\s*=\s*0\b|unset\s+PYTHONOPTIMIZE\b)"
    )

    # Object-compile hardening ``compiler/unshare.py`` /
    # ``c-optimized-check`` / ``tools/c_compile_cost.py`` apply at
    # ``-O2`` (linker-only ``-pie`` / ``-Wl,`` stay out of the timed
    # ``-c`` figure). A timed helper compile missing any of these
    # measures a cheaper build than the shipped helper pays.
    _SHIPPED_HELPER_OBJECT_FLAGS = (
        "-fstack-protector-strong",
        "-D_FORTIFY_SOURCE=2",
        "-fPIE",
        "-fcf-protection",
    )
    # Explicit undoes of the shipped object set: same role as
    # ``-U_FORTIFY_SOURCE`` for fortify. Presence anywhere on the
    # timed segment fails closed even when the positive flag also
    # appears (a trailing undo would otherwise price a weaker build).
    _SHIPPED_HELPER_UNDO = (
        "-U_FORTIFY_SOURCE",
        "-fno-stack-protector",
        "-fno-PIE",
        "-fno-pie",
        "-fno-cf-protection",
    )

    @staticmethod
    def _helper_missing_shipped_hardening(line: str, seg: str) -> bool:
        """True when a timed helper compile omits or undoes shipped hardening.

        ``compiler/unshare.py`` / ``c-optimized-check`` build
        ``unshare_runner`` at ``-O2`` with the object flags in
        ``_SHIPPED_HELPER_OBJECT_FLAGS`` (same set ``c_compile_cost``
        times). A timed ``-O2`` of that source with only fortify, or
        with an undo from ``_SHIPPED_HELPER_UNDO``, measures a
        different compile than the shipped helper. Generic C sources
        (CMake Release ``-O2``) are not the helper and stay unchecked
        here.
        """
        if TestBenchBuildModeGate._UNSHARE_NAME.search(line) is None:
            return False
        if any(undo in seg for undo in TestBenchBuildModeGate._SHIPPED_HELPER_UNDO):
            return True
        return any(flag not in seg for flag in TestBenchBuildModeGate._SHIPPED_HELPER_OBJECT_FLAGS)

    @staticmethod
    def _c_flag_value_bad(value: str) -> bool:
        """True when a flags value prices a non-shipped compile.

        Last ``-O`` token decides (shipped is exactly ``-O2``), and
        sanitizers/coverage/debug-info or MSVC ``/GL``/``/Zi``
        spellings count the same way on a ``CMAKE_*_FLAGS`` value, an
        ambient ``CFLAGS`` value, or a ``make CFLAGS=...`` override.
        An empty value (the reset spelling) is clean.
        """
        if not value:
            return False
        _fopts = list(TestBenchBuildModeGate._C_ANY_MODE.finditer(value))
        _fshipped = list(TestBenchBuildModeGate._C_SHIPPED_MODE.finditer(value))
        _mopts = list(TestBenchBuildModeGate._MSVC_OPT.finditer(value))
        _mshipped = list(TestBenchBuildModeGate._MSVC_SHIPPED_OPT.finditer(value))
        return bool(
            TestBenchBuildModeGate._C_INSTRUMENTED.search(value)
            or TestBenchBuildModeGate._MSVC_EXTRA_MODE.search(value)
            or (_fopts and (not _fshipped or _fopts[-1].start() != _fshipped[-1].start()))
            or (_mopts and (not _mshipped or _mopts[-1].start() != _mshipped[-1].start()))
        )

    def _offenders(self, path: Path) -> list[str]:
        hits: list[str] = []
        # Join backslash continuations first: recipes split across
        # physical lines put the figure and the mode flag on different
        # lines, which a per-line scan never sees together.
        joined: list[tuple[int, str]] = []
        buf = ""
        start = 1
        for lineno, line in enumerate(_repo_text(path).splitlines(), 1):
            if not buf:
                start = lineno
            buf += line
            if line.rstrip().endswith("\\"):
                buf = buf.rstrip()[:-1] + " "
                continue
            joined.append((start, buf))
            buf = ""
        if buf:
            joined.append((start, buf))
        # Mode an earlier ``export PYTHONOPTIMIZE=...`` line set for the
        # rest of this file (``unset`` clears it to standard). The
        # per-line scan below never saw a split assignment: ``export
        # PYTHONOPTIMIZE=1`` on its own line above the bench recipe
        # optimized every later figure line unseen, the mirror of the
        # standard export the sibling profiling-recipes gate tracks.
        # ``set -a`` / ``set -o allexport`` (and its ``+a``/``+o
        # allexport`` off spellings) makes a bare assignment exported,
        # so it sets the same inherited mode; a bare assignment with
        # allexport off does not (verified: child sees optimize=0).
        exported_mode: str | None = None
        allexport = False
        pyopt_exported = False
        # CMake configure posture across lines (same idea as
        # PYTHONOPTIMIZE): an untimed ``cmake -B build
        # -DCMAKE_BUILD_TYPE=Debug`` (or ``-DREBREW_DEBUG_INFO=ON``,
        # or ``-DCMAKE_C_FLAGS_RELEASE=-O0``) above a timed
        # ``cmake --build`` priced Debug/debug-info/wrong-flags as
        # shipped Release when the --build line named no type or
        # flags of its own. Last cmake assignment wins; a later
        # Release/OFF/shipped-flags/empty reset clears it. Only lines
        # that invoke ``cmake`` update the posture, so prose naming
        # the variables stays inert. CMAKE_*_FLAGS ride the CMake
        # cache like build type, so a split flags configure then
        # timed bare --build must fail closed too.
        cmake_build_type: str | None = None
        cmake_debug_info: bool | None = None
        cmake_flag_values: dict[str, str] = {}
        # Ambient/make CFLAGS posture, same last-assignment-wins rule:
        # ``CFLAGS=-O0`` (own line, ``export``, ``env``, or a
        # ``make CFLAGS=...`` override) rides into every later timed
        # generator/cmake build through the environment, so a bare
        # ``time ninja`` priced an -O0 tree as shipped -O2 unseen.
        # Only command-position assignments update it (prose naming
        # the variables stays inert); an empty value resets it.
        env_c_flag_values: dict[str, str] = {}
        meson_buildtype: str | None = None
        # Cargo posture, same last-assignment-wins rule: a split
        # ``CARGO_PROFILE_DEV_OPT_LEVEL=0`` / ``RUSTFLAGS=-Copt-level=0``
        # above a timed ``cargo bench`` reprices its profile unseen,
        # the mirror of the CFLAGS posture. Only command-position
        # assignments update it; an empty value clears it.
        cargo_profile_values: dict[str, str] = {}
        rustflags_values: dict[str, str] = {}
        for lineno, line in joined:
            if line.lstrip().startswith("#"):
                continue
            # Walk ``;``/``&``/``|`` segments left to right: allexport
            # state applies only to assignments after its toggle on the
            # same line (``set -a; PYTHONOPTIMIZE=1`` exports; the bare
            # assignment before ``set -a`` does not).
            for _seg in _SEGMENTS_RE.split(line):
                # Both shapes name ``set``; skip their searches without it.
                _ton = self._SET_ALLEXPORT.search(_seg) if "set" in _seg else None
                _toff = self._SET_NOALLEXPORT.search(_seg) if "set" in _seg else None
                if _toff is not None and (_ton is None or _toff.start() < _ton.start()):
                    allexport = False
                elif _ton is not None:
                    allexport = True
                if "PYTHONOPTIMIZE" not in _seg:
                    continue
                if self._UNSET_PYOPT.search(_seg):
                    exported_mode = "standard"
                    pyopt_exported = False
                elif self._EXPORT_PYOPT.search(_seg):
                    pyopt_exported = True
                    _exported = _pythonoptimize_mode(_seg)
                    if _exported is not None:
                        exported_mode = _exported
                elif allexport or pyopt_exported:
                    # Once exported a variable stays exported: bare
                    # reassignment after ``set +a`` still reaches the
                    # environment (verified under bash).
                    pyopt_exported = pyopt_exported or allexport
                    _exported = _pythonoptimize_mode(_seg)
                    if _exported is not None:
                        exported_mode = _exported
            _env_types = (
                self._CMAKE_BUILD_TYPE_ENV.match(line.strip())
                if "CMAKE_BUILD_TYPE" in line
                else None
            )
            if _env_types:
                cmake_build_type = _env_types.group(1)
            if "cmake" in line and _CMAKE_WORD_RE.search(line):
                _types_here = self._CMAKE_BUILD_TYPE.findall(line)
                if _types_here:
                    cmake_build_type = _types_here[-1]
                _presets_here = self._CMAKE_PRESET.findall(line)
                if _presets_here:
                    _preset = _presets_here[-1]
                    # Substring tokens on the whole name (``x64debug``,
                    # ``ReleaseDebug`` both carry ``debug``): a
                    # ``[-_]``-component fullmatch never saw those
                    # concatenations. A negated ``nodebug`` token is
                    # stripped first so its ``debug`` substring cannot
                    # misread as a Debug preset. A name carrying both
                    # lists fails closed as bad rather than keeping
                    # an inherited Release posture.
                    _bare = self._CMAKE_PRESET_NEGATED.sub(" ", _preset)
                    # ``opt``/``rel`` match inside ``optimized`` /
                    # ``release`` already; the substring search needs
                    # no boundary, matching the old fullmatch tokens.
                    _has_bad = self._CMAKE_PRESET_BAD_COMPONENT.search(_bare) is not None
                    _has_good = self._CMAKE_PRESET_GOOD_COMPONENT.search(_bare) is not None
                    if _has_bad:
                        cmake_build_type = "Debug"
                    elif _has_good:
                        cmake_build_type = "Release"
                _di_here = _cmake_bool_last(line, "REBREW_DEBUG_INFO")
                if _di_here is not None:
                    cmake_debug_info = _di_here
                for _fname, _fval in self._CMAKE_FLAGS.findall(line):
                    cmake_flag_values[_fname] = _fval.strip("'\"")
            _stripped = line.strip()
            if "FLAGS" in line and (
                _C_ASSIGN_CMD_RE.match(_stripped) or _ENV_CFLAGS_RE.search(line)
            ):
                for _ename, _eval in _C_FLAGS_ENV_RE.findall(line):
                    env_c_flag_values[_ename] = _eval.strip("'\"")
            if "FLAGS" in line and (
                _MAKE_CFLAG_RE.search(line) or _MAKE_NINJA_CFLAGS_RE.search(line)
            ):
                for _ename, _eval in _C_FLAGS_ENV_RE.findall(line):
                    env_c_flag_values[_ename] = _eval.strip("'\"")
            if "meson" in line and _MESON_WORD_RE.search(line):
                _mbt = _MESON_BUILDTYPE_RE.findall(line)
                if _mbt:
                    meson_buildtype = _mbt[-1].lower()
            # Split posture only: a command-position pin on this very
            # line (``env VAR=bad cargo bench``) prices this line (the
            # inline scan below) but does not persist to later lines,
            # where only an ``export``/bare assignment reaches the
            # environment. Recording it poisoned every later shipped
            # figure in the file.
            _bare_assign = (
                self._CARGO_BARE_ASSIGN.match(_stripped)
                if "CARGO_PROFILE_" in _stripped or "RUSTFLAGS" in _stripped
                else None
            )
            if _bare_assign:
                for _prof, _key, _val in self._CARGO_PROFILE_ENV.findall(line):
                    cargo_profile_values[f"{_prof.upper()}_{_key.upper()}"] = _val.strip("'\"")
                for _rname, _rval in self._RUSTFLAGS_ASSIGN.findall(line):
                    rustflags_values[_rname] = _rval.strip("'\"")
            # Timed MSVC/CMake compile: shipped mode is ``/O2`` /
            # CMAKE_BUILD_TYPE=Release (``buildsys/cmake_tc`` defaults
            # an omitted build type to Release). A timed ``cl /Od``,
            # ``cmake --build … --config Debug`` or a
            # ``REBREW_DEBUG_INFO=ON`` configure prices a build nobody
            # ships, so such a figure cannot stand in for shipped-mode
            # compile cost. Only a timed line counts, so the plain
            # untimed recipes and prose stay clean.
            _cl = None
            _is_timed = (
                "time" in line
                or "perf" in line
                or "hyperfine" in line
                or "timeout" in line
                or "nice" in line
                or "taskset" in line
            ) and self._TIMED.search(line) is not None
            if _is_timed:
                _cl = self._CL_DRIVER.search(line)
                _cmake = self._CMAKE_CMD.search(line)
                _msvc_line = False
                if _cl is not None and self._C_EXT.search(line[_cl.start() :]):
                    _msvc_line = True
                    _seg = line[_cl.start() :]
                    _opts = list(self._MSVC_OPT.finditer(_seg))
                    _shipped = list(self._MSVC_SHIPPED_OPT.finditer(_seg))
                    if (
                        not _opts
                        or not _shipped
                        or _opts[-1].start() != _shipped[-1].start()
                        or self._MSVC_EXTRA_MODE.search(_seg)
                    ):
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                        continue
                if _cmake is not None:
                    _msvc_line = True
                    _config = self._CMAKE_CONFIG.search(line)
                    # CMAKE_<LANG>_FLAGS[_<CONFIG>] re-prices a timed
                    # configure+build the same way a wrong build type
                    # does: ``-DCMAKE_C_FLAGS_RELEASE=-O0`` under a
                    # Release type compiles unoptimized, and
                    # ``-DCMAKE_CXX_FLAGS=-g`` adds debug-info work
                    # the shipped Release build never pays. Posture
                    # above already folded this line's -D assignments
                    # into cmake_flag_values (CMake cache keeps an
                    # earlier flags configure across a bare --build).
                    # Only the last assignment per variable decides
                    # (a later -D overrides), and an empty reset
                    # clears it; shipped /O2 appears here as -O2
                    # (CMake's Release defaults), so the unix-C mode
                    # tokens classify the value. MSVC /O2 spellings
                    # in a flags value ride the same last-token rule
                    # via _MSVC_OPT/_MSVC_EXTRA_MODE.
                    _cmake_flags_bad = any(
                        self._c_flag_value_bad(_fval) for _fval in cmake_flag_values.values()
                    ) or any(self._c_flag_value_bad(_fval) for _fval in env_c_flag_values.values())
                    # Explicit ``--config Release`` is shipped for this
                    # build line even when an earlier single-config
                    # Debug configure remains in the file (different
                    # generator). Without ``--config``, the inherited
                    # CMAKE_BUILD_TYPE / REBREW_DEBUG_INFO decide, so a
                    # split ``cmake -B … -DCMAKE_BUILD_TYPE=Debug`` then
                    # ``time cmake --build`` cannot read as Release.
                    # Wrong-mode CMAKE_*_FLAGS always count: they change
                    # the compile under any --config.
                    _bad_cmake = _cmake_flags_bad
                    if _config is not None:
                        _bad_cmake = _bad_cmake or _config.group(1) != "Release"
                    else:
                        _bad_cmake = _bad_cmake or (
                            (cmake_build_type is not None and cmake_build_type != "Release")
                            or cmake_debug_info is True
                        )
                    if _bad_cmake:
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                        continue
                elif self._MESON_SETUP.search(line) is not None:
                    # A timed ``meson setup --buildtype=debug/plain``
                    # prices that configure the way a timed cmake
                    # configure does; the split-setup posture above
                    # only fails a later timed compile. Env CFLAGS
                    # ride the setup the same way. A timed setup
                    # naming no non-release buildtype and no bad
                    # flags stays clean.
                    _bad_meson_setup = meson_buildtype not in (None, "release") or any(
                        self._c_flag_value_bad(_fval) for _fval in env_c_flag_values.values()
                    )
                    if _bad_meson_setup:
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                    continue
                elif self._GENERATOR_BUILD.search(line) is not None:
                    # ``ninja`` / ``samu`` / ``nmake`` / ``jom`` /
                    # ``make -C`` / ``msbuild`` rebuild the CMake tree
                    # without naming ``cmake --build``. Inherit the
                    # same configure posture: a prior Debug / debug-info
                    # / wrong-flags configure makes a timed generator
                    # build a wrong-mode figure. A later Release/OFF/
                    # shipped-flags configure clears the posture, and
                    # an untimed generator line stays clean. ``msbuild``
                    # also takes ``/p:Configuration=`` like cmake
                    # ``--config``: an explicit Release clears a prior
                    # Debug type (flags still fail), an explicit
                    # non-Release fails, and a bare timed msbuild fails
                    # because VS defaults to Debug.
                    _cmake_flags_bad = any(
                        self._c_flag_value_bad(_fval) for _fval in cmake_flag_values.values()
                    ) or any(self._c_flag_value_bad(_fval) for _fval in env_c_flag_values.values())
                    _msbuild_configs = self._MSBUILD_CONFIG.findall(line)
                    _bad_generator = _cmake_flags_bad
                    if _msbuild_configs:
                        # Last Configuration= wins (left-to-right like
                        # cmake --config / -D assignments).
                        if _msbuild_configs[-1] != "Release":
                            _bad_generator = True
                        # Explicit Release clears inherited Debug type;
                        # wrong-mode CMAKE_*_FLAGS still fail.
                    else:
                        _bad_generator = _bad_generator or (
                            (cmake_build_type is not None and cmake_build_type != "Release")
                            or cmake_debug_info is True
                            or meson_buildtype not in (None, "release")
                            # Bare timed msbuild (no Configuration=) is
                            # Debug under VS; other generators inherit
                            # only the cmake posture above.
                            or self._MSBUILD.search(line) is not None
                        )
                    if _bad_generator:
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                    continue
                elif self._GENERATOR_TEST.search(line) is not None:
                    # Timed ``ctest`` / ``meson test`` run the tree the
                    # earlier configure planted: a split cmake Debug /
                    # REBREW_DEBUG_INFO=ON / wrong CMAKE flags, split
                    # CFLAGS, or meson debug buildtype above them
                    # prices that wrong-mode build as shipped. Inline
                    # mode tokens on the test line itself (``ctest``
                    # takes no ``-O``; ``meson test`` re-runs setup
                    # only with ``--reconfigure``/``--setup``) do not
                    # reprice it, so only the inherited posture
                    # decides, mirroring the generator branch. A
                    # timed test naming no prior posture stays clean:
                    # the gate names no unoptimized default for a
                    # configure-time generator (the bare-default
                    # probe pins that).
                    _bad_generator_test = (
                        any(self._c_flag_value_bad(_fval) for _fval in cmake_flag_values.values())
                        or any(
                            self._c_flag_value_bad(_fval) for _fval in env_c_flag_values.values()
                        )
                        or (cmake_build_type is not None and cmake_build_type != "Release")
                        or cmake_debug_info is True
                        or (meson_buildtype not in (None, "release") and "meson" in line)
                    )
                    if _bad_generator_test:
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                    continue
                elif re.search(r"\bmake\b", line) and (
                    (
                        re.search(
                            r"\b(?:make|env)\b[^|;&]*\b(?:CFLAGS|CXXFLAGS|CPPFLAGS)\s*=",
                            line,
                        )
                        or re.search(r"\b(?:CFLAGS|CXXFLAGS|CPPFLAGS)\s*=[^|;&]*\bmake\b", line)
                        or (
                            re.search(r"\bmake\b", line)
                            and re.search(r"\b(?:CFLAGS|CXXFLAGS|CPPFLAGS)\s*=", line)
                        )
                    )
                    or env_c_flag_values
                ):
                    # Plain (non -C) timed make prices its tree through
                    # the command line / environment flags alone:
                    # ``time make CFLAGS=-O0 all`` and
                    # ``time env CFLAGS=-O0 make all`` never named
                    # ``cmake``/``ninja``/``cc`` and read clean. A
                    # shipped -O2 value stays clean; ``make -C`` is
                    # owned by the generator branch above. Only the
                    # CFLAGS-family posture reaches a plain make: a
                    # cmake/meson configure posture is per-tree (its
                    # own generator rebuilds it), so an inline
                    # ``-O2`` override on this make line decides ---
                    # the old probe's ``time make CFLAGS=-O2`` after
                    # a meson debug configure stays clean.
                    _inline_last: dict[str, str] = dict(_C_FLAGS_ENV_RE.findall(line))
                    _vals = list(_inline_last.values())
                    if not _vals:
                        # No assignment on this line: an earlier
                        # exported value still reaches this make ---
                        # the split ``CFLAGS=-O0`` / untimed
                        # ``make CFLAGS=-O0`` line (both tracked
                        # into env_c_flag_values).
                        _vals = list(env_c_flag_values.values())
                    _bad_plain_make = any(self._c_flag_value_bad(_fval) for _fval in _vals)
                    if _bad_plain_make:
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                    continue
                if _msvc_line:
                    # A shipped-mode MSVC/CMake timed compile is a C
                    # figure, never a unix-cc one: skip the cc scan
                    # below instead of re-failing it for naming no
                    # ``cc``/``gcc``/``clang`` driver.
                    continue
                # A timed generic unix-cc C compile names no figure token
                # (``time cc -O0 foo.c``): classify it before the figure
                # early-continue below, which otherwise read it clean.
                # Shipped mode is -O2 (compiler/unshare.py,
                # buildsys/cmake_tc Release default), so a timed C
                # compile whose last -O token is not exactly -O2, or
                # which carries sanitizers/coverage, prices a build
                # nobody ships. The helper's shipped build also carries
                # the object hardening set (stack protector, fortify,
                # PIE, CET); a timed -O2 of ``unshare_runner`` missing
                # any of them, or carrying ``-U_FORTIFY_SOURCE``,
                # measures a different compile than
                # ``compiler/unshare.py`` / ``c-optimized-check`` /
                # ``c_compile_cost``. Generic ``foo.c`` stays at -O2
                # alone (CMake Release). A shipped-mode timed compile
                # continues past the Python scans exactly like an MSVC
                # line.
                _cc_any = self._CC_ANY.search(line)
                if _cc_any is not None and self._C_EXT.search(line) is not None and _cl is None:
                    _seg = line[_cc_any.start() :]
                    _modes = list(self._C_ANY_MODE.finditer(_seg))
                    _shipped = list(self._C_SHIPPED_MODE.finditer(_seg))
                    _bad = (
                        not _modes
                        or not _shipped
                        or _modes[-1].start() != _shipped[-1].start()
                        or self._C_INSTRUMENTED.search(_seg) is not None
                        or self._helper_missing_shipped_hardening(line, _seg)
                    )
                    if _bad:
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                    continue
            else:
                _cc_any = None
            # Wrong-mode generic timed lines: a ``time``/``hyperfine``/
            # ``perf`` wrapper ahead of the timed command (its token may
            # sit at the line start, after ``time``, or inside the
            # wrapper's own quotes) carrying an optimized PYTHONOPTIMIZE
            # (this line or an exported earlier line, unless a standard
            # pin follows), or a cargo/swift figure in a non-shipped
            # profile. The ``_TIMED`` search is the wrapper test: prose
            # naming the mode with no wrapper ahead of a command stays
            # unclassified, as does a comment tail after ``#``.
            _generic_timed_bad = False
            if _is_timed and not line.lstrip().startswith("#"):
                _code = line.split(" #", 1)[0] if " #" in line else line
                # Command position only (leading assignments, a wrapper
                # token, ``time`` itself, or after ``;``/``|``/``$(``):
                # prose holding the word ``time`` mid-sentence is not
                # a timed recipe, matching the profiling gate. A
                # prefix wrapper before ``time`` (``command``/``nice``/
                # ``sudo``/``env``/``timeout DUR``/``stdbuf FLAGS``),
                # a group open (``{``), negation (``!``), or a
                # backslash-escaped ``\time`` (bypassing the shell
                # keyword for the GNU binary) still puts ``time`` in
                # command position: ``command time env
                # PYTHONOPTIMIZE=1 rebrew status`` and an inherited
                # ``export PYTHONOPTIMIZE=1`` above ``{ time ...; }``
                # priced shipped code optimized while the prefix-only
                # shape read clean. Only ``time`` takes the prefix
                # bridge (``command hyperfine`` is not a wrapper), and
                # ``command -v`` stays out (it prints a path).
                _wrapper_at = re.search(
                    r"(?:^|[`;(]|[*+\-|]\s*|\$\()\s*(?:(?:[\w]+=(?:\"[^\"]*\"|'[^']*'|\S+)\s+)*)"
                    r"(?:"
                    r"(?:(?:command|nice|sudo)\s+(?![-]\S+\s+)"
                    r"|env\s+(?:(?:-\S+|[\w.=]+)\s+)*"
                    r"|timeout\s+(?:(?:-\S+(?:\s+\S+)?\s+)*?)?\S+\s+"
                    r"|stdbuf\s+(?:(?:-\S+(?:\s+\S+)?\s+)*?)?\S+\s+"
                    r"|\{?\s*!?\s*\\?)"
                    r"(?:(?:[\w]+=(?:\"[^\"]*\"|'[^']*'|\S+)\s+)*)"
                    r"\\?time\s+(?:-p\s+)?"
                    r"|\\?time\s+(?:-p\s+)?"
                    r"|perf\s+(?:stat|record)\b|hyperfine\b)",
                    _code,
                )
                if _wrapper_at is not None:
                    _cargo_bad = self._CARGO_FIGURE.search(_code) is not None
                    _cargo_seg = self._CARGO_TEST.search(_code)
                    if (
                        _cargo_seg is not None
                        and "--release" not in _cargo_seg.group(0)
                        and "profile" not in _cargo_seg.group(0).lower().split("--profile")[0]
                    ):
                        # Bare timed ``cargo test`` builds the dev
                        # profile (unoptimized); only --release /
                        # --profile release ships. A --profile dev on
                        # the line already failed via _CARGO_FIGURE;
                        # the bare form needs the same verdict.
                        _ctxt = _cargo_seg.group(0)
                        if "--profile" not in _ctxt and "--release" not in _ctxt:
                            _cargo_bad = True
                    if self._CARGO_FIGURE_CMD.search(_code) is not None:
                        _line_cargo_keys = {
                            f"{_p.upper()}_{_k.upper()}"
                            for _p, _k, _v in self._CARGO_PROFILE_ENV.findall(_code)
                        }
                        _line_rust_keys = {
                            _rn for _rn, _rv in self._RUSTFLAGS_ASSIGN.findall(_code)
                        }
                        for _ck, _cv in cargo_profile_values.items():
                            if _ck in _line_cargo_keys:
                                continue
                            if not _cv:
                                continue
                            _cprof = _ck.split("_", 1)[0]
                            if _cprof == "DEV":
                                _cargo_bad = True
                                break
                            if _cprof in ("RELEASE", "BENCH", "TEST"):
                                # A pin reprices only the figure whose
                                # selected profile it names or inherits
                                # from: bench/test inherit release, so
                                # a RELEASE pin reprices a bench/test
                                # figure (verified: RELEASE debug=true
                                # adds debuginfo=2 under ``cargo
                                # bench``), while a BENCH/TEST pin under
                                # another profile stays inert
                                # (verified: ``CARGO_PROFILE_TEST_*``
                                # under ``cargo test --release`` keeps
                                # -C opt-level=3).
                                _sel = self._CARGO_PROFILE_SELECT.search(_code)
                                if _sel is not None:
                                    _cmd = _sel.group(1).lower()
                                    _named = (_sel.group(2) or "").upper()
                                    if _named:
                                        _selected = _named
                                    elif "--release" in _sel.group(0):
                                        _selected = "RELEASE"
                                    else:
                                        _selected = "BENCH" if _cmd == "bench" else "DEV"
                                    if _cprof != _selected and not (
                                        _cprof == "RELEASE" and _selected in ("BENCH", "TEST")
                                    ):
                                        continue
                                elif _cprof == "TEST":
                                    continue
                                _key = _ck.split("_", 1)[1]
                                _lv = _cv.strip().lower()
                                if _key == "OPT_LEVEL" and _lv not in ("3", "s", "z"):
                                    _cargo_bad = True
                                    break
                                if _key in (
                                    "DEBUG_ASSERTIONS",
                                    "OVERFLOW_CHECKS",
                                    "LTO",
                                ) and _lv in ("true", "yes", "1", "on"):
                                    _cargo_bad = True
                                    break
                                if _key == "DEBUG" and _lv in ("true", "yes", "1", "on", "2"):
                                    _cargo_bad = True
                                    break
                        for _rname, _rval in rustflags_values.items():
                            if _rname in _line_rust_keys:
                                continue
                            if not _rval:
                                continue
                            _rx = (
                                self._RUSTFLAGS_BAD_ENCODED
                                if _rname == "CARGO_ENCODED_RUSTFLAGS"
                                else self._RUSTFLAGS_BAD
                            )
                            if _rx.search(_rval):
                                _cargo_bad = True
                                break
                        # Inline assignments on this very line (env
                        # prefix / VAR= cmd) count even when the split
                        # tracker above only saw command position.
                        for _rname2, _rval2 in self._RUSTFLAGS_ASSIGN.findall(_code):
                            _rx2 = (
                                self._RUSTFLAGS_BAD_ENCODED
                                if _rname2 == "CARGO_ENCODED_RUSTFLAGS"
                                else self._RUSTFLAGS_BAD
                            )
                            if _rx2.search(_rval2):
                                _cargo_bad = True
                                break
                        for _prof2, _key2, _val2 in self._CARGO_PROFILE_ENV.findall(_code):
                            _sv = _val2.strip("'\"")
                            if not _sv:
                                continue
                            if _prof2.upper() == "DEV":
                                _cargo_bad = True
                                break
                            if _prof2.upper() in ("RELEASE", "BENCH", "TEST"):
                                # Inline pin: same selected-profile /
                                # release-inheritance rule as the split
                                # tracker above.
                                _sel2 = self._CARGO_PROFILE_SELECT.search(_code)
                                if _sel2 is not None:
                                    _cmd2 = _sel2.group(1).lower()
                                    _named2 = (_sel2.group(2) or "").upper()
                                    if _named2:
                                        _selected2 = _named2
                                    elif "--release" in _sel2.group(0):
                                        _selected2 = "RELEASE"
                                    else:
                                        _selected2 = "BENCH" if _cmd2 == "bench" else "DEV"
                                    if _prof2.upper() != _selected2 and not (
                                        _prof2.upper() == "RELEASE"
                                        and _selected2 in ("BENCH", "TEST")
                                    ):
                                        continue
                                elif _prof2.upper() == "TEST":
                                    continue
                                _lv2 = _sv.strip().lower()
                                _k2 = _key2.upper()
                                if (
                                    (_k2 == "OPT_LEVEL" and _lv2 not in ("3", "s", "z"))
                                    or (
                                        _k2 in ("DEBUG_ASSERTIONS", "OVERFLOW_CHECKS", "LTO")
                                        and _lv2 in ("true", "yes", "1", "on")
                                    )
                                    or (_k2 == "DEBUG" and _lv2 in ("true", "yes", "1", "on", "2"))
                                ):
                                    _cargo_bad = True
                                if _cargo_bad:
                                    break
                    _pyopt_bad = _pythonoptimize_mode(_code) == "optimized" and (
                        self._STANDARD_PIN.search(
                            _code, _code.rfind("PYTHONOPTIMIZE") + len("PYTHONOPTIMIZE")
                        )
                        is None
                    )
                    _inherited_bad = (
                        exported_mode == "optimized"
                        and _pythonoptimize_mode(_code) != "standard"
                        and self._STANDARD_PIN.search(_code) is None
                    )
                    _generic_timed_bad = _cargo_bad or _pyopt_bad or _inherited_bad
            if _is_timed and self._GENERIC_WRONG_MODE.search(line) is not None:
                hits.append(f"{path}:{lineno}: {line.strip()}")
                continue
            # Literal pre-filter: every ``_FIGURE`` alternative contains
            # one of these literals, so a line naming none cannot match.
            # One alternation search replaces the full pattern's per-line
            # backtracking on the (vast) non-figure majority.
            figure = self._FIGURE.search(line) if self._FIGURE_HINT_RE.search(line) else None
            if figure is not None and _generic_timed_bad:
                # A figure line already carrying a wrong generic mode
                # (``hyperfine 'cargo bench --profile dev'`` matched
                # ``hyperfine`` first) fails here; the Python/C scans
                # below never classified a cargo profile.
                hits.append(f"{path}:{lineno}: {line.strip()}")
                continue
            if figure is None and _is_timed and self._TIMED_EXPLICIT_OPT.search(line) is not None:
                # Timed ``python -O`` naming no figure token timed
                # shipped code optimized unseen (see
                # ``_TIMED_EXPLICIT_OPT`` above).
                hits.append(f"{path}:{lineno}: {line.strip()}")
                continue
            if figure is None and self._UNTIMED_EXPLICIT_OPT.search(line) is not None:
                # Untimed path/versioned ``python -O`` naming no figure
                # token (``.venv/bin/python -O -m pytest ...``) ran
                # shipped code optimized unseen (see
                # ``_UNTIMED_EXPLICIT_OPT`` above).
                hits.append(f"{path}:{lineno}: {line.strip()}")
                continue
            _xargs_no_fig = _XARGS_RE.search(line) if figure is None else None
            if _xargs_no_fig is not None and self._EXPLICIT_OPT_TAIL.search(
                line[_xargs_no_fig.start() :]
            ):
                # ``xargs`` runs its command with the piped input, so
                # ``echo x | xargs -I{} python -O {}`` runs the
                # interpreter optimized whether or not any figure
                # token stands on the line; the timed/untimed scans
                # above anchor at line start and miss the flag after
                # ``xargs`` options. Same tail shape as the
                # figure-first xargs scan below; a standard
                # ``xargs python`` stays clean.
                hits.append(f"{path}:{lineno}: {line.strip()}")
                continue
            if figure is None:
                # A timed plain unix-cc compile names no figure token
                # (``time cc -O0 foo.c``) and no shipped-helper name:
                # the timed-cc scan above classified only lines whose
                # ``_cl`` was set (an MSVC ``cl`` match on the line),
                # so a plain timed wrong-mode compile read clean and
                # its cost could stand in for the shipped ``-O2``
                # build. Treat any timed cc/gcc/clang line naming a C
                # source as a figure, then classify it below.
                if _is_timed and _cc_any is not None and self._C_EXT.search(line) is not None:
                    figure = self._CC_DRIVER.search(line)
                    if figure is None:
                        figure = self._CC_VAR.search(line)
                    if figure is None:
                        continue
                elif _generic_timed_bad:
                    # A generic timed command naming no figure token
                    # (``time env PYTHONOPTIMIZE=1 rebrew status``) read
                    # clean: the early ``continue`` below skipped the
                    # Python scans that the hyperfine form of the same
                    # line already failed. A timed line carrying an
                    # optimized mode therefore enters them as its own
                    # figure; a standard timed line stays unclassified.
                    # A wrong-profile cargo/swift figure names its own
                    # mode, so it fails here directly.
                    if (
                        self._CARGO_FIGURE.search(line) is not None
                        or _cargo_bad
                        or self._GENERIC_WRONG_MODE.search(line) is not None
                    ):
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                        continue
                    figure = self._TIMED.search(line)
                    if figure is None:
                        continue
                else:
                    continue
            # Wrong-mode C compile carrying a figure: a timed
            # ``cc -O0``/``-Os``/``-O1`` (or bare ``cc``, which defaults
            # to ``-O0``) over ``unshare_runner`` / the unoptimized gates
            # measures a different compile than the shipped ``-O2``.
            # The last ``-O`` token wins, so ``-O0 … -O2`` stays clean.
            # Only a timed line counts (shell ``time``, ``perf``,
            # ``hyperfine``, ``-ftime-*``): the plain gate recipes,
            # ``make help`` text and prose naming the modes take no
            # figure and stay clean. A timed gate target
            # (``time make c-unoptimized-check``) is wrong-mode by
            # target name alone. C lines are never Python figures, so
            # the Python ``-O`` scans below must not re-read a shipped
            # ``-O2`` as ``python -O``.
            _cfig = figure.group(0)
            _is_c_line = (
                _cfig.startswith(("unshare_runner", "c-"))
                # Any timed unix-cc compile of a C source, not only
                # the shipped helper: downstream C compiles at the
                # shipped /O2/Release defaults (buildsys/cmake_tc),
                # so a timed ``cc -O0 foo.c`` (no figure token, no
                # helper name) priced a build nobody ships while
                # reading clean. Only a timed line with a real
                # driver here counts; the cc scan below still
                # requires the last -O token to be exactly -O2.
                or (_is_timed and _cc_any is not None and self._C_EXT.search(line) is not None)
                or (
                    self._UNSHARE_NAME.search(line) is not None
                    and self._CC_SHORT.search(line) is not None
                )
                # A wrapper-first gate target (``hyperfine 'make
                # c-unoptimized-check'``, ``perf stat -- make
                # c-sanitizer-check`` / ``make c-fast``) matches the
                # wrapper figure first, never the gate target, so the
                # shapes above never classified it as a C line and the
                # timed wrong-mode compile read clean.
                or self._C_GATE.search(line) is not None
            )
            if _is_c_line:
                if _is_timed:
                    # ``$(CC)``/``${CC}`` spell the compiler without a
                    # literal driver name: anchor the flag scan there
                    # too, so a timed wrong-mode ``$(CC) -O0`` fails
                    # instead of reading as a no-compiler gate target.
                    _cc = _cc_any if _cc_any is not None else self._CC_ANY.search(line)
                    if _cc is None:
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                        continue
                    _seg = line[_cc.start() :]
                    _modes = list(self._C_ANY_MODE.finditer(_seg))
                    _shipped = list(self._C_SHIPPED_MODE.finditer(_seg))
                    # Last ``-O`` token wins; shipped only when it is
                    # ``-O2``. No token at all is the compiler default
                    # (``-O0``), also wrong-mode for a figure.
                    if not _modes or not _shipped or _modes[-1].start() != _shipped[-1].start():
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                        continue
                    # Instrumentation changes the built code just as
                    # much as -O: a timed -O2 compile carrying
                    # sanitizers/coverage/profiling flags prices a
                    # build nobody ships (shipped flags: -O2 + the
                    # object hardening set, compiler/unshare.py).
                    # -fsanitize=* at any -O, -pg, --coverage/-fprofile-*,
                    # -finstrument-functions, -ftest-coverage fail
                    # closed. The helper also needs every flag in
                    # ``_SHIPPED_HELPER_OBJECT_FLAGS`` (and must not
                    # carry an undo from ``_SHIPPED_HELPER_UNDO``);
                    # fortify alone on a timed -O2 of
                    # ``unshare_runner`` is not the shipped compile.
                    if self._C_INSTRUMENTED.search(_seg):
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                        continue
                    if self._helper_missing_shipped_hardening(line, _seg):
                        hits.append(f"{path}:{lineno}: {line.strip()}")
                        continue
                continue
            # Explicit ``-O`` counts only in the command prefix before
            # the figure token: docs lines append explanatory prose
            # naming ``python -O`` after a standard-pinned recipe
            # (``env -u PYTHONOPTIMIZE python -m cProfile ...`` +
            # "``python -O`` strips asserts"), and that prose is not a
            # command. Scanning the whole line flagged the pinned
            # recipe; scanning only the prefix keeps the refusal
            # (``env -u PYTHONOPTIMIZE python -O ...``) caught.
            if self._EXPLICIT_OPT.search(line[: figure.start()]) or self._OPT_BEFORE_FIGURE.search(
                line[: figure.start()]
            ):
                hits.append(f"{path}:{lineno}: {line.strip()}")
                continue
            # External profilers carry the timed command after ``--``,
            # so an explicit ``-O`` sits after the figure token
            # (``py-spy record -- python -O ...``): scan the segment
            # after the first ``--`` following the figure for the same
            # flag shapes. Only for those profilers: a cProfile/bench
            # line's later ``--`` is a flag of the timed command
            # itself (``--target ...``), and prose naming ``python
            # -O`` after it is not a command.
            # ``perf``/``hyperfine`` wrap the timed command the same
            # way (``perf stat -- python -O ...``,
            # ``hyperfine 'python -O ...'``): their ``-O`` also sits
            # after the figure token, so scan their tail too. A
            # ``python -O`` shape anywhere after the figure counts
            # (``python -B -O`` included); a perf flag such as
            # ``-o``/``--output`` or prose naming ``-O`` without an
            # interpreter stays clean.
            # Module-figure tail: ``-O`` after ``-m timeit`` /
            # ``-m cProfile`` / ``-m profile`` sits past the token the
            # prefix scan looks at, so ``python -m timeit -O 'x=1'``
            # timed shipped code optimized while reading clean. A
            # trailing ``-O`` in the timed statement string itself is
            # part of its text, not this command's flag, only when it
            # follows the statement; the flag shape matches a bare
            # token directly after the module options.
            _mod = self._OPT_AFTER_MODULE_FIGURE.search(line)
            if _mod is not None:
                # Only the command segment counts: cut at the first
                # quote (timed statement text / hyperfine wrapper
                # text), ``#`` comment, or prose separator so docs
                # explaining "``python -O`` strips asserts" after a
                # pinned recipe stay clean, while a bare flag token
                # of this command still fails. A hyperfine-wrapped
                # ``-m timeit -O`` sits inside single quotes: the
                # wrapper's own tail scan below does not see a flag
                # after ``timeit``, so also scan inside one level of
                # outer quotes when the segment before the quote
                # names hyperfine/perf wrapping this module.
                _seg = line[_mod.start() :]
                _cut = len(_seg)
                for _sepch in ("'", '"', "#", "`"):
                    _at = _seg.find(_sepch)
                    if _at >= 0:
                        _cut = min(_cut, _at)
                _cmd = _seg[:_cut]
                if self._OPT_AFTER_MODULE_FIGURE.search(_cmd):
                    hits.append(f"{path}:{lineno}: {line.strip()}")
                    continue
                _prefix = line[: _mod.start()]
                if (
                    "hyperfine" in _prefix or "perf" in _prefix
                ) and self._OPT_AFTER_MODULE_FIGURE.search(_seg):
                    hits.append(f"{path}:{lineno}: {line.strip()}")
                    continue
            _wrapped = _WRAPPED_FIGURE_RE.match(line[figure.start() :])
            if _wrapped and self._EXPLICIT_OPT_TAIL.search(line[figure.start() :]):
                hits.append(f"{path}:{lineno}: {line.strip()}")
                continue
            if not _PROFILER_FIGURE_RE.match(line[figure.start() :]):
                sep = -1
            else:
                sep = line.find("--", figure.start())
            if sep >= 0 and self._EXPLICIT_OPT_TAIL.search(line[sep:]):
                hits.append(f"{path}:{lineno}: {line.strip()}")
                continue
            # ``xargs`` appends its input at the end of the command it
            # runs, so a figure token feeding it through a pipe sits
            # before an explicit ``-O`` that no ``--`` separates the
            # two: ``echo tools/bench_hotpaths.py | xargs python -O``
            # ran the runner optimized while the prefix scan (figure
            # first) and the ``--`` tail scan never saw the flag. Scan
            # the tail from an ``xargs`` invocation for the same
            # explicit-``-O`` shapes; a standard ``xargs python``
            # bench stays clean.
            _xargs = _XARGS_RE.search(line[figure.start() :])
            if _xargs is not None and self._EXPLICIT_OPT_TAIL.search(
                line[figure.start() + _xargs.start() :]
            ):
                hits.append(f"{path}:{lineno}: {line.strip()}")
                continue
            if _PROFILER_CMD_RE.match(line[figure.start() :]):
                # External profilers name the timed command as their
                # first operand, with or without ``--`` (``memray run
                # python -O x.py``, ``viztracer -o out.json python -O
                # x.py``, ``pyinstrument -o out.html python -O x.py``:
                # only scalene/py-spy/viztracer spellings take ``--``,
                # the rest take the command positionally). The tail
                # scan from ``--`` never saw the no-separator forms.
                _tail_from = sep if sep >= 0 else figure.start()
                if self._EXPLICIT_OPT_TAIL.search(line[_tail_from:]) or (
                    self._EXPLICIT_OPT.search(line[_tail_from:])
                    or self._OPT_BEFORE_FIGURE.search(line[_tail_from:])
                ):
                    hits.append(f"{path}:{lineno}: {line.strip()}")
                    continue
            # Any assignment CPython reads as optimized (not only
            # =[1-9]: yes/false/0junk/... optimize too) fails unless a
            # standard pin (env -u / =0-value / unset) follows it. An
            # optimized mode exported on an earlier line inherits the
            # same way: the figure line needs its own standard pin.
            if _pythonoptimize_mode(line) == "optimized":
                _last = line.rfind("PYTHONOPTIMIZE")
                pin = self._STANDARD_PIN.search(line, _last + len("PYTHONOPTIMIZE"))
                if pin is None:
                    hits.append(f"{path}:{lineno}: {line.strip()}")
            elif (
                exported_mode == "optimized"
                and _pythonoptimize_mode(line) != "standard"
                and self._STANDARD_PIN.search(line) is None
            ):
                hits.append(f"{path}:{lineno}: {line.strip()}")
        return hits

    @pytest.mark.parametrize(
        ("label", "probe_text", "expected"),
        [
            # Regression pins for shapes the old per-line ``-[OO]\b`` scan let through:
            # ``-OO``, a flag split onto a continuation line, and a standard pin followed
            # by an explicit ``-O`` (the pin does not undo the flag). A standard-pinned
            # recipe and a commented-out one stay clean.
            pytest.param(
                "doubled_and_split_optimized_flags",
                (
                    "python3 -OO -m cProfile -o x .venv/bin/rebrew status\n"
                    "python -O \\\n"
                    "  tools/bench_hotpaths.py --json\n"
                    "env -u PYTHONOPTIMIZE python -O tools/bench_hotpaths.py\n"
                    "PYTHONOPTIMIZE=1 python tools/bench_perf10_matcher.py --json\n"
                    "PYTHONOPTIMIZE=0 hyperfine '.venv/bin/rebrew status'\n"
                    "# python -O tools/bench_hotpaths.py (comment, never runs)\n"
                ),
                4,
            ),
            # Regression pin for the split-assignment shape: an exported optimized
            # assignment on its own line sets the mode for every later figure line in the
            # file, unseen by the per-line scan. A standard pin on the figure line itself
            # wins for that command (``=0`` prefix or ``env -u``), and ``unset`` clears
            # the inherited mode for the lines after it.
            pytest.param(
                "exported_optimized_assignment",
                (
                    "export PYTHONOPTIMIZE=1\n"
                    "python tools/bench_hotpaths.py --json\n"
                    "PYTHONOPTIMIZE=0 python tools/bench_hotpaths.py --json\n"
                    "env -u PYTHONOPTIMIZE python tools/bench_hotpaths.py --json\n"
                    "unset PYTHONOPTIMIZE\n"
                    "python tools/bench_hotpaths.py --json\n"
                    "export PYTHONOPTIMIZE=0\n"
                    "python tools/bench_hotpaths.py --json\n"
                ),
                1,
            ),
            # Regression pin for the allexport respelling: ``set -a`` /
            # ``set -o allexport`` exports a bare assignment (verified:
            # child sees optimize=1), so it inherits like ``export``;
            # a bare assignment with allexport off, or before the toggle
            # on the same line, never reaches the environment. Once
            # exported a variable stays exported, so a bare ``=0`` after
            # ``set +a`` clears it, and ``unset`` clears it too.
            pytest.param(
                "allexport_optimized_assignment",
                (
                    "set -a\n"
                    "PYTHONOPTIMIZE=1\n"
                    "python tools/bench_hotpaths.py --json\n"
                    "set +a\n"
                    "PYTHONOPTIMIZE=0\n"
                    "python tools/bench_hotpaths.py --json\n"
                    "set -o allexport\n"
                    "PYTHONOPTIMIZE=1\n"
                    "python tools/bench_hotpaths.py --json\n"
                    "unset PYTHONOPTIMIZE\n"
                    "python tools/bench_hotpaths.py --json\n"
                    "set +o allexport\n"
                    "PYTHONOPTIMIZE=1\n"
                    "python tools/bench_hotpaths.py --json\n"
                    "PYTHONOPTIMIZE=1; set -a\n"
                    "python tools/bench_hotpaths.py --json\n"
                    "set -a; PYTHONOPTIMIZE=1; python tools/bench_hotpaths.py --json\n"
                ),
                3,
            ),
            # A versioned interpreter, a ``uv run`` prefix, and ``-m timeit`` run the same
            # optimized code as ``python -O`` bench: each must fail closed. A standard
            # ``uv run`` bench stays clean (uv run alone selects no mode; the runner
            # refuses -O itself).
            pytest.param(
                "versioned_uv_and_timeit_spellings",
                (
                    "python3.15 -O tools/bench_hotpaths.py --json\n"
                    ".venv/bin/python3.15 -O -m cProfile x .venv/bin/rebrew status\n"
                    "uv run python -O tools/bench_hotpaths.py --json\n"
                    "python -m timeit -s 'import rebrew.status' 'rebrew.status()'\n"
                    "PYTHONOPTIMIZE=1 python -m timeit -s x rebrew\n"
                    "uv run --frozen python tools/bench_hotpaths.py --json\n"
                    "PYTHONOPTIMIZE=0 python -m timeit -s x rebrew\n"
                ),
                4,
            ),
            # ``python -O -m timeit 'pass'`` timed shipped code under -O while the figure
            # shape required ``python -m timeit`` adjacently, so an optimized flag, a
            # path/versioned interpreter, or a ``uv run`` prefix each slipped through. Any
            # timeit spelling now counts; standard-mode ones stay clean.
            pytest.param(
                "bare_timeit_under_optimized_flags",
                (
                    "python -O -m timeit 'pass'\n"
                    ".venv/bin/python -O -m timeit 'pass'\n"
                    "uv run python -O -m timeit 'pass'\n"
                    "python -m timeit 'pass'\n"
                    "PYTHONOPTIMIZE=0 python -m timeit 'pass'\n"
                ),
                3,
            ),
            # Coverage counts are figures a floor gate reads: a bare slipcover/pytest
            # spelling under -O strips asserts and undercounts shipped code with no runner
            # refusal between recipe and figure (coverage_shards refuses only its own
            # entry). Explicit -O and PYTHONOPTIMIZE=1 fail closed; a standard pin
            # executed before the figure stays clean.
            pytest.param(
                "slipcover_and_coverage_spellings",
                (
                    "python -O -m slipcover --json cov.json -m pytest\n"
                    "PYTHONOPTIMIZE=1 python -m slipcover --json cov.json -m pytest\n"
                    "uv run python -O -m slipcover --json cov.json -m pytest\n"
                    "PYTHONOPTIMIZE=1 python tools/coverage_shards.py --fail-under 85\n"
                    "env -u PYTHONOPTIMIZE python -m slipcover --json cov.json -m pytest\n"
                    "PYTHONOPTIMIZE=0 python tools/coverage_shards.py --fail-under 85\n"
                ),
                4,
            ),
            # ``-O`` after an unrelated flag (``-B``, ``-X dev``, a pin chain) ran
            # optimized while the adjacent-only shape matched nothing: the flag need not
            # sit next to the interpreter for the interpreter to strip asserts. Standard
            # spellings and a lowercase ``-o`` output path stay clean.
            pytest.param(
                "nonadjacent_optimized_flags",
                (
                    "python -B -O tools/bench_hotpaths.py --json\n"
                    "python -X dev -O tools/bench_hotpaths.py --json\n"
                    "python -u -O -m cProfile x y\n"
                    ".venv/bin/python -B -O tools/bench_perf10_matcher.py --json\n"
                    "uv run --frozen python -B -O tools/bench_hotpaths.py --json\n"
                    "env -u PYTHONOPTIMIZE python -B -O tools/bench_hotpaths.py --json\n"
                    "python -B tools/bench_hotpaths.py --json\n"
                    "python -m cProfile -o out.prof x\n"
                    "uv run --frozen python tools/bench_hotpaths.py --json\n"
                ),
                6,
            ),
            # A bench runner or profiler the closed name list never named
            # (``bench_newthing.py``, ``-m py_spy``/``memray``/``scalene``/
            # ``line_profiler``, ``pytest --benchmark-only``) timed shipped code under
            # ``-O`` while matching no figure shape; an external profiler putting ``-O``
            # after ``--`` (``py-spy record -- python -O``) put the flag after the figure
            # token where the prefix scan never looks. Standard spellings stay clean.
            pytest.param(
                "new_bench_and_profiler_spellings",
                (
                    "python -O tools/bench_newthing.py\n"
                    "python -O -m py_spy record -- x\n"
                    "py-spy record -- python -O x.py\n"
                    "PYTHONOPTIMIZE=1 py-spy record -- rebrew status\n"
                    "python -O -m pytest tests/ --benchmark-only\n"
                    "python -O -m memray run x.py\n"
                    "python -O -m scalene x.py\n"
                    "python -O -m line_profiler x.py\n"
                    "python tools/bench_newthing.py\n"
                    "py-spy record -- rebrew status\n"
                    "PYTHONOPTIMIZE=0 py-spy record -- rebrew status\n"
                    "python -m pytest tests/ --benchmark-only\n"
                ),
                8,
            ),
            # ``perf``/``hyperfine`` carry the timed command after the figure token
            # (``perf stat -- python -O ...``, ``hyperfine 'python -B -O ...'``), so the
            # prefix scan never saw the ``-O``; ``pyinstrument`` took the same figure with
            # no runner refusal and matched no closed name. Standard perf/hyperfine
            # recipes and prose naming ``-O`` stay clean.
            pytest.param(
                "wrapped_and_pyinstrument_spellings",
                (
                    "perf stat -- python -O tools/bench_hotpaths.py --json\n"
                    "perf stat -- python -O -m cProfile x.py\n"
                    "hyperfine 'python -O tools/bench_hotpaths.py'\n"
                    "hyperfine 'python -B -O tools/bench_hotpaths.py'\n"
                    "perf stat -- python -X dev -O tools/bench_hotpaths.py --json\n"
                    "hyperfine 'python -X dev -O tools/bench_hotpaths.py'\n"
                    "hyperfine 'python -X dev -OO tools/bench_hotpaths.py'\n"
                    "perf stat -- uv run python -X dev -O tools/bench_hotpaths.py\n"
                    "python -O -m pyinstrument x.py\n"
                    "pyinstrument -- python -O x.py\n"
                    "perf stat -e instructions:u -- rebrew status\n"
                    "hyperfine '.venv/bin/rebrew status'\n"
                    "hyperfine --runs 3 'rebrew status'  # -O strips asserts\n"
                    "perf record -o /tmp/perf.data -- .venv/bin/rebrew lint --json\n"
                    "perf stat -- python -X dev tools/bench_hotpaths.py --json\n"
                    "perf stat -- python tools/tool.py -O out\n"
                ),
                10,
            ),
            # External profilers name the timed command as first operand with no ``--``
            # separator (``memray run python -O x.py``, ``viztracer -o out.json python -O
            # x.py``, ``pyinstrument -o out.html python -O x.py``): the ``--``-anchored
            # tail scan never saw the ``-O`` and an optimized-mode figure stood in for
            # shipped standard mode. ``viztracer`` joins the closed figure list (it
            # matched nothing before). Standard spellings stay clean.
            pytest.param(
                "no_separator_profiler_spellings",
                (
                    "viztracer --output_file out.json python -O x.py\n"
                    "viztracer python -O x.py\n"
                    "viztracer -- python -O x.py\n"
                    "pyinstrument -o out.html python -O x.py\n"
                    "memray run python -O x.py\n"
                    "scalene python -O x.py\n"
                    "line_profiler -o out.lprof python -O x.py\n"
                    "viztracer -o out.json python x.py\n"
                    "pyinstrument -o out.html python x.py\n"
                    "memray run python x.py\n"
                    "scalene python x.py\n"
                    "line_profiler -o out.lprof python x.py\n"
                ),
                7,
            ),
            # A timed compile of the shipped C helper at other than its shipped ``-O2``
            # + object hardening (``compiler/unshare.py`` / ``c_compile_cost``) records
            # a compile cost nobody ships: ``time cc -O0``/bare ``cc`` (``-O0`` by
            # default)/``-Os``/``-O1`` sanitizer, ``hyperfine``/``perf`` wrappers,
            # ``-ftime-report``, ``time make c-unoptimized-check``, and a timed ``-O2``
            # of ``unshare_runner`` missing the hardening set all slipped the
            # Python-only figure scan (no ``bench_``/``cProfile`` token). The plain
            # gate recipes, ``make help`` text and full shipped-hardening timings stay
            # clean; a later ``-O2`` wins over an earlier ``-O0`` (last flag applies).
            pytest.param(
                "wrong_mode_c_compile_times",
                (
                    "time cc -O0 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc src/rebrew/compiler/unshare_runner.c -o /tmp/x\n"
                    "time cc -Os src/rebrew/compiler/unshare_runner.c -o /tmp/x\n"
                    "time gcc -O1 src/rebrew/compiler/unshare_runner.c -o /tmp/x\n"
                    "time make c-unoptimized-check\n"
                    "time make c-fast\n"
                    "hyperfine 'cc -O0 src/rebrew/compiler/unshare_runner.c'\n"
                    "perf stat -- cc -O0 src/rebrew/compiler/unshare_runner.c\n"
                    "cc -O0 -ftime-report -c src/rebrew/compiler/unshare_runner.c\n"
                    "time cc -O2 -O0 src/rebrew/compiler/unshare_runner.c -o /tmp/x\n"
                    "time cc -O2 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "hyperfine 'cc -O2 src/rebrew/compiler/unshare_runner.c'\n"
                    "time cc -O2 -U_FORTIFY_SOURCE -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time make c-optimized-check\n"
                    "time cc -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "hyperfine 'cc -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection src/rebrew/compiler/unshare_runner.c'\n"
                    "cc -O2 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "make c-unoptimized-check\n"
                    "make c-fast\n"
                    "cc -O0 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc -O0 -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection src/rebrew/compiler/unshare_runner.c -o /tmp/x\n"
                ),
                13,
            ),
            # The last ``-O`` token wins, so a trailing ``-O3``/``-Ofast``/ ``-Og``/bare
            # ``-O`` after a shipped ``-O2`` timed a compile cost nobody ships while the
            # earlier ``-O2`` read clean; the wrong-mode scan named only ``0|1|s|z``. A
            # backslash-escaped ``\time`` (bypassing the shell keyword) and a ``$(CC)``
            # compiler spelling likewise slipped the timed-line match. Shipped ``-O2``
            # + object-hardening spellings in each wrapper stay clean.
            pytest.param(
                "trailing_wrong_mode_c_flags",
                (
                    "time cc -O2 -O3 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc -O2 -Ofast -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc -O2 -Og -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc -O2 -O -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc -O3 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time $(CC) -O0 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time ${CC} -O0 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "\\time cc -O0 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "\\time -p cc -O0 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time $(CC) -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time ${CC} -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "\\time cc -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time -p cc -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                ),
                9,
            ),
            # A wrapper-first timing (``hyperfine 'make c-unoptimized-check'``, ``perf
            # stat -- make c-sanitizer-check`` / ``make c-fast``) matched the
            # ``hyperfine``/``perf`` figure first, never the gate target, so the
            # C-line classification (first figure token / ``cc`` + source) missed
            # it and a wrong-mode compile cost read clean. ``c-fast`` is the -O0
            # edit loop: timing it stood in for shipped ``-O2`` the same way.
            # The shipped ``c-optimized-check`` wrapper and the untimed gate runs
            # stay clean.
            pytest.param(
                "wrapped_wrong_mode_gate_targets",
                (
                    "hyperfine --runs 1 'make c-unoptimized-check'\n"
                    "hyperfine --runs 1 make c-unoptimized-check\n"
                    "perf stat -e instructions:u -- make c-unoptimized-check\n"
                    "hyperfine 'make c-sanitizer-check'\n"
                    "hyperfine 'make c-fast'\n"
                    "time make c-fast\n"
                    "perf stat -- make c-fast\n"
                    "hyperfine 'make c-optimized-check'\n"
                    "perf stat -- make c-optimized-check\n"
                    "make c-unoptimized-check\n"
                    "make c-sanitizer-check\n"
                    "make c-fast\n"
                ),
                7,
            ),
            # CPython reads PYTHONOPTIMIZE with atoi: any non-empty value that is not
            # exactly zeros (optional leading whitespace/sign, nothing trailing)
            # optimizes. The old `=[1-9]` / `=0` shapes read
            # `yes`/`false`/`0junk`/`0.5`/`0x0` as standard, so an ambient optimized
            # assignment timed shipped code unseen. `00`/`+0`/`" 0"`/empty stay standard.
            # The stdlib `-m profile` tracer takes the same figure with no runner refusal;
            # an explicit `-O` before it must fail while the pinned form stays clean.
            pytest.param(
                "nonnumeric_pythonoptimize_and_stdlib_profile",
                (
                    "PYTHONOPTIMIZE=yes python tools/bench_hotpaths.py\n"
                    "PYTHONOPTIMIZE=false python tools/bench_hotpaths.py\n"
                    "PYTHONOPTIMIZE=0junk python tools/bench_hotpaths.py\n"
                    "PYTHONOPTIMIZE=0.5 python tools/bench_hotpaths.py\n"
                    "PYTHONOPTIMIZE=0 python tools/bench_hotpaths.py\n"
                    "PYTHONOPTIMIZE=00 python tools/bench_hotpaths.py\n"
                    "PYTHONOPTIMIZE=+0 python tools/bench_hotpaths.py\n"
                    "python -O -m profile -o x.out y.py\n"
                    ".venv/bin/python -O -m profile y.py\n"
                    "env -u PYTHONOPTIMIZE python -m profile y.py\n"
                    "PYTHONOPTIMIZE=0 python -m profile y.py\n"
                    "python -m profile y.py\n"
                ),
                6,
            ),
            # Instrumentation changes the built code like -O does: a timed -O2 compile
            # carrying sanitizers/coverage/-pg prices a build nobody ships (shipped helper
            # flags: -O2 + object hardening). The full shipped-hardening compile stays
            # clean; a timed -O2 of the helper without that set fails closed too.
            pytest.param(
                "instrumented_shipped_mode_c_times",
                (
                    "time cc -O2 -fsanitize=address -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc -O2 --coverage -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc -O2 -pg -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "hyperfine 'cc -O2 -fsanitize=undefined src/rebrew/compiler/unshare_runner.c'\n"
                    "time cc -O2 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                ),
                5,
            ),
            # Shipped MSVC mode is /O2 / CMAKE_BUILD_TYPE=Release (buildsys/cmake_tc
            # defaults an omitted type to Release): a timed cl /Od, a trailing /Od after
            # /O2, /GL or /Zi, a --config Debug build, or a REBREW_DEBUG_INFO=ON configure
            # prices a build nobody ships. A bare timed --build after ON inherits that
            # posture (CMake cache would keep it) until an OFF configure clears it.
            # The shipped spellings, an untimed Debug build, and prose stay clean.
            pytest.param(
                "timed_msvc_and_cmake_wrong_mode",
                (
                    "time cl /O2 /MDd src/rebrew/compiler/unshare_runner.c\n"
                    "time cl /O2 /RTC1 src/rebrew/compiler/unshare_runner.c\n"
                    "time cl /Od src/rebrew/compiler/unshare_runner.c\n"
                    "time cl src/rebrew/compiler/unshare_runner.c\n"
                    "time cl /O2 /Od src/rebrew/compiler/unshare_runner.c\n"
                    "time cl /O2 /GL src/rebrew/compiler/unshare_runner.c\n"
                    "hyperfine 'cl /O2 /Zi src/rebrew/compiler/unshare_runner.c'\n"
                    "time rebrew build driver cl -- /Od x.c\n"
                    "time cmake --build build --config Debug\n"
                    "time cmake --build build --config RelWithDebInfo\n"
                    "time cmake -B build -DREBREW_DEBUG_INFO=ON && cmake --build build\n"
                    "time cl /Od /O2 src/rebrew/compiler/unshare_runner.c\n"
                    "time cl /O2 src/rebrew/compiler/unshare_runner.c\n"
                    "time rebrew build driver cl -- /O2 x.c\n"
                    "time cmake --build build --config Release\n"
                    "time cmake --build build\n"
                    "time cmake -B build -DREBREW_DEBUG_INFO=OFF && cmake --build build\n"
                    "cmake --build build --config Debug\n"
                    "the compile ran unoptimized at /Od (prose, no figure)\n"
                ),
                12,
            ),
            # Two respellings read clean: a timed configure+build named its mode by
            # ``-DCMAKE_BUILD_TYPE=Debug`` (the --build-line scan never saw the configure)
            # and a timed generic ``cc -O0 foo.c`` named no figure token and no shipped
            # helper. Both price a build nobody ships (shipped: Release / -O2). Shipped
            # spellings, an untimed Debug configure, and a later -DRelease override stay
            # clean.
            pytest.param(
                "timed_cmake_type_and_generic_cc_wrong_mode",
                (
                    "time cmake -B build -DCMAKE_BUILD_TYPE=Debug && cmake --build build\n"
                    "hyperfine 'cmake -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo && cmake --build build'\n"
                    "time cmake -DCMAKE_BUILD_TYPE=MinSizeRel -B build\n"
                    "time cc -O0 -c foo.c -o foo.o\n"
                    "time cc -c foo.c -o foo.o\n"
                    "time ccache cc -O3 -c foo.c -o foo.o\n"
                    "time clang -Os -c foo.cpp -o foo.o\n"
                    "time gcc -O2 -fsanitize=address -c foo.c -o foo.o\n"
                    "time cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build\n"
                    "time cmake -B build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_BUILD_TYPE=Release\n"
                    "time cc -O2 -c foo.c -o foo.o\n"
                    "time cc -O0 -O2 -c foo.c -o foo.o\n"
                    "cmake -B build -DCMAKE_BUILD_TYPE=Debug && cmake --build build\n"
                    "cc -O0 -c foo.c -o foo.o\n"
                ),
                8,
            ),
            # Three respellings read clean: ``coverage run`` (bare or ``-m coverage run``)
            # took the same figure as the pinned slipcover spelling with no runner refusal
            # between recipe and number, ``g++``/``c++`` timed compiles named no C driver
            # the scan knew, and ``-flto``/``-fcoverage-mapping`` at ``-O2`` changed the
            # built code like a sanitizer. The Makefile's own ``g++ -O2`` objconv build
            # line (untimed) and a pinned ``coverage run`` stay clean.
            pytest.param(
                "coverage_run_cpp_drivers_and_lto",
                (
                    "python -O -m coverage run -m pytest tests/\n"
                    "PYTHONOPTIMIZE=1 python -m coverage run x.py\n"
                    "coverage run python -O x.py\n"
                    "python -O -m coverage run -m pytest tests/ --benchmark-only\n"
                    "time g++ -O0 -c foo.cpp -o foo.o\n"
                    "time c++ -O0 -c foo.cpp -o foo.o\n"
                    "time g++ -O2 -fsanitize=address -c foo.cpp -o foo.o\n"
                    "time cc -O2 -flto=auto -c foo.c -o foo.o\n"
                    "time cc -O2 -fcoverage-mapping -c foo.c -o foo.o\n"
                    "g++ -O2 -c foo.cpp -o foo.o\n"
                    "PYTHONOPTIMIZE=0 python -m coverage run -m pytest tests/\n"
                    "env -u PYTHONOPTIMIZE python -m coverage run x.py\n"
                    "python -m coverage run x.py\n"
                    "the local coverage run spent 290 s (prose, no mode)\n"
                ),
                9,
            ),
            # Two respellings read clean: a timed C++ compile named its source
            # ``foo.cc``/``foo.C``/``foo.cxx``/``foo.cp``, which the ``\.c(?:pp)?\b``
            # shape never matched (no boundary after ``c``/``cpp`` where the next char is
            # ``c``/``x``/``p``), and a ``declare -x``/``typeset -x`` optimized export set
            # the mode for later figure lines unseen by the ``export``-only tracking (a
            # bare ``declare`` after them still inherits the exported optimized mode:
            # reassignment keeps the export attribute). Shipped ``-O2`` spellings in each
            # extension stay clean.
            pytest.param(
                "cpp_extensions_and_declare_export",
                (
                    "time cc -O0 -c foo.cc\n"
                    "time cc -O0 -c foo.C\n"
                    "time cc -O0 -c foo.cxx\n"
                    "time cc -O0 -c foo.cp\n"
                    "hyperfine 'cc -O0 -c foo.cc'\n"
                    "time cc -O2 -c foo.cc\n"
                    "time cc -O2 -c foo.C\n"
                    "cc -O0 -c foo.cc\n"
                    "declare -x PYTHONOPTIMIZE=1\n"
                    "python tools/bench_hotpaths.py --json\n"
                    "typeset -x PYTHONOPTIMIZE=1\n"
                    "python tools/bench_hotpaths.py --json\n"
                    "declare PYTHONOPTIMIZE=1\n"
                    "python tools/bench_hotpaths.py --json\n"
                ),
                8,
            ),
            # Typed/boolean CMake spellings read clean: ``:STRING=Debug``,
            # ``-DREBREW_DEBUG_INFO:BOOL=ON``/``=on``/``=true``, a quoted ``--config
            # "Debug"``, and a ``$(CXX)`` timed compile each priced an unshipped build
            # whole. A typed Release configure after ON still inherits debug-info until
            # an OFF clears it (CMake cache would keep ON). Shipped spellings
            # (``:BOOL=OFF``, quoted Release, a later ``=OFF`` override) stay clean.
            pytest.param(
                "typed_cmake_and_cxx_driver_spellings",
                (
                    "time cmake -B build -DCMAKE_BUILD_TYPE:STRING=Debug && cmake --build build\n"
                    "time cmake -B build -DREBREW_DEBUG_INFO:BOOL=ON && cmake --build build\n"
                    "time cmake -B build -DREBREW_DEBUG_INFO=on && cmake --build build\n"
                    "time cmake -B build -DREBREW_DEBUG_INFO=true && cmake --build build\n"
                    'time cmake --build build --config "Debug"\n'
                    "time $(CXX) -O0 -c foo.cpp -o foo.o\n"
                    "time ${CXX} -O3 -c foo.cpp -o foo.o\n"
                    "time cmake -B build -DCMAKE_BUILD_TYPE:STRING=Release && cmake --build build\n"
                    "time cmake -B build -DREBREW_DEBUG_INFO:BOOL=OFF && cmake --build build\n"
                    "time cmake -B build -DREBREW_DEBUG_INFO=ON -DREBREW_DEBUG_INFO=OFF && cmake --build build\n"
                    'time cmake --build build --config "Release"\n'
                    "time $(CXX) -O2 -c foo.cpp -o foo.o\n"
                ),
                8,
            ),
            # Debug-info emission changes compile cost like -O does (the shipped helper
            # builds -O2 with -s and no -g, compiler/ unshare.py; MSVC shipped mode is /O2
            # without /Zi): a timed -O2 compile carrying -g/-g3/-ggdb/-gsplit-dwarf prices
            # DWARF work the shipped build never pays, and the unix scan named no -g
            # spelling at all while the MSVC scan named /Zi//Z7 but not /DEBUG (linker PDB
            # emission) or /Fd. Plain shipped -O2 compiles (no -g) and prose naming
            # -g/-DEBUG stay clean.
            pytest.param(
                "timed_debug_info_spellings",
                (
                    "time cc -O2 -g -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc -O2 -g3 -c foo.c -o /tmp/x.o\n"
                    "time cc -O2 -ggdb -c foo.c -o /tmp/x.o\n"
                    "time cc -O2 -gsplit-dwarf -c foo.c -o /tmp/x.o\n"
                    "hyperfine 'cc -O2 -g -c foo.c'\n"
                    "time cl /O2 /DEBUG src/rebrew/compiler/unshare_runner.c\n"
                    "time cl /O2 /DEBUG:FULL foo.c\n"
                    "time cc -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fcf-protection -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
                    "time cc -O2 -c foo.c -o /tmp/foo.g.o\n"
                    "time cl /O2 src/rebrew/compiler/unshare_runner.c\n"
                    "the compile added -g debug info at /DEBUG (prose, no figure)\n"
                ),
                7,
            ),
            # A timed configure prices its CMAKE flags variable like its build type:
            # release flags at ``-O0``, a typed ``:STRING=-O0``, a quoted
            # ``"-O0 -g"`` and an MSVC ``/Od`` value all compile
            # a mode nobody ships (Release defaults /O2; shipped helper is ``-O2``), while
            # the scan named only CMAKE_BUILD_TYPE/REBREW_DEBUG_INFO. Flag values
            # persist across lines like the CMake cache: clearing only
            # CMAKE_C_FLAGS_RELEASE leaves an earlier CMAKE_CXX_FLAGS=-g in
            # force, so those later timed builds stay wrong-mode until every
            # wrong-mode flags variable is reset. A full shipped/empty reset,
            # linker flags alone, and untimed configures stay clean.
            pytest.param(
                "timed_cmake_flags_wrong_mode",
                (
                    "time cmake -B build -DCMAKE_C_FLAGS_RELEASE=-O0 && cmake --build build\n"
                    "time cmake -B build -DCMAKE_CXX_FLAGS:STRING=-O0 && cmake --build build\n"
                    'time cmake -B build -DCMAKE_C_FLAGS="-O0 -g" && cmake --build build\n'
                    "time cmake -B build -DCMAKE_C_FLAGS_RELEASE=/Od && cmake --build build\n"
                    'time cmake -B build -DCMAKE_C_FLAGS_RELEASE="/O2 /Zi" && cmake --build build\n'
                    "time cmake -B build -DCMAKE_CXX_FLAGS=-g && cmake --build build\n"
                    "time cmake -B build -DCMAKE_C_FLAGS_RELEASE=-O0 -DCMAKE_C_FLAGS_RELEASE=-O2 && cmake --build build\n"
                    "time cmake -B build -DCMAKE_C_FLAGS_RELEASE=-O2 && cmake --build build\n"
                    "time cmake -B build -DCMAKE_C_FLAGS_RELEASE=/O2 && cmake --build build\n"
                    "time cmake -B build -DCMAKE_C_FLAGS_RELEASE=-O0 -DCMAKE_C_FLAGS_RELEASE= && cmake --build build\n"
                    "time cmake -B build -DCMAKE_EXE_LINKER_FLAGS=-O0 && cmake --build build\n"
                    "time cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build\n"
                    "time cmake -B build -DCMAKE_C_FLAGS= -DCMAKE_C_FLAGS_RELEASE=-O2 -DCMAKE_CXX_FLAGS= && cmake --build build\n"
                    "cmake -B build -DCMAKE_C_FLAGS_RELEASE=-O0 && cmake --build build\n"
                ),
                12,
            ),
        ],
    )
    def test_offenders_catch_spellings(
        self, tmp_path: Path, label: str, probe_text: str, expected: int
    ) -> None:
        probe = tmp_path / "probe.sh"
        probe.write_text(probe_text, encoding="utf-8")
        offenders = self._offenders(probe)
        assert len(offenders) == expected, (label, offenders)

    def test_offenders_catch_module_tail_and_compile_cost_spellings(self, tmp_path: Path) -> None:
        # ``-O`` after the figure module (``python -m timeit -O``)
        # sat past the prefix scan's figure token, so the timed
        # statement ran in the optimized interpreter while reading
        # clean; ``c_compile_cost`` named no figure token at all, so
        # ``python -O tools/c_compile_cost.py`` prescribed the
        # compile-cost baseline check in the wrong mode unchecked
        # (the hyphenated ``make c-compile-cost`` target scrubs the
        # mode and compiles at shipped -O2, so it stays clean).
        # Standard spellings, prose naming ``-O`` after a pinned
        # recipe, and a ``-O`` inside the timed statement text stay
        # clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "python -m timeit -O 'x=1'\n"
            "python -m timeit -n 10 -O 'x=1'\n"
            "uv run python -m timeit -OO 'x=1'\n"
            "python -m cProfile -O tools/foo.py\n"
            "python -m profile -s cumtime -O tools/foo.py\n"
            "hyperfine 'python -m timeit -O x'\n"
            "python -O tools/c_compile_cost.py --check tools/c-compile-baseline\n"
            "uv run python -O tools/c_compile_cost.py --check tools/c-compile-baseline\n"
            "PYTHONOPTIMIZE=1 python tools/c_compile_cost.py --check x\n"
            "python -m timeit 'x=1'\n"
            "python -m cProfile -o out tools/foo.py\n"
            "python -m profile -s cumtime tools/foo.py\n"
            "python -m timeit -n 10 'x=1'\n"
            "python -m timeit 'x -O y'\n"
            "python tools/c_compile_cost.py --check tools/c-compile-baseline\n"
            "time make c-compile-cost\n"
            "make c-compile-cost\n"
            "env -u PYTHONOPTIMIZE python -m cProfile -o x .venv/bin/rebrew status  # ``python -O`` strips asserts\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 9, offenders

    def test_offenders_catch_valgrind_spellings(self, tmp_path: Path) -> None:
        # ``valgrind`` (callgrind/cachegrind) profiles its command with
        # no runner refusal in between, like ``py-spy``: named no
        # figure token, so ``valgrind --tool=callgrind python -O …``
        # and an optimized ambient assignment before a plain
        # ``valgrind … rebrew`` recipe read clean. A standard valgrind
        # line stays clean here (the profiling-recipes gate requires
        # its standard pin, as for the other external profilers).
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "valgrind --tool=callgrind python -O tools/bench_hotpaths.py\n"
            "PYTHONOPTIMIZE=1 valgrind .venv/bin/rebrew status\n"
            "valgrind --tool=cachegrind python -O -m cProfile x.py\n"
            "valgrind .venv/bin/rebrew status\n"
            "PYTHONOPTIMIZE=0 valgrind .venv/bin/rebrew status\n"
            "env -u PYTHONOPTIMIZE valgrind .venv/bin/rebrew status\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 3, offenders

    def test_offenders_catch_timed_bare_python_spellings(self, tmp_path: Path) -> None:
        # A timed ``python -O`` naming no figure token timed shipped
        # code optimized while every other spelling (hyperfine/perf
        # wrapped, bench runner, ``-m timeit``) failed: ``time python
        # -O x.py`` and ``time python -O -m pytest`` read clean, so a
        # prescribed timed recipe recorded optimized figures with no
        # sign. A standard pin never excuses the explicit flag. A
        # script operand (``python x.py -O``), standard timed lines,
        # untimed ``python -O``, and bare ``pytest -O`` (verified:
        # pytest parses ``-O`` itself, ``sys.flags.optimize`` stays
        # 0; the sibling profiling gate still pins it) stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "time python -O x.py\n"
            "time python3.15 -B -OO x.py\n"
            "time ./python -O x.py\n"
            "time /usr/bin/python -O x.py\n"
            "time uv run --frozen python -O x.py\n"
            "time python -X dev -O x.py\n"
            "time python -O -m pytest tests/\n"
            "time uv run python -O -m pytest tests/\n"
            "time env -u PYTHONOPTIMIZE python -O x.py\n"
            "time python x.py\n"
            "time python x.py -O\n"
            "time python -m pytest tests/\n"
            "time python -m pytest tests/ -O\n"
            "time pytest -O tests/\n"
            "time uv run pytest -O tests/\n"
            "python -O x.py\n"
            "time python -m cProfile -o out x.py\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 9, offenders

    def test_offenders_catch_untimed_path_python_spellings(self, tmp_path: Path) -> None:
        # An untimed path/versioned ``python -O`` naming no figure
        # token ran shipped code optimized unseen: the prefix scan
        # needs a figure token first and the timed scan needs a
        # ``time``/``perf``/``hyperfine`` wrapper, so
        # ``.venv/bin/python -O -m pytest ...`` (and bundled/non-adjacent
        # flags: ``-vO``, ``-B -O``, ``-X dev -O``; verified
        # ``sys.flags.optimize`` is 1 for each) read clean while the bare
        # ``python -O`` timed twin failed. A script operand
        # (``.venv/bin/python tools/check.py -O``), a ``-m`` operand's
        # own flag (``python -m pytest -O``), lowercase ``-o``, an
        # unoptimized path command, and bare ``python -O`` naming no
        # figure (no speed claim) stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            ".venv/bin/python -O -m pytest tests/\n"
            ".venv/bin/python -vO tools/check_idempotency.py\n"
            ".venv/bin/python -B -O tools/check_idempotency.py\n"
            ".venv/bin/python -X dev -O tools/check_idempotency.py\n"
            ".venv/bin/python -O -m rebrew.app.main status\n"
            "./.venv/bin/python -O x.py\n"
            "python3.15 -O tools/check_idempotency.py\n"
            "/usr/bin/python -O tools/check_idempotency.py\n"
            "uv run .venv/bin/python -O tools/check_idempotency.py\n"
            ".venv/bin/python tools/check_idempotency.py -O\n"
            "python -m pytest tests/ -O\n"
            ".venv/bin/python -o out.py\n"
            ".venv/bin/python tools/check_idempotency.py\n"
            "python -O x.py\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 9, offenders

    def test_profiling_gate_catches_wrapper_wrapped_shell_time(self, tmp_path: Path) -> None:
        # A bare wrapper word (``command``/``nice``) or an ``env``
        # assignment chain ahead of a shell ``time`` keyword timed
        # shipped code unpinned: ``command time rebrew …``,
        # ``nice time python …`` and ``env FOO=1 time rebrew …`` read
        # clean in the profiling-recipes gate (its ``time`` shape only
        # matched at the prefix itself), so an exported
        # ``PYTHONOPTIMIZE=1`` silently optimized the timed command.
        # Pinned spellings and ``command -v`` (prints a path, runs
        # nothing) stay clean. ``timeout`` between ``time`` and its
        # command (``time timeout 60 python …``) and hyperfine of the
        # ``pytest`` binary (no ``python``/``rebrew`` token) timed the
        # same way unpinned, so both shapes join the gate; ``make``
        # targets stay exempt because their recipes scrub
        # ``PYTHONOPTIMIZE`` internally. Probe against the same module-level
        # patterns the surface scan uses so a drift cannot hide here.
        recipe = _PROFILING_OPTIMIZED_RECIPE_RE
        timed = _PROFILING_TIMED_RE
        standard_pin = _PROFILING_STANDARD_PIN_RE

        def _offender(line: str) -> bool:
            if recipe.search(line):
                return True
            # ``env -i`` clears PYTHONOPTIMIZE (standard), but an
            # optimized assignment after it re-optimizes: pin excuses
            # only when the line's last mode is not optimized.
            return bool(timed.search(line)) and not (
                (standard_pin.search(line) and _pythonoptimize_mode(line) != "optimized")
                or _pythonoptimize_mode(line) == "standard"
            )

        probe = tmp_path / "probe.sh"
        probe.write_text(
            "command time rebrew status --json\n"
            "command time .venv/bin/rebrew status --json\n"
            "nice time rebrew status --json\n"
            "env FOO=1 time rebrew status --json\n"
            "command time python tools/bench_hotpaths.py --json\n"
            "nice time python x.py\n"
            "env time pytest -q\n"
            "time rebrew status --json\n"
            "hyperfine 'pytest tests/'\n"
            "hyperfine '.venv/bin/pytest tests/'\n"
            "hyperfine 'uv run pytest tests/'\n"
            "hyperfine 'timeout 60 pytest tests/'\n"
            "time timeout 60 python -m pytest tests/\n"
            "time timeout -k 5 60s rebrew status --json\n"
            "time timeout --signal=KILL 60 uv run pytest tests/\n"
            # Env assignments after ``time`` (``time PYTHONOPTIMIZE=1
            # python …``) timed optimized: the gate's assignment chain
            # sat before the ``time`` keyword, so the bare timed form
            # read clean while ``PYTHONOPTIMIZE=1 time …`` failed. A
            # standard assignment after ``time`` stays clean.
            "time PYTHONOPTIMIZE=1 python x.py\n"
            "time PYTHONOPTIMIZE=1 rebrew status --json\n"
            "time PYTHONOPTIMIZE=1 pytest tests/\n"
            "time PYTHONOPTIMIZE=0 python x.py\n"
            "env -u PYTHONOPTIMIZE command time rebrew status --json\n"
            "PYTHONOPTIMIZE=0 command time rebrew status --json\n"
            "PYTHONOPTIMIZE=0 hyperfine 'pytest tests/'\n"
            "hyperfine 'PYTHONOPTIMIZE=0 pytest tests/'\n"
            "PYTHONOPTIMIZE=0 time timeout 60 python -m pytest tests/\n"
            # GNU time options carrying a separate argument (``-o FILE``,
            # ``-f FMT``) bridged the timed operand like a flag-only
            # option; both orders and the pytest operand join the pin.
            "time -o out python x.py\n"
            "time -f '%e' python x.py\n"
            "time -v -o out python x.py\n"
            "time -o out -v python x.py\n"
            "time -o out python -m pytest tests/\n"
            "PYTHONOPTIMIZE=0 time -o out python x.py\n"
            # Bare tool fragments naming no timed command are invocations
            # a reader copies with flags; they need the pin too. A
            # version listing names no invocation and stays clean.
            "`perf stat -e instructions:u` counted retired instructions\n"
            "hyperfine --runs 3 '.venv/bin/rebrew status'\n"
            "`PYTHONOPTIMIZE=0 perf stat -e instructions:u` counted\n"
            "hyperfine 2.0.0 installed\n"
            "command -v time rebrew status\n"
            "time is a shell keyword\n"
            # ``env -i`` / ``--ignore-environment`` clear the ambient
            # PYTHONOPTIMIZE, so they pin standard mode; an optimized
            # assignment after the clear re-optimizes and offends.
            "env -i perf stat -- rebrew status --json\n"
            "env --ignore-environment perf stat -- rebrew status --json\n"
            "time env -i rebrew status --json\n"
            "env - perf stat -- rebrew status --json\n"
            "env -i PYTHONOPTIMIZE=1 perf stat -- rebrew status --json\n",
            encoding="utf-8",
        )
        offenders = [
            line for line in probe.read_text(encoding="utf-8").splitlines() if _offender(line)
        ]
        assert len(offenders) == 26, offenders

    def test_offenders_catch_gnu_time_wrapped_optimized_figures(self, tmp_path: Path) -> None:
        # GNU time (``/usr/bin/time -v``) and a nested timer
        # (``time /usr/bin/time``) wrap the same optimized figure as
        # shell ``time``: explicit ``-O`` after either timer token
        # must fail closed here, and the profiling-recipes gate pins
        # the bare (ambient) forms to standard mode. Standard-mode
        # spellings stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "/usr/bin/time -v python -O tools/bench_hotpaths.py --json\n"
            "time /usr/bin/time python -O tools/bench_hotpaths.py --json\n"
            "time -o out python -O tools/bench_hotpaths.py --json\n"
            "time -v python tools/bench_hotpaths.py --json\n"
            "time python tools/bench_hotpaths.py --json\n"
            "PYTHONOPTIMIZE=0 /usr/bin/time -v python tools/bench_hotpaths.py --json\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 3, offenders

    def test_offenders_catch_timed_plain_cc_wrong_mode(self, tmp_path: Path) -> None:
        # A timed plain unix-cc compile names no figure token and no
        # shipped-helper name: ``time cc -O0 foo.c`` priced a build
        # nobody ships (default ``-O0``, shipped ``-O2``) while the
        # scan anchored only on MSVC ``cl`` lines and the helper name,
        # so its cost could stand in for shipped-mode compile cost.
        # The last ``-O`` token decides; missing, sanitizer, debug-info
        # and LTO spellings fail; a nested-shell ``time`` counts; an
        # untimed compile and prose stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "time cc -O0 -c foo.c\n"
            "time cc -c foo.c\n"
            "time gcc -Os -c foo.c\n"
            "time clang -O1 -c foo.c\n"
            "time g++ -O0 -c foo.cpp\n"
            "time $(CC) -O0 -c foo.c\n"
            "perf stat -e instructions:u -- cc -O0 -c foo.c\n"
            "hyperfine 'cc -O3 -c foo.c'\n"
            "time cc -O2 -fsanitize=address -c foo.c\n"
            "time cc -O2 -g -c foo.c\n"
            "time cc -O2 -flto -c foo.c\n"
            "time cc -O2 -O0 -c foo.c\n"
            "sh -c 'time cc -O0 -c foo.c'\n"
            "time cc -O2 -c foo.c\n"
            "time cc -O0 -O2 -c foo.c\n"
            "cc -O0 -c foo.c\n"
            "It takes time to compile foo.c at -O0.\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 13, offenders

    def test_offenders_catch_timeout_nice_taskset_timed_cc_wrong_mode(self, tmp_path: Path) -> None:
        # A bare ``timeout``/``nice``/``taskset`` wrapper ahead of a
        # unix-cc driver prices that compile the way ``time cc …`` does
        # (``timeout 60 cc -O0 foo.c``) without naming any
        # ``time``/``perf``/``hyperfine`` token, so it read clean while
        # its cost could stand in for shipped-mode compile cost. The
        # wrapper arm requires the driver nearby; shipped ``-O2``, a
        # full-hardening shipped-helper compile, a standard bench
        # runner, an untimed compile, wrapper prose, and
        # ``timeout-minutes:`` stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "timeout 60 cc -O0 -c foo.c\n"
            "timeout -k 5 60 cc -O0 -c foo.c\n"
            "timeout --signal=KILL 60 cc -O0 -c foo.c\n"
            "nice cc -O0 -c foo.c\n"
            "nice -n 10 cc -O0 -c foo.c\n"
            "nice --adjustment=10 cc -O0 -c foo.c\n"
            "taskset -c 0 cc -O0 -c foo.c\n"
            "taskset -c 0-3 cc -O0 -c foo.c\n"
            "taskset --cpu-list 0 cc -O0 -c foo.c\n"
            "timeout 60 cc -O2 -c src/rebrew/compiler/unshare_runner.c\n"
            "timeout 60 cc -O2 -c foo.c\n"
            "timeout 60 cc -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE"
            " -fcf-protection -c src/rebrew/compiler/unshare_runner.c\n"
            "nice -n 10 cc -O2 -c foo.c\n"
            "timeout 60 python tools/bench_hotpaths.py --json\n"
            "cc -O0 -c foo.c\n"
            "sudo cc -O0 -c foo.c\n"
            "It takes timeout or nice to compile foo.c at -O0.\n"
            "timeout-minutes: 60\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 10, offenders

    def test_offenders_catch_generic_timed_wrong_mode(self, tmp_path: Path) -> None:
        # A generic timed command naming no figure token read clean:
        # the early ``continue`` skipped the Python scans the
        # hyperfine form of the same line already failed, so
        # ``time env PYTHONOPTIMIZE=1 rebrew status`` (and an exported
        # mode inherited by a timed line) priced shipped code in the
        # wrong mode unseen. A wrong-profile cargo/swift figure is
        # the same slip for other toolchains. Command position only:
        # standard pins, empty/0 values, an unset pin, prose holding
        # ``time``, a shipped cargo profile, and a release swift
        # test stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "time env PYTHONOPTIMIZE=1 rebrew status\n"
            "time PYTHONOPTIMIZE=yes rebrew status\n"
            "time env PYTHONOPTIMIZE=1 python -m rebrew.app.main status\n"
            "export PYTHONOPTIMIZE=1\n"
            "time rebrew status\n"
            "unset PYTHONOPTIMIZE\n"
            "time cargo bench --profile dev\n"
            "time cargo bench --profile=dev\n"
            "time cargo test --profile test\n"
            "time env CARGO_PROFILE_DEV_OPT_LEVEL=0 cargo bench\n"
            "time env CARGO_PROFILE_BENCH_OPT_LEVEL=0 cargo bench\n"
            "time env CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=1 cargo bench\n"
            "time env CARGO_PROFILE_TEST_OPT_LEVEL=0 cargo test\n"
            "time env CARGO_PROFILE_RELEASE_OPT_LEVEL=0 cargo test --profile test\n"
            "export CARGO_PROFILE_BENCH_OPT_LEVEL=0\n"
            "time cargo bench\n"
            "CARGO_PROFILE_BENCH_OPT_LEVEL=\n"
            "time cargo bench\n"
            "time cargo bench --profile bench\n"
            "time cargo test --profile test\n"
            "time env CARGO_PROFILE_TEST_OPT_LEVEL=0 cargo test --release\n"
            "time env CARGO_PROFILE_BENCH_OPT_LEVEL=3 cargo bench\n"
            "CARGO_PROFILE_DEV_OPT_LEVEL=\n"
            "CARGO_PROFILE_RELEASE_OPT_LEVEL=\n"
            "CARGO_PROFILE_TEST_OPT_LEVEL=\n"
            "CARGO_PROFILE_BENCH_OPT_LEVEL=\n"
            "RUSTFLAGS=\n"
            "time cargo bench\n"
            "time cargo test\n"
            "time env CARGO_PROFILE_RELEASE_OPT_LEVEL=0 cargo bench\n"
            "time env RUSTFLAGS=-Copt-level=0 cargo bench\n"
            "hyperfine 'cargo bench --profile dev'\n"
            "perf stat -- cargo bench --profile dev\n"
            "time swift test\n"
            "hyperfine 'swift test -c debug'\n"
            "time env PYTHONOPTIMIZE= rebrew status\n"
            "time env PYTHONOPTIMIZE=0 rebrew status\n"
            "time env -u PYTHONOPTIMIZE rebrew status\n"
            "CARGO_PROFILE_DEV_OPT_LEVEL=\n"
            "CARGO_PROFILE_RELEASE_OPT_LEVEL=\n"
            "RUSTFLAGS=\n"
            "time cargo bench\n"
            "time cargo bench --profile release\n"
            "time cargo test --release\n"
            "time swift test -c release\n"
            "time swift test --configuration release\n"
            "time env RUSTFLAGS=-Copt-level=3 cargo bench\n"
            "time env CARGO_PROFILE_RELEASE_OPT_LEVEL=3 cargo bench\n"
            "CARGO_PROFILE_RELEASE_OPT_LEVEL=\n"
            "time env RUSTFLAGS=\n"
            "time RUSTFLAGS=-Copt-level= 3 cargo bench\n"
            "time rebrew status\n"
            "It takes time to run PYTHONOPTIMIZE=1 rebrew status.\n"
            "CARGO_PROFILE_DEV_OPT_LEVEL=0 cargo bench\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 19, offenders

    def test_offenders_catch_wrapper_before_time_wrong_mode(self, tmp_path: Path) -> None:
        # A prefix wrapper before ``time`` put the timer in command
        # position while the generic-timed scan only matched ``time``
        # at the prefix itself: ``command time env
        # PYTHONOPTIMIZE=1 rebrew status`` (and an exported mode above
        # ``{ time ...; }`` / ``! time ...`` / ``\time ...``) priced
        # shipped code optimized unseen, the mirror of the
        # profiling-recipes gate's ``command``/``nice``/``env`` bridge.
        # Standard pins, ``command -v`` (prints a path, runs nothing),
        # and prose holding ``time`` mid-sentence stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "command time env PYTHONOPTIMIZE=1 rebrew status\n"
            "nice time env PYTHONOPTIMIZE=1 rebrew status\n"
            "sudo time env PYTHONOPTIMIZE=1 rebrew status\n"
            "env FOO=1 time env PYTHONOPTIMIZE=1 rebrew status\n"
            "timeout 60 time env PYTHONOPTIMIZE=1 rebrew status\n"
            "stdbuf -oL time env PYTHONOPTIMIZE=1 rebrew status\n"
            "{ time env PYTHONOPTIMIZE=1 rebrew status; }\n"
            "! time env PYTHONOPTIMIZE=1 rebrew status\n"
            "\\time env PYTHONOPTIMIZE=1 rebrew status\n"
            "export PYTHONOPTIMIZE=1\n"
            "command time rebrew status\n"
            "nice time rebrew status\n"
            "{ time rebrew status; }\n"
            "! time rebrew status\n"
            "unset PYTHONOPTIMIZE\n"
            "PYTHONOPTIMIZE=0 command time rebrew status\n"
            "env -u PYTHONOPTIMIZE command time rebrew status\n"
            "command -v time rebrew status\n"
            "It takes time to run PYTHONOPTIMIZE=1 rebrew status.\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 13, offenders

    def test_no_figure_command_runs_optimized(self) -> None:
        paths = [
            MAKEFILE,
            CI_YML,
            SYNC_YML,
            *_github_workflow_files(),
            # Composite actions carry `run:` recipes every workflow job
            # inherits (uv-env runs in each job); glob them like the
            # workflows so a timed wrong-mode recipe in a new action
            # fails closed instead of reading clean unscanned. Both
            # globs take `.y*ml`: a `.yaml` workflow/action would
            # otherwise evade the scan whole.
            *_github_action_files(),
            *_github_other_files(),
            *_tools_py_files(),
            *_tools_sh_files(),
            # Docs recipes wrap perf/hyperfine/cProfile around the
            # ``rebrew`` entry point with no bench-runner refusal in
            # between: an ambient ``PYTHONOPTIMIZE=1`` (or explicit
            # ``-O``) would strip asserts and record optimized-mode
            # figures as shipped-mode. The sibling profiling-recipes
            # gate already scans these surfaces for the same mix;
            # this gate's figure scan must cover them too, or a docs
            # recipe can prescribe the wrong mode unnoticed.
            ROOT / "README.md",
            ROOT / "CONTRIBUTING.md",
            ROOT / "AGENTS.md",
            ROOT / ".pre-commit-config.yaml",
            ROOT / "pyproject.toml",
            *_docs_md_files(),
            *_agent_skills_md_files(),
            *_package_agents_md_files(),
            # promo/tests shell helpers and the remaining root
            # instruction docs prescribe figures the same way: a
            # timed wrong-mode recipe in promo/encode.sh (the one
            # tracked encode script outside tools/) or an unpinned
            # perf/hyperfine fragment copied from SECURITY.md read
            # shipped-mode figures optimized with no sign while every
            # sibling tree was globbed. CLAUDE.md forwards to
            # AGENTS.md, so it inherits the scanned surface. CHANGELOG
            # stays out: it narrates past gate fixes (describing -O
            # figures), it prescribes none.
            *_promo_sh_files(),
            *(
                ROOT / name
                for name in ("CLAUDE.md", "PRINCIPLES.md", "SECURITY.md")
                if (ROOT / name).is_file()
            ),
        ]
        offenders: list[str] = []
        for path in dict.fromkeys(paths):
            offenders.extend(self._offenders(path))
        assert not offenders, (
            "timing/benchmark/profile commands in optimized mode "
            f"(shipped mode is standard; -O strips asserts): {offenders}"
        )

    def test_mode_gates_cover_promo_tests_and_root_instruction_docs(self, tmp_path: Path) -> None:
        # promo/encode.sh (the one tracked encode script outside
        # tools/), tests/*.sh helpers and the root CLAUDE/PRINCIPLES/
        # SECURITY docs were in NEITHER mode gate's surface list while
        # README/CONTRIBUTING/AGENTS and every tools/ script were
        # globbed: a timed wrong-mode recipe there (``PYTHONOPTIMIZE=1
        # hyperfine …`` in promo/, an optimized perf fragment copied
        # from SECURITY.md) recorded shipped-mode figures optimized
        # with no sign. Both gates now glob them like tools/;
        # CHANGELOG stays out — it narrates past -O fixes rather than
        # prescribing recipes. The scanner already fails this content
        # (probe below); the gap was only the surface lists.
        assert Path("promo/encode.sh") in {p.relative_to(ROOT) for p in _promo_sh_files()}
        # Per-package AGENTS.md files under src/rebrew/ were likewise in
        # neither gate while the root AGENTS.md was pinned: same gap.
        assert Path("src/rebrew/compiler/AGENTS.md") in {
            p.relative_to(ROOT) for p in _package_agents_md_files()
        }
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "PYTHONOPTIMIZE=1 hyperfine bench_hotpaths.py\n"
            "PYTHONOPTIMIZE=0 hyperfine bench_hotpaths.py\n",
            encoding="utf-8",
        )
        assert len(self._offenders(probe)) == 1, self._offenders(probe)

    def test_offenders_catch_austin_and_samply_spellings(self, tmp_path: Path) -> None:
        # ``austin``/``samply`` were in ``_PROFILER_FIGURE_RE`` /
        # ``_PROFILER_CMD_RE`` and the profiling gate's closed list but
        # never in ``_FIGURE`` itself, so the hint pre-filter skipped
        # the line whole: ``austin python -O x.py``, ``samply record
        # python -O x.py`` and ``PYTHONOPTIMIZE=1 samply record
        # ./rebrew status`` timed shipped code optimized while reading
        # clean. Standard spellings stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "austin python -O x.py\n"
            "PYTHONOPTIMIZE=1 austin -i 100 python x.py\n"
            "samply record python -O x.py\n"
            "PYTHONOPTIMIZE=1 samply record ./rebrew status\n"
            "samply record -- python -O x.py\n"
            "austin python x.py\n"
            "samply record python x.py\n"
            "PYTHONOPTIMIZE=0 samply record python x.py\n"
            "PYTHONOPTIMIZE=0 austin python -O x.py\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 6, offenders

    def test_offenders_catch_xargs_appended_optimized_flag(self, tmp_path: Path) -> None:
        # ``xargs`` appends its input at the end of the command it
        # runs, so a figure token feeding it through a pipe sits
        # before an explicit ``-O`` with no ``--`` between them: the
        # prefix scan (figure first) and the ``--`` tail scan never
        # saw the flag, so ``echo tools/bench_hotpaths.py | xargs
        # python -O`` timed shipped code optimized while reading
        # clean. Naming no figure token at all (``echo x | xargs
        # -I{} python -O {}``, the placeholder is the operand) read
        # clean too: the timed/untimed scans anchor at line start.
        # A standard ``xargs python`` bench, a non-python ``xargs``
        # consumer, and prose naming ``python -O`` after a pipe stay
        # clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "echo tools/bench_hotpaths.py | xargs python -O\n"
            "printf '%s\\n' tools/bench_hotpaths.py | xargs -n1 python -O\n"
            "echo tools/bench_hotpaths.py | xargs -I{} python -O {}\n"
            "echo tools/bench_hotpaths.py | xargs python -B -O\n"
            "echo x | xargs -I{} python -O {}\n"
            "echo x | xargs -I {} python -B -O {}\n"
            "echo x | xargs --replace={} python -O {}\n"
            "echo x | xargs -I{} uv run python -O {}\n"
            "xargs -I{} python -O {} < list.txt\n"
            "echo tools/bench_hotpaths.py | xargs python\n"
            "echo x | xargs -I{} python {}\n"
            "echo bench_hotpaths | xargs ls\n"
            "echo 'python -O is forbidden for figures' | tee notes.txt\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 9, offenders

    def test_unoptimized_c_gate_targets_are_figure_tokens(self) -> None:
        # Every unoptimized C make target in ``_C_GATE`` must also be a
        # ``_FIGURE`` token: a wrapper-first timing (``hyperfine 'make …'``)
        # matches the wrapper figure first and needs ``_C_GATE``, while a
        # bare ``time make …`` needs the target in ``_FIGURE``. A name in
        # only one of the two left a timed wrong-mode edit-loop or gate
        # figure reading clean. Shipped ``c-optimized-check`` stays out of
        # both: timing it is the shipped ``-O2`` mode.
        for name in ("c-unoptimized-check", "c-sanitizer-check", "c-fast"):
            assert re.search(rf"\b{re.escape(name)}\b", self._FIGURE.pattern), name
            assert re.search(rf"\b{re.escape(name)}\b", self._C_GATE.pattern), name
        assert "c-optimized-check" not in self._FIGURE.pattern
        assert "c-optimized-check" not in self._C_GATE.pattern

    def test_timed_helper_requires_shipped_hardening(self, tmp_path: Path) -> None:
        # Shipped helper mode is ``-O2`` plus the object hardening set
        # (stack protector, fortify, PIE, CET: ``compiler/unshare.py``,
        # ``c_compile_cost``). A timed ``-O2`` of ``unshare_runner``
        # missing any of those, with only fortify, or with
        # ``-U_FORTIFY_SOURCE``, stood in for that compile cost while
        # reading clean. The full object set on a timed line, generic
        # ``foo.c`` at ``-O2`` alone (CMake Release), and an untimed
        # helper compile stay clean.
        from tools import c_compile_cost

        assert self._SHIPPED_HELPER_OBJECT_FLAGS == c_compile_cost._SHIPPED_O2_OBJECT_FLAGS
        _hard = " ".join(self._SHIPPED_HELPER_OBJECT_FLAGS)
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "time cc -O2 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
            "hyperfine 'cc -O2 src/rebrew/compiler/unshare_runner.c'\n"
            "perf stat -- cc -O2 -c src/rebrew/compiler/unshare_runner.c\n"
            "time cc -O2 -U_FORTIFY_SOURCE -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
            "cc -O2 -ftime-report -c src/rebrew/compiler/unshare_runner.c\n"
            "time cc -O2 -D_FORTIFY_SOURCE=2 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
            "hyperfine 'cc -O2 -D_FORTIFY_SOURCE=2 src/rebrew/compiler/unshare_runner.c'\n"
            f"time cc -O2 {_hard} -fno-stack-protector -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
            f"time cc -O2 {_hard} -fno-PIE -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
            f"time cc -O2 {_hard} -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n"
            f"hyperfine 'cc -O2 {_hard} src/rebrew/compiler/unshare_runner.c'\n"
            "time cc -O2 -c foo.c\n"
            "cc -O2 -c src/rebrew/compiler/unshare_runner.c -o /tmp/x.o\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 9, offenders

    def test_offenders_catch_split_cmake_configure_wrong_mode(self, tmp_path: Path) -> None:
        # An untimed Debug / debug-info / wrong-flags configure on its own
        # line above a timed bare ``cmake --build`` priced that tree as
        # shipped Release (the --build line named no type or flags). A
        # later Release/OFF/shipped-flags configure, an explicit
        # ``--config Release`` on the timed line (build-type only; wrong
        # flags still fail), an untimed Debug/flags-only recipe, and
        # prose stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "cmake -B build -DCMAKE_BUILD_TYPE=Debug\n"
            "time cmake --build build\n"
            "hyperfine 'cmake --build build'\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Release -DREBREW_DEBUG_INFO=ON\n"
            "perf stat -- cmake --build build\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Release -DREBREW_DEBUG_INFO=OFF\n"
            "time cmake --build build\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Debug\n"
            "time cmake --build build --config Release\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Debug\n"
            "cmake --build build\n"
            "set CMAKE_BUILD_TYPE=Debug for local diagnosis (prose)\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS_RELEASE=-O0\n"
            "time cmake --build build\n"
            "hyperfine 'cmake --build build'\n"
            "time cmake --build build --config Release\n"
            "cmake -B build -DCMAKE_C_FLAGS_RELEASE=-O2\n"
            "time cmake --build build\n"
            "cmake -B build -DCMAKE_CXX_FLAGS=-g\n"
            "perf stat -- cmake --build build\n"
            "cmake -B build -DCMAKE_CXX_FLAGS=\n"
            "time cmake --build build\n"
            "cmake -B build -DCMAKE_C_FLAGS_RELEASE=-O0\n"
            "cmake --build build\n"
            "set CMAKE_C_FLAGS_RELEASE=-O0 for local diagnosis (prose)\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 7, offenders

    def test_offenders_catch_timed_cmake_preset_wrong_mode(self, tmp_path: Path) -> None:
        # ``cmake --preset <name>`` carries the build type in the preset
        # name the way ``CMAKE_BUILD_TYPE`` does, but the timed-compile
        # scan keyed only on ``--build``/``-DCMAKE_BUILD_TYPE``/flags:
        # ``time cmake --preset debug --build build`` (and a split
        # preset configure above a timed bare ``--build``/``ninja``)
        # priced a Debug/sanitizer/RelWithDebInfo tree as shipped
        # Release while reading clean. A release/shipped-named preset,
        # a later release configure, ``--config Release`` on the timed
        # line, prose, and an untimed preset recipe stay clean.
        # Concatenated names (``x64debug``, ``ReleaseDebug``) carry
        # ``debug`` as a substring, so the token scan matches
        # substrings rather than whole ``[-_]``-components; a name
        # carrying both lists (``optimized-debug``) fails closed as
        # bad. ``nodebug`` negates the token, stays unclassified.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "time cmake --preset debug --build build\n"
            "time cmake --preset debug -B build\n"
            "time cmake --preset=dev --build build\n"
            "time cmake --preset msvc-debug-docker --build build\n"
            "time cmake --preset asan --build build\n"
            "time cmake --preset relwithdebinfo --build build\n"
            "hyperfine 'cmake --preset Debug --build build'\n"
            "cmake --preset debug\n"
            "time cmake --build build\n"
            "cmake --preset sanitize\n"
            "time ninja -C build\n"
            "time cmake --preset release --build build\n"
            "time cmake --preset shipped --build build\n"
            "cmake --preset debug\n"
            "cmake --preset release\n"
            "time cmake --build build\n"
            "cmake --preset debug\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Release\n"
            "time cmake --build build\n"
            "cmake --preset debug --build build\n"
            "time cmake --preset debug --build build --config Release\n"
            "Run cmake --preset debug to configure a Debug tree.\n"
            "time cmake --preset x64debug --build build\n"
            "time cmake --preset ReleaseDebug --build build\n"
            "time cmake --preset optimized-debug --build build\n"
            "time cmake --preset release-relwithdebinfo --build build\n"
            "cmake --preset x64debug\n"
            "time cmake --build build\n"
            "time cmake --preset x64release --build build\n"
            "time cmake --preset nodebug --build build\n"
            "time cmake --preset shipped --build build\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 14, offenders

    def test_offenders_catch_timed_generator_after_wrong_mode_configure(
        self, tmp_path: Path
    ) -> None:
        # ``ninja`` / ``samu`` / ``nmake`` / ``jom`` / ``make -C`` /
        # ``msbuild`` rebuild a CMake tree without saying
        # ``cmake --build``. An untimed Debug / wrong-flags configure
        # above a timed generator line priced that tree as shipped
        # Release while the --build-only scan never saw it. A later
        # Release/shipped-flags configure, an untimed generator line,
        # and prose stay clean. Explicit msbuild Configuration=Release
        # clears a prior Debug type the way cmake --config Release does;
        # bare timed msbuild (VS defaults to Debug) and
        # Configuration=Debug fail closed.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "cmake -B build -DCMAKE_BUILD_TYPE=Debug\n"
            "time ninja -C build\n"
            "hyperfine 'make -C build'\n"
            "perf stat -- ninja\n"
            "time samu -C build\n"
            "time nmake\n"
            "time jom\n"
            "time msbuild build.sln\n"
            "time msbuild build.sln /p:Configuration=Debug\n"
            "time msbuild build.sln /p:Configuration=Release\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Release\n"
            "time ninja -C build\n"
            "cmake -B build -DCMAKE_C_FLAGS_RELEASE=-O0\n"
            "time ninja\n"
            "time make -C build\n"
            "time msbuild build.sln /p:Configuration=Release\n"
            "cmake -B build -DCMAKE_C_FLAGS_RELEASE=-O2\n"
            "time ninja -C build\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Debug\n"
            "ninja -C build\n"
            "make -C build\n"
            "nmake\n"
            "jom\n"
            "samu -C build\n"
            "msbuild build.sln /p:Configuration=Debug\n"
            "time msbuild build.sln /p:Configuration=Release\n"
            "hyperfine 'msbuild foo.sln /p:Configuration=Debug'\n"
            "time msbuild.exe bar.sln -p:Configuration=Release\n"
            "set CMAKE_BUILD_TYPE=Debug then run ninja (prose)\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        # Debug posture: ninja, make -C, ninja, samu, nmake, jom,
        # bare msbuild, msbuild Debug (8); after -O0 flags: ninja,
        # make -C, msbuild Release-with-bad-flags (3); standalone
        # hyperfine msbuild Debug (1); msbuild Release after Debug
        # configure and after Release/-O2 clear stay clean; untimed
        # lines stay clean.
        assert len(offenders) == 12, offenders

    def test_offenders_catch_timed_env_cflags_and_meson_wrong_mode(self, tmp_path: Path) -> None:
        # Ambient/make CFLAGS and meson buildtype ride into a timed
        # bare generator/cmake/make build the same way a split cmake
        # configure does: ``CFLAGS=-O0`` (own line, export, env, or a
        # ``make CFLAGS=...`` override) above ``time ninja`` priced an
        # -O0 tree as shipped -O2 while only ``-D`` flags posture was
        # tracked, and a plain ``time make CFLAGS=-O0`` never named
        # cmake/ninja/cc at all. A meson debug/plain configure above
        # a timed ninja/meson-compile build is the same wrong-mode
        # tree. Shipped -O2 values, an empty reset, a later release
        # configure, and prose stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "CFLAGS=-O0\n"
            "time ninja -C build\n"
            "export CFLAGS=-O0\n"
            "time cmake --build build\n"
            "time make CFLAGS=-O0 all\n"
            "time env CFLAGS=-O0 make all\n"
            "time env CFLAGS=-O0 ninja -C build\n"
            "time ninja -C build CFLAGS=-O0\n"
            "meson setup build --buildtype=debug\n"
            "time ninja -C build\n"
            "meson setup build --buildtype=plain\n"
            "time meson compile -C build\n"
            "CFLAGS=-O2\n"
            "time ninja -C build\n"
            "time make CFLAGS=-O2 all\n"
            "meson setup build --buildtype=release\n"
            "time ninja -C build\n"
            "CFLAGS=-O0\n"
            "CFLAGS=\n"
            "time ninja -C build\n"
            "set CFLAGS=-O0 for local diagnosis (prose)\n"
            "time ninja -C build\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 9, offenders

    def test_offenders_catch_env_cmake_type_timed_configure_and_meson_setup(
        self, tmp_path: Path
    ) -> None:
        # Env-carried ``CMAKE_BUILD_TYPE`` initializes the cmake cache
        # var on configure (verified 3.28: env Debug yields BT=Debug),
        # so ``CMAKE_BUILD_TYPE=Debug cmake -B build`` above a timed
        # bare ``--build``/configure priced Debug as Release while only
        # ``-D`` posture was tracked. A timed bare configure
        # (``time cmake -B build``) likewise inherits a split Debug
        # posture / env CFLAGS the way ``--build`` does. A timed
        # ``meson setup --buildtype=debug/plain`` prices that configure
        # itself; only a later timed compile was caught before.
        # ``-property:Configuration=Release`` is shipped MSVC mode and
        # stays clean (the ``/property:``-only shape missed it).
        # ``-D`` on the timed line, a Release env reset, shipped env
        # flags, prose, and a release/no-buildtype meson setup stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "CMAKE_BUILD_TYPE=Debug cmake -B build\n"
            "time cmake --build build\n"
            "export CMAKE_BUILD_TYPE=Debug\n"
            "time cmake -B build\n"
            "time env CMAKE_BUILD_TYPE=Debug cmake -B build\n"
            "time env CMAKE_BUILD_TYPE=Debug cmake --build build\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Debug\n"
            "time cmake -B build\n"
            "time env CFLAGS=-O0 cmake -B build\n"
            "CFLAGS=-O2\n"
            "time env CMAKE_BUILD_TYPE=Debug cmake -B build -DCMAKE_BUILD_TYPE=Release\n"
            "time env CMAKE_BUILD_TYPE=Release cmake -B build\n"
            "CMAKE_BUILD_TYPE=Release\n"
            "time cmake --build build\n"
            "set CMAKE_BUILD_TYPE=Debug for local diagnosis (prose)\n"
            "time cmake --build build\n"
            "time meson setup build --buildtype=debug\n"
            "time meson setup build --buildtype plain\n"
            "hyperfine 'meson setup build --buildtype=debug'\n"
            "time env CFLAGS=-O0 meson setup build --buildtype=release\n"
            "CFLAGS=-O2\n"
            "time meson setup build --buildtype=release\n"
            "time meson setup build\n"
            "time msbuild x.sln -property:Configuration=Release\n"
            "time msbuild x.sln -property:Configuration=Debug\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 11, offenders

    def test_offenders_catch_path_time_versioned_drivers_and_generic_modes(
        self, tmp_path: Path
    ) -> None:
        # Path-qualified GNU time (``/bin/time``), versioned/alternate
        # drivers (``g++-14``, ``clang++-18``, ``icx``, ``emcc``, ``tcc``),
        # a wrapper ahead of them (``timeout 60 g++-14 -O0``), inline
        # ``CXXFLAGS=-O0`` ahead of timed ``make``, and generic
        # wrong-mode timed builds (bazel/xcodebuild/dotnet/zig/swift)
        # named no figure token the gate classified, so each timed a
        # wrong-mode compile clean. Shipped spellings stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "/bin/time cc -O0 foo.c\n"
            "/bin/time -p cc -O0 foo.c\n"
            "/usr/local/bin/time cc -O0 foo.c\n"
            "time g++-14 -O0 foo.cpp\n"
            "time clang++-18 -O0 foo.cpp\n"
            "time gcc-14 -O0 foo.c\n"
            "time icx -O0 foo.c\n"
            "time emcc -O0 foo.c\n"
            "time tcc -O0 foo.c\n"
            "timeout 60 g++-14 -O0 foo.cpp\n"
            "time CXXFLAGS=-O0 make all\n"
            "CXXFLAGS=-O0 time make all\n"
            "time CPPFLAGS=-O0 make all\n"
            "time bazel build -c dbg //...\n"
            "time bazel build --compilation_mode=dbg //...\n"
            "time xcodebuild -configuration Debug\n"
            "time xcodebuild CONFIGURATION=Debug\n"
            "time dotnet test -c Debug\n"
            "time swift build -c debug\n"
            "time swift build\n"
            "time zig build -Doptimize=Debug\n"
            "perf bench run -- python -O x.py\n"
            "perf trace -- python -O x.py\n"
            "/bin/time cc -O2 foo.c\n"
            "time g++-14 -O2 foo.cpp\n"
            "timeout 60 g++-14 -O2 foo.cpp\n"
            "time CXXFLAGS=-O2 make all\n"
            "time bazel build -c opt //...\n"
            "time xcodebuild -configuration Release\n"
            "time dotnet test -c Release\n"
            "time swift build -c release\n"
            "time zig build -Doptimize=ReleaseFast\n"
            "perf bench run -- python x.py\n"
            "perf trace -- python x.py\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 23, offenders

    def test_offenders_catch_timed_bare_default_wrong_mode(self, tmp_path: Path) -> None:
        # Bare-default timed builds named no figure token the gate
        # classified, so each priced shipped cost in its unoptimized
        # default while reading clean: ``cargo build`` (dev profile),
        # ``go test -race``/``go build -gcflags=-N`` (slowest
        # instrumented form), ``gradlew``/``gradle``/``mvn test``
        # (debug configuration), bare ``zig build``/``dotnet
        # test|build``/``xcodebuild``/``bazel|buck2 build``
        # (Debug/fastbuild defaults). Shipped spellings and
        # configure-time generators (``meson test``, ``ninja test``,
        # ``ctest``) stay clean. Untimed bare builds are no figure.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "time cargo build\n"
            "time cargo build --profile dev\n"
            "hyperfine 'cargo build'\n"
            "perf stat -- cargo build\n"
            "timeout 60 cargo build\n"
            "time go test -race ./...\n"
            "time go build -gcflags=-N ./...\n"
            "hyperfine 'go test -race ./...'\n"
            "time ./gradlew test\n"
            "time gradle test\n"
            "time mvn test\n"
            "time zig build\n"
            "time zig build test\n"
            "time dotnet test\n"
            "time dotnet build\n"
            "time xcodebuild build\n"
            "time bazel build //...\n"
            "time buck2 build //...\n"
            "time cargo build --release\n"
            "time cargo build --profile release\n"
            "time cargo build --profile bench\n"
            "time cargo build --profile test\n"
            "time go test ./...\n"
            "time go build ./...\n"
            "time zig build -Doptimize=ReleaseFast\n"
            "time dotnet test -c Release\n"
            "time dotnet build -c Release\n"
            "time xcodebuild -configuration Release\n"
            "time bazel build -c opt //...\n"
            "time bazel build --compilation_mode=opt //...\n"
            "time meson test\n"
            "time ninja test\n"
            "time ctest\n"
            "cargo build\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 18, offenders

    def test_offenders_catch_split_posture_plain_make_and_generator_tests(
        self, tmp_path: Path
    ) -> None:
        # Split CFLAGS above a plain timed ``make`` priced its tree
        # through the inherited environment alone: the plain-make
        # branch only fired when CFLAGS stood on the timed line, so
        # ``CFLAGS=-O0`` / an untimed ``make CFLAGS=-O0`` above
        # ``time make all`` read clean while the same posture above
        # ``time ninja`` failed. Timed ``ctest`` / ``meson test``
        # run the configure-planted tree the same way, and a
        # ``timeout``/``nice``/``taskset`` ahead of ninja/ctest/
        # meson/make/cmake named no ``_TIMED`` bridge driver, so
        # those timed figures never reached a posture branch at
        # all. Shipped clears (-O2, Release, release buildtype) and
        # untimed lines stay clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "CFLAGS=-O0\n"
            "time make all\n"
            "hyperfine 'make all'\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Debug\n"
            "time ctest\n"
            "time meson test\n"
            "timeout 60 ctest\n"
            "meson setup build --buildtype=debug\n"
            "time meson test\n"
            "nice meson test\n"
            "CFLAGS=-O0\n"
            "timeout 60 make all\n"
            "time ninja\n"
            "CFLAGS=-O2\n"
            "cmake -B build -DCMAKE_BUILD_TYPE=Release\n"
            "meson setup build --buildtype=release\n"
            "time make all\n"
            "time ctest\n"
            "time meson test\n"
            "time ninja\n"
            "make -C build\n"
            "ctest\n"
            "meson test\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 9, offenders

    def test_offenders_catch_wrapped_bare_default_wrong_mode(self, tmp_path: Path) -> None:
        # A ``timeout``/``nice``/``taskset`` wrapper ahead of a
        # bare-default driver prices that build the way ``time``
        # does, so ``timeout 60 cargo test`` / ``nice swift test`` /
        # ``timeout 60 ./gradlew test`` and the mirror spellings
        # ``mvnw``, ``bazelisk``, ``buck2 test`` and env-carried
        # ``GOFLAGS=-race`` named no wrapper the generic-timed scan
        # recognized and read clean while ``time cargo test`` /
        # ``time ./gradlew test`` already failed. Shipped profiles
        # (cargo bench / cargo test --release, swift release,
        # bazelisk -c opt), uninstrumented go, and untimed forms stay
        # clean.
        probe = tmp_path / "probe.sh"
        probe.write_text(
            "timeout 60 cargo test\n"
            "nice cargo test\n"
            "taskset -c 0 cargo test\n"
            "timeout 60 swift test\n"
            "timeout 60 ./gradlew test\n"
            "time ./mvnw test\n"
            "timeout 60 mvnw test\n"
            "time bazelisk build //...\n"
            "time bazelisk build -c dbg //...\n"
            "time buck2 test //...\n"
            "hyperfine 'buck2 test //...'\n"
            "time GOFLAGS=-race go test ./...\n"
            "timeout 60 cargo bench\n"
            "cargo test\n"
            "time bazelisk build -c opt //...\n"
            "timeout 60 cargo test --release\n"
            "time swift test -c release\n"
            "time go test ./...\n"
            "swift test\n",
            encoding="utf-8",
        )
        offenders = self._offenders(probe)
        assert len(offenders) == 12, offenders

    def test_bench_runners_refuse_optimized_mode(self) -> None:
        # The runners' own refusal is the mode contract this gate mirrors:
        # each must refuse BUILD_MODE != standard and label its output.
        # The refusal lives once in bench_hotpaths (``refuse_optimized_mode``);
        # each runner calls it with its own BUILD_MODE.
        hotpaths = _repo_text(ROOT / "tools/bench_hotpaths.py")
        assert 'build_mode != "standard"' in hotpaths
        assert "refusing to benchmark under -O" in hotpaths
        runners = sorted(ROOT.glob("tools/bench_*.py"))
        # Non-vacuity: a moved tools/ tree left the glob empty and the
        # per-runner refusal checks never ran.
        assert runners, "no tools/bench_*.py runners found; the tree moved"
        for runner in runners:
            text = _repo_text(runner)
            assert "refuse_optimized_mode(parser, BUILD_MODE)" in text, runner
            assert '"build_mode": BUILD_MODE' in text, runner
