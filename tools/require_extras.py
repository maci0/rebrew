"""Check the dependencies used by CI's type checks and full test suite.

Run from the project root, using the selected environment::

    uv run --frozen --managed-python --python 3.15.2 --no-sync python tools/require_extras.py [--context CONTEXT] [--soft] [RESEMBL_DIR]

The probe checks import availability without loading the packages. It reports
the first incomplete dependency set and how to install it. Use ``--context test``
for test-specific guidance and ``--soft`` to warn without failing a focused run.
The default context is ``mypy``.

``UV_PROJECT_ENVIRONMENT`` selects the environment (default ``.venv``).
Relative paths resolve from the project root. Make checks that the directory
exists before invoking uv so a prerequisite check cannot create an environment.
``RESEMBL_DIR`` supplies the sibling checkout path for the diagnostic and
defaults to ``../resembl``.
"""

from __future__ import annotations

from typing import NamedTuple
lazy import importlib.util
lazy import os
lazy import sys
lazy from collections.abc import Sequence
lazy from pathlib import Path

# `uv`'s name for the project virtualenv, which is also the directory
# ``make doctor`` must not create just by reporting on the environment.
VENV_DIRNAME = ".venv"

CONTEXTS = ("mypy", "test")


class _Group(NamedTuple):
    """Modules checked together and the instructions for installing them."""

    modules: tuple[str, ...]
    label: str
    why: dict[str, str]
    fix: str
    sibling_hint: str = ""
    contexts: tuple[str, ...] = CONTEXTS


# Checked in order: the `prove` extra first, so a venv missing both is told
# about the larger dependency tree first. The `binsync` extra is last: its
# tests gate whole files on declib (``pytest.importorskip``), so without it
# they collect nothing and the suite stays green.
_GROUPS: tuple[_Group, ...] = (
    _Group(
        # angr 10 bundles Claripy; probing its dotted name would import angr.
        modules=("angr",),
        label="'prove' extra (angr with bundled Claripy)",
        why={
            "mypy": (
                "mypy reports phantom type errors without it (CI's lint job syncs --all-extras)"
            ),
            "test": (
                "the prove tests skip without it, so a green run here is not the"
                " coverage CI's test job runs (CI syncs --all-extras)"
            ),
        },
        fix="Run 'make setup', or 'uv sync --locked --all-extras --group similarity --group m2c', then re-run.",
    ),
    _Group(
        modules=("declib",),
        label="'binsync' extra (declib)",
        why={
            "mypy": (
                "mypy permits its absence, but CI's lint job syncs --all-extras, which installs it"
            ),
            "test": (
                "the binsync tests skip without it, so a green run here is not the"
                " coverage CI's test job runs (CI syncs --all-extras)"
            ),
        },
        fix="Run 'make setup', or 'uv sync --locked --all-extras --group similarity --group m2c', then re-run.",
    ),
    _Group(
        modules=("rapidfuzz", "resembl"),
        label="scoring environment (core rapidfuzz and resembl from the 'similarity' group)",
        why={
            "mypy": "mypy permits a missing resembl import, but CI installs the similarity group for lint",
            "test": (
                "the similarity tests skip without it, so a green run here is not the"
                " coverage CI's test job runs (CI syncs --group similarity)"
            ),
        },
        fix="Run 'make setup', or 'uv sync --locked --all-extras --group similarity --group m2c', then re-run.",
        sibling_hint=" 'make clone-resembl' fetches the pinned ref.",
    ),
    _Group(
        modules=("m2c",),
        label="'m2c' group (m2c)",
        why={
            "mypy": (
                "mypy permits its absence (dynamic find_spec), but CI's test job syncs --group m2c"
            ),
            "test": (
                "the m2c end-to-end test skips without it, so a green run here is not the"
                " coverage CI's test job runs (CI syncs --group m2c)"
            ),
        },
        fix="Run 'make setup', or 'uv sync --locked --all-extras --group similarity --group m2c', then re-run.",
        contexts=("test",),
    ),
)

_DEFAULT_RESEMBL_DIR = "../resembl"


def _satisfied(modules: Sequence[str]) -> bool:
    """True when every module resolves in this interpreter.

    ``find_spec`` rather than ``import``: mypy only needs the package to
    resolve, and importing angr costs seconds the caller would rather not pay
    on every ``make mypy``.
    """
    return all(importlib.util.find_spec(name) is not None for name in modules)


def _venv_dir() -> Path:
    """The selected uv environment, with relative paths rooted at the project."""
    root = Path(__file__).resolve().parent.parent
    return root / (os.environ.get("UV_PROJECT_ENVIRONMENT") or VENV_DIRNAME)


def _parse(argv: Sequence[str]) -> tuple[str, bool, str] | None:
    """Split the flags from the optional path argument, or None if invalid."""
    context = "mypy"
    soft = False
    rest: list[str] = []
    for arg in argv:
        if arg == "--soft":
            soft = True
        elif arg.startswith("--context="):
            context = arg.partition("=")[2]
        elif arg == "--context":
            context = ""
        elif context == "" and not rest:
            context = arg
        else:
            rest.append(arg)
    if context not in CONTEXTS:
        print(f"ERROR: --context must be one of {', '.join(CONTEXTS)} (got '{context}').")
        return None
    return context, soft, rest[0] if rest else _DEFAULT_RESEMBL_DIR


def main(argv: Sequence[str] | None = None) -> int:
    """Check every required module, reporting the first group that is short."""
    parsed = _parse(list(sys.argv[1:] if argv is None else argv))
    if parsed is None:
        return 2
    context, soft, resembl_dir = parsed
    level = "SKIPPED-extras" if soft else "ERROR"
    rc = 0 if soft else 1

    # Without the sibling checkout the suggested full sync (`make setup`:
    # `--all-extras --group similarity --group m2c`) cannot succeed: the similarity
    # group resolves the `../resembl` path dep. A default-groups sync
    # needs no sibling, but it also installs neither group this probe
    # checks, so name the clone before the fix in every failure branch.
    sibling_missing = not (Path(resembl_dir) / "pyproject.toml").is_file()
    clone_hint = (
        f"sibling resembl checkout missing at {resembl_dir}; "
        "run 'make clone-resembl' first (or 'make setup', which checks it), then the sync below."
    )

    # A direct invocation can use an interpreter with angr installed even
    # when the selected project environment is missing.
    venv = _venv_dir()
    if not venv.is_dir():
        print(f"{level}: {venv} does not exist, so no optional group is installed.")
        print(
            "CI installs the 'prove' and 'binsync' extras and the 'similarity'"
            " and 'm2c' groups for lint and tests."
        )
        if sibling_missing:
            print(clone_hint)
        print(_GROUPS[0].fix)
        return rc

    for group in _GROUPS:
        if context not in group.contexts:
            continue
        if _satisfied(group.modules):
            continue
        print(f"{level}: {venv} is missing dependencies for the {group.label}.")
        print(f"{group.why[context]}.")
        if sibling_missing and not group.sibling_hint:
            print(clone_hint)
        print(group.fix)
        if group.sibling_hint:
            print(
                f"(make setup also needs the sibling {resembl_dir} checkout;{group.sibling_hint})"
            )
        return rc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
