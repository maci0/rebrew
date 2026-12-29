"""Run a script under several ``PYTHONHASHSEED`` values: a set's iteration order differs between them.

A result that must not depend on a set's order is compared across the children's stdout.  Each child is a fork of
that seed's preloaded server (:mod:`python_server`); the server imports :data:`_SHARED` and *preload* once.
"""

from __future__ import annotations

import os
import shutil
lazy from collections.abc import Sequence
lazy from pathlib import Path

from python_server import run_python

#: Seeds 1 to 6. Over 200 random two-string sets, seeds 1 to 3 iterated 49 of them in one
#: order (a set-order bug in those tests stays hidden); seeds 1 to 6 did so for 6.
HASH_SEEDS = ("1", "2", "3", "4", "5", "6")


#: What the scripts load between them; ``import`` alone leaves a module's own lazy imports out.
_SHARED = (
    "typer",
    "rebrew.cli",
    "rebrew.compiler.compile",
    "rebrew.compiler.linked",
    "rebrew.compiler.overrides",
    "rebrew.compiler.recompile_client",
    "rebrew.compiler.toolchain_data",
    "rebrew.config.project",
    "rebrew.c_syntax.parser",
    "rebrew.formats.binary_model",
    "rebrew.function_providers",
    "rebrew.metadata.bindings",
    "rebrew.metadata.data",
    "rebrew.metadata.functions",
    "rebrew.metadata.rendered_toml",
    "rebrew.metadata.replication",
    "rebrew.metadata.sqlite",
    "rebrew.source.c_rename",
    "rebrew.source.contracts",
    "rebrew.source.selection",
    "rebrew.workspace.status",
)


def outputs_under_hash_seeds(
    script: str,
    stdin: str = "",
    preload: Sequence[str] = (),
    seeds: Sequence[str] = HASH_SEEDS,
) -> list[str]:
    """*script*'s stdout from a child Python per seed in *seeds*."""
    return [
        run_python(
            ["-c", script],
            preload=[*_SHARED, *preload],
            stdin=stdin,
            env={**os.environ, "PYTHONHASHSEED": seed},
            check=True,
        ).stdout
        for seed in seeds
    ]


def outputs_for_project(script: str, project: Path) -> list[str]:
    """:func:`outputs_under_hash_seeds` with a copy of *project* per seed.

    The script finds its copy at ``Path(sys.stdin.read()) / os.environ["PYTHONHASHSEED"]``. No seed reads a
    cache another one wrote.
    """
    copies = project.with_name(f"{project.name}-seeds")
    for seed in HASH_SEEDS:
        shutil.copytree(project, copies / seed)
    return outputs_under_hash_seeds(script, str(copies))
