"""compiler/toolchain_paths.py — where the recompile-toolchains build source lives.

The Dockerfiles, wrapper scripts, and the shared base live in the sibling
recompile-toolchains checkout, overridable with REBREW_TOOLCHAINS_DIR.
"""

from __future__ import annotations

import functools
lazy import os
lazy from pathlib import Path

TOOLCHAINS_REPO_URL = "https://github.com/maci0/recompile-toolchains"

TOOLCHAINS_DIR_ENV = "REBREW_TOOLCHAINS_DIR"
"""Env var overriding the toolchains checkout location (unset: sibling of this repo)."""


def toolchains_repo() -> Path:
    """Root of the toolchains docker build source (Dockerfiles, shared base, wrappers).

    REBREW_TOOLCHAINS_DIR overrides the sibling checkout. 16-bit media tarballs
    sit next to their Dockerfile there. Without an override or locatable
    checkout, returns a non-existent sentinel; an override with an unresolvable
    home directory can raise. Probing callers (``.exists()``, ``host_path``)
    degrade gracefully; consumers call
    :func:`rebrew.compiler.toolchain.require_toolchains_repo`, which raises the
    actionable error.
    """
    env = os.environ.get(TOOLCHAINS_DIR_ENV, "").strip()
    if env:
        path = Path(env).expanduser()
        if not path.is_absolute():
            # A relative override resolves against whoever's cwd happens to
            # run the command, so `rebrew cfg effective` reports the same
            # value `check_env_toolchains_dir` rejects. Fail here with that
            # knob named instead of probing Dockerfiles under the cwd.
            from rebrew.errors import ConfigError

            raise ConfigError(
                f"{TOOLCHAINS_DIR_ENV}={env!r} must be an absolute path (resolved to {path})"
            )
        return path
    return _sibling_toolchains_repo_cached()


@functools.lru_cache(maxsize=1)
def _sibling_toolchains_repo() -> Path:
    """The checkout next to the one this module was imported from.

    A found checkout is cached per process (status looks it up per compiled
    entry). A missing one is not memoized, so a mid-process clone is seen next call.
    """
    for parent in Path(__file__).resolve().parents:
        if (parent / "pyproject.toml").is_file():
            return parent.parent / "recompile-toolchains"
    return Path("__no_recompile_toolchains_checkout__")


def _sibling_toolchains_repo_cached() -> Path:
    """Found sibling checkout, or the sentinel while none is locatable."""
    if _sibling_toolchains_repo.cache_info().currsize:
        return _sibling_toolchains_repo()
    result = _sibling_toolchains_repo()
    if result.name == "__no_recompile_toolchains_checkout__":
        _sibling_toolchains_repo.cache_clear()
    return result
