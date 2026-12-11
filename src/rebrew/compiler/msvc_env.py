"""MSVC environment setup for rebrew compiler invocation.

``msvc_env_from_config()`` builds subprocess env vars (INCLUDE, LIB, PATH,
WINEPATH, WINEDEBUG) from project config.  Image-backed profiles run in docker
without a host wine/wibo/zine runner; native/plugin compilers and leftover
host-runner config still use this VCVARS-style env.
"""

from typing import TYPE_CHECKING
lazy import os
lazy from pathlib import Path

lazy from rebrew.utils import safe_shlex_split

if TYPE_CHECKING:
    from rebrew.config import ProjectConfig


def _compiler_dir(value: Path) -> str:
    """The include/lib directory as an env value, ``""`` when none is configured.

    ``includes = ""`` is valid ("toolchain ships its own headers"), but
    ``Path("")`` stringifies to ``"."``, giving CL.EXE ``INCLUDE=.`` (the wine
    cwd, the staging directory).  Local import: no runtime edge on
    ``rebrew.config``.
    """
    from rebrew.config import compiler_dir

    return compiler_dir(value)


def resolve_runner_path(runner: str, root: Path) -> str:
    """Resolve a relative runner path (e.g. ``tools/wibo``) against *root*.

    Bare names (``wine``, ``wibo``, ``zine``, resolved via PATH) and absolute
    paths pass through.  Relative path runners (the shape
    ``rebrew init --install-wibo`` writes) break under
    ``subprocess(cwd=workdir)`` with a temp workdir, so they are anchored to
    the project root.
    """
    rp = Path(runner.replace("\\", "/"))
    if rp.is_absolute() or ("/" not in runner and "\\" not in runner):
        return runner
    return str(root / rp)


def msvc_env_from_config(cfg: ProjectConfig) -> dict[str, str]:
    """Return a subprocess env dict with MSVC6 VCVARS-equivalent variables.

    Approximates ``VCVARS32.BAT`` for CL.EXE under Wine: INCLUDE, LIB, PATH
    and WINEPATH from compiler config, WINEDEBUG=-all for a Wine/wibo/zine
    runner, and REBREW_COMPILER_RUNNER set to the detected/configured runner
    (the matcher ignores it; the argv runner comes from config).
    """
    from rebrew.compiler.headless import environ_snapshot
    from rebrew.compiler.toolchain import select_host_pe_runner
    from rebrew.config.env import pe_runner_name

    # Locked copy: a peer thread publishing Xvfb between items tears the
    # XAUTHORITY/display pair (and can raise on the size-changing iteration).
    env = environ_snapshot()
    # Drop any ambient REBREW_COMPILER_RUNNER (shell, direnv, CI) so the
    # subprocess only carries the runner the project config names.
    env.pop("REBREW_COMPILER_RUNNER", None)
    parts = safe_shlex_split(cfg.compiler_command)
    runner = cfg.compiler_runner
    if not runner and parts and pe_runner_name(parts[0]):
        runner = parts[0]
    runner = select_host_pe_runner(runner)
    # Basename match: "tools/wibo" (--install-wibo shape) still gets WINEDEBUG.
    if runner and pe_runner_name(runner):
        env["WINEDEBUG"] = "-all"
    if runner:
        env["REBREW_COMPILER_RUNNER"] = resolve_runner_path(runner, cfg.root)
    # Skip runner prefixes by basename ("tools/wibo /vc/CL.EXE") to find CL.EXE
    cl_parts = [p for p in parts if not pe_runner_name(p)]
    if cl_parts:
        cl_path = Path(cl_parts[0])
        if not cl_path.is_absolute():
            cl_path = cfg.root / cl_path
        bin_dir = str(cl_path.parent)
    else:
        bin_dir = ""
    inc_dir = _compiler_dir(cfg.compiler_includes)
    lib_dir = _compiler_dir(cfg.compiler_libs)

    # Windows-style env vars consumed by CL.EXE
    env["INCLUDE"] = inc_dir
    env["LIB"] = lib_dir

    # Wine finds C1.DLL, C2.DLL beside CL.EXE; no empty segment when a side is empty
    existing_winepath = env.get("WINEPATH", "")
    if bin_dir:
        env["WINEPATH"] = f"{bin_dir};{existing_winepath}" if existing_winepath else bin_dir
        env["PATH"] = os.pathsep.join(part for part in (bin_dir, env.get("PATH", "")) if part)
    elif existing_winepath:
        env["WINEPATH"] = existing_winepath

    return env
