"""MSVC environment setup for rebrew compiler invocation.

Provides ``msvc_env_from_config()`` to construct subprocess environment
variables (INCLUDE, LIB, PATH, WINEPATH, WINEDEBUG) from a project
configuration.  Image-backed profiles run inside docker and do not need a
host wine/wibo/zine runner; this helper still builds the VCVARS-style env used
by native/plugin compilers and by leftover host-runner config.
"""

from typing import TYPE_CHECKING
lazy import os
lazy from pathlib import Path

lazy from rebrew.utils import safe_shlex_split

if TYPE_CHECKING:
    from rebrew.config import ProjectConfig


def _compiler_dir(value: Path) -> str:
    """The include/lib directory as an env value, ``""`` when none is configured.

    Configured empty (``includes = ""``) is valid and means "the toolchain ships
    its own headers"; ``Path("")`` stringifies to ``"."``, so CL.EXE would get
    ``INCLUDE=.`` — the wine cwd, i.e. the staging directory.  The import is
    local so this module keeps no runtime edge on ``rebrew.config``.
    """
    from rebrew.config import compiler_dir

    return compiler_dir(value)


def resolve_runner_path(runner: str, root: Path) -> str:
    """Resolve a relative runner path (e.g. ``tools/wibo``) against *root*.

    Bare names (``wine``, ``wibo``, ``zine``) and absolute paths pass through
    unchanged — they resolve via PATH or are already absolute.  Path-like
    relative runners break under ``subprocess(cwd=workdir)`` because the
    compile workdir is a temp dir, so they must be anchored to the project
    root (this is the config shape ``rebrew init --install-wibo`` writes).
    """
    rp = Path(runner.replace("\\", "/"))
    if rp.is_absolute() or ("/" not in runner and "\\" not in runner):
        return runner
    return str(root / rp)


def msvc_env_from_config(cfg: ProjectConfig) -> dict[str, str]:
    """Return a subprocess env dict with MSVC6 VCVARS-equivalent variables.

    Derives INCLUDE, LIB, PATH, and WINEPATH from the compiler configuration.
    Sets WINEDEBUG=-all when the runner is Wine/wibo/zine, and
    REBREW_COMPILER_RUNNER to the detected/configured runner name. The
    matcher ignores that env copy; the argv runner comes from the config.
    Approximates ``VCVARS32.BAT`` for invoking CL.EXE under Wine.
    """
    from rebrew.compiler.toolchain import select_host_pe_runner
    from rebrew.config.env import pe_runner_name

    env = {**os.environ}
    # The runner must come from the project config. Drop any ambient
    # REBREW_COMPILER_RUNNER (a shell export, direnv, a CI job) before
    # writing the configured one below, so the subprocess env never carries
    # a runner the project did not name.
    env.pop("REBREW_COMPILER_RUNNER", None)
    parts = safe_shlex_split(cfg.compiler_command)
    runner = cfg.compiler_runner
    if not runner and parts and pe_runner_name(parts[0]):
        runner = parts[0]
    runner = select_host_pe_runner(runner)
    # Basename match ("tools/wibo" is still wibo) so WINEDEBUG applies to
    # the --install-wibo config shape.
    if runner and pe_runner_name(runner):
        env["WINEDEBUG"] = "-all"
    if runner:
        env["REBREW_COMPILER_RUNNER"] = resolve_runner_path(runner, cfg.root)
    # Skip the runner prefix (wine/wibo/zine) to find the CL.EXE path
    # (match basenames so "tools/wibo /vc/CL.EXE" is handled correctly)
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

    # Ensure Wine can find C1.DLL, C2.DLL etc. alongside CL.EXE
    # Avoid spurious empty segment / broken separator when either side is empty
    existing_winepath = env.get("WINEPATH", "")
    if bin_dir:
        env["WINEPATH"] = f"{bin_dir};{existing_winepath}" if existing_winepath else bin_dir
        env["PATH"] = os.pathsep.join(part for part in (bin_dir, env.get("PATH", "")) if part)
    elif existing_winepath:
        env["WINEPATH"] = existing_winepath

    return env
