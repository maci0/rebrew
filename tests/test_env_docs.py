"""Guard the runtime env-var documentation against drift.

Two directions, both over the names the code actually mentions:

* every ``REBREW_*`` name in ``src/`` Python, ``tools/*.py``, and the two
  ``tools/ci_install_*.sh`` helpers (minus the compile-time defines, CMake
  variables emitted for generated projects, C header guards and launcher settings below)
  appears in ``docs/CONFIG.md``; the Python names also appear in
  ``.env.example`` (the shell-only install destinations stay out of the
  ``rebrew`` runtime template);
* every ``REBREW_*`` name in ``.env.example`` is read somewhere, so the
  template cannot advertise a knob that does not exist.  The names below that
  never reach the process environment are exempt from both directions:
  ``.env.example`` lists some of them precisely to say "not a knob"
  (``REBREW_XVFB_AUTH``).
"""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path

from parse_util import package_py_files, package_py_text

_REPO = Path(__file__).resolve().parents[1]
_NAME_RE = re.compile(r"(?<![A-Za-z0-9_])REBREW_[A-Z0-9_]+")

#: REBREW_* names that never reach the process environment: preprocessor
#: defines (``-DREBREW_ALLOW_NAKED``), CMake variables the generated
#: ``rebrew build cmake-sources`` CMakeLists consumes, a generated C header guard,
#: a binsync state-dir marker, the ownership cookie rebrew stamps on its own
#: Xvfb child (read back from ``/proc``, never set by the analyst), and
#: Python identifier fragments.
_NOT_ENV_VARS = frozenset(
    {
        "REBREW_ALLOW_NAKED",
        "REBREW_DEBUG_INFO",
        "REBREW_DIR",
        "REBREW_EXTERNAL_LIBS",
        "REBREW_GLOBALS_H",
        # Generated CMake-local variables, not process environment settings.
        "REBREW_CMAKE_AR_COMMAND",
        "REBREW_EXECUTABLE",
        "REBREW_LINK_EXE",
        "REBREW_RUNNER_TIMEOUT",  # Set inside the CMake image wrapper.
        "REBREW_LLM_",
        "REBREW_NAKED",
        "REBREW_FLIRT_SIGS_DIR_ENV",
        "REBREW_PROJECTS_ROOT_ENV",
        "REBREW_SKILLS_DIR_ENV",
        # Shell-local in the CI installers (``REBREW_ROOT="$(pwd)"``), spent only
        # on the ``--remap-path-prefix``/``BUILD_PATH_PREFIX_MAP`` exports.
        "REBREW_ROOT",
        "REBREW_SOURCES",
        "REBREW_STATE_VERSION",
        "REBREW_TOML",
        "REBREW_XVFB_AUTH",
    }
)


# Environment set by managed launchers. Rebrew checks these values when present,
# but the public config and example are for configuring Rebrew itself.
_LAUNCHER_ENV = frozenset(
    {
        "REBREW_BINARY",
        "REBREW_DOCKER_BINARY",
        "REBREW_JOBS_ADDR",
        "REBREW_JOB_COMPILE_SOCKET",
        "REBREW_JOB_DIR",
        "REBREW_JOB_DOCKER_IMAGE",
        "REBREW_JOB_TOKEN",
        "REBREW_MANAGED_COMPILERS",
        "REBREW_MANAGED_COMPILE_LIMIT",
        "REBREW_MANAGED_RECOMPILE_URL",
        "REBREW_WORKSPACE",
    }
)


@cache
def _source_names() -> set[str]:
    """REBREW_* tokens under ``src/`` and ``tools/*.py``.

    Cached: ``test_every_env_var_is_documented`` and
    ``test_env_example_has_no_phantom_vars`` both walk the same trees.
    """
    names: set[str] = set()
    # package_py_files walks each tree once per process (shared with the
    # errors/temp-dir scans); bodies come from the same text cache, with a
    # lossy fallback for any non-UTF-8 tool bytes.
    for root in (_REPO / "src" / "rebrew", _REPO / "tools"):
        for path in package_py_files(root):
            try:
                text = package_py_text(path)
            except UnicodeDecodeError:
                text = path.read_text(encoding="utf-8", errors="replace")
            names.update(_NAME_RE.findall(text))
    return names - _NOT_ENV_VARS


@cache
def _shell_installer_names() -> set[str]:
    """Env knobs read only by the CI host-tool installers, not the package."""
    names: set[str] = set()
    for path in (_REPO / "tools").glob("ci_install_*.sh"):
        names.update(_NAME_RE.findall(path.read_text(encoding="utf-8", errors="replace")))
    return names - _NOT_ENV_VARS


@cache
def _config_md() -> str:
    return (_REPO / "docs" / "CONFIG.md").read_text(encoding="utf-8")


@cache
def _env_example() -> str:
    return (_REPO / ".env.example").read_text(encoding="utf-8")


class TestEnvVarDocs:
    def test_every_env_var_is_documented(self) -> None:
        doc = _config_md()
        example = _env_example()
        undocumented = sorted(
            name
            for name in _source_names() - _LAUNCHER_ENV
            if name not in doc or name not in example
        )
        assert not undocumented, f"undocumented env vars: {undocumented}"
        assert not _LAUNCHER_ENV.intersection(_NAME_RE.findall(doc + example))

    def test_shell_installer_vars_documented(self) -> None:
        doc = _config_md()
        undocumented = sorted(name for name in _shell_installer_names() if name not in doc)
        assert not undocumented, f"undocumented shell installer vars: {undocumented}"

    def test_env_example_has_no_phantom_vars(self) -> None:
        example = _env_example()
        known = _source_names() | _NOT_ENV_VARS
        phantom = sorted({name for name in _NAME_RE.findall(example) if name not in known})
        assert not phantom, f".env.example documents vars the code never reads: {phantom}"
