"""smoke_wheel_install.py — assert the installed wheel is importable and complete.

The package job installs the built wheel into a throwaway venv and imports it,
so a ``[tool.setuptools] package-data`` defect surfaces here, not in a user's
install. ``MANIFEST.in`` and ``package-data`` are separate mechanisms; the
asserted runtime files are those neither ``import rebrew`` nor the console
script reads (a wheel without ``agent-skills/`` runs but fails the first
``rebrew skills list``).

Every declared console script then runs as the installer wrote it: no other
gate exercises that shim (the static check imports ``[project.scripts]``
modules in the *dev* tree). ``rebrew --help`` covers every command, including
build hooks, so an import chain reaching something the wheel lacks fails here,
not on first use.

Run with the *installed* interpreter so imports resolve to the wheel's
site-packages, not ``src/``::

    .venv-pkg/bin/python tools/smoke_wheel_install.py

Exits 0 when the installed distribution imports and carries its runtime
files, else 1 naming the missing path on stderr.
"""

from __future__ import annotations

lazy import os
lazy import subprocess
lazy import sys
lazy import tomllib
lazy from importlib.metadata import EntryPoint, PackageNotFoundError, entry_points, version
lazy from pathlib import Path, PurePosixPath

DIST_NAME = "rebrew"

# A console script that hangs on `--help` is a wedged install, not a slow one.
_SCRIPT_TIMEOUT = 60

# Runtime files relative to the installed package (dirs via is_dir(), files via is_file()).
RUNTIME_ENTRIES: tuple[tuple[str, str], ...] = (
    ("agent-skills", "dir"),
    ("AGENTS.md.template", "file"),
    ("PRINCIPLES.md", "file"),
    ("codegen_corpus.json", "file"),
    # Read from the installed package: vendored toolchain manifest, seccomp
    # profile, unshare runner source (compiler/), report templates
    # (coverage/report.py PackageLoader). Without them `--help` works but the
    # first toolchain build, offline-VM run, or report render fails.
    ("compiler/toolchains.json", "file"),
    ("compiler/offline-vm-seccomp.json", "file"),
    ("compiler/unshare_runner.c", "file"),
    ("templates/report", "dir"),
    ("rebrew.schema.json", "file"),
    # PEP 561 markers (METADATA claims ``Typing :: Typed``); if the
    # ``**/py.typed`` glob stops matching, only consumers' type checkers notice.
    ("py.typed", "file"),
    ("workspace/py.typed", "file"),
)

# Each ``agent-skills/`` directory is a skill and needs ``SKILL.md``;
# ``rebrew skills list`` and ``rebrew init`` skip one without it.
SKILL_MANIFEST = "SKILL.md"


def missing_skill_manifests(package: Path) -> list[str]:
    """Paths of installed skill directories that carry no ``SKILL.md``."""
    root = package / "agent-skills"
    if not root.is_dir():
        return []
    return [
        str(skill / SKILL_MANIFEST)
        for skill in sorted(root.iterdir())
        if skill.is_dir() and not (skill / SKILL_MANIFEST).is_file()
    ]


def _wheel_globs(source: Path) -> tuple[list[str], list[str]]:
    """(package-data, exclude-package-data) globs from ``pyproject.toml``."""
    data = tomllib.loads((source.parent.parent / "pyproject.toml").read_text(encoding="utf-8"))
    return (
        list(data["tool"]["setuptools"]["package-data"]["rebrew"]),
        list(data["tool"]["setuptools"]["exclude-package-data"]["rebrew"]),
    )


def _iter_package_files(root: Path) -> list[Path]:
    """Regular files under *root*, pruning ``__pycache__`` during the walk.

    ``Path.rglob`` still descends into every bytecode tree and filters after;
    pruning keeps those directories off the path list entirely.
    """
    found: list[Path] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in files:
            if name.endswith(".pyc"):
                continue
            found.append(Path(dirpath) / name)
    return found


def declared_installed_files(
    source: Path, *, globs: tuple[list[str], list[str]] | None = None
) -> set[str]:
    """Files the wheel rules declare, from ``pyproject.toml`` globs.

    Every ``.py`` under a package directory plus every non-``.py`` matching
    ``package-data``, minus ``exclude-package-data``. Derived from the
    globs, not the source tree, which would also declare stray files.
    """
    patterns, excluded = _wheel_globs(source) if globs is None else globs
    declared: set[str] = set()
    # Walk once: record dirs that hold ``__init__.py`` so package membership
    # is set lookup, not a chain of ``is_file`` stats per ``.py``.
    init_dirs: set[Path] = set()
    files: list[Path] = []
    for dirpath, dirs, names in os.walk(source):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        directory = Path(dirpath)
        if "__init__.py" in names:
            init_dirs.add(directory)
        for name in names:
            if name.endswith(".pyc"):
                continue
            files.append(directory / name)

    def _packaged(path: Path) -> bool:
        directory = path.parent
        while True:
            if directory not in init_dirs:
                return False
            if directory == source:
                return True
            directory = directory.parent

    for path in files:
        rel = PurePosixPath(path.relative_to(source).as_posix())
        if any(rel.full_match(pattern) for pattern in excluded):
            continue
        if path.suffix == ".py":
            if _packaged(path):
                declared.add(rel.as_posix())
        elif any(rel.full_match(pattern) for pattern in patterns):
            declared.add(rel.as_posix())
    return declared


def unexpected_installed_files(package: Path) -> list[str]:
    """Installed files under *package* the wheel rules do not declare.

    Catches stray test/bench files or stale ``build/lib`` copies the runtime
    never reads but every install pays for. Declared is
    :func:`declared_installed_files`; anything else on disk is undeclared.
    ``AGENTS.md`` is ignored on both sides (an editable install's package
    directory is the source tree, where the exclude rules drop them; the
    wheel test owns the shipped-AGENTS.md ban), as is the smoke run's own
    ``__pycache__``/``.pyc`` residue.
    """
    source = Path(__file__).resolve().parent.parent / "src" / "rebrew"
    globs = _wheel_globs(source)
    declared = declared_installed_files(source, globs=globs)
    _, excluded = globs
    installed = set()
    for path in _iter_package_files(package):
        rel = PurePosixPath(path.relative_to(package).as_posix())
        # Editable installs hold exclude-package-data docs; the wheel test owns the AGENTS.md ban.
        if any(rel.full_match(pattern) for pattern in excluded):
            continue
        installed.add(rel.as_posix())
    return [f"unexpected installed file {package / rel}" for rel in sorted(installed - declared)]


def missing_declared_files(package: Path) -> list[str]:
    """Declared files absent from the installed package.

    Symmetric to :func:`unexpected_installed_files`: without it the gate
    that compares the whole installed set with the declared deliverables
    only names additions, so a wheel rule dropping a runtime file that
    ``RUNTIME_ENTRIES`` does not list (a ``.py`` module, a reference doc)
    passes the smoke while naming every whole-set extra.
    """
    source = Path(__file__).resolve().parent.parent / "src" / "rebrew"
    declared = declared_installed_files(source)
    return [
        f"missing declared file {package / rel}"
        for rel in sorted(declared)
        if not (package / rel).is_file()
    ]


def _is_ours(ep: EntryPoint) -> bool:
    """Whether *ep* belongs to the installed rebrew distribution.

    The smoke venv also holds runtime dependencies with their own console scripts.
    """
    dist = ep.dist
    if dist is None:
        return False
    return dist.metadata["Name"].lower().replace("_", "-") == DIST_NAME


def console_scripts() -> list[str]:
    """Every console script the *installed* distribution declares, sorted."""
    return sorted(ep.name for ep in entry_points(group="console_scripts") if _is_ours(ep))


def unusable_console_scripts(names: list[str] | None = None) -> list[str]:
    """Console scripts the installer did not write, or that do not start.

    One message per offending script, located beside the running interpreter
    (the package job's install), so this reads the installer's shim, not a
    checkout on ``sys.path``.
    """
    bin_dir = Path(sys.executable).parent
    failures: list[str] = []
    for name in names if names is not None else console_scripts():
        shim = bin_dir / name
        if not shim.is_file():
            failures.append(f"no console script installed at {shim}")
            continue
        try:
            result = subprocess.run(
                [str(shim), "--help"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_SCRIPT_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired:
            failures.append(f"{name} --help did not exit within {_SCRIPT_TIMEOUT}s")
            continue
        if result.returncode != 0:
            last = (result.stderr or result.stdout).strip().splitlines()
            detail = last[-1] if last else "no output"
            failures.append(f"{name} --help exited {result.returncode}: {detail}")
    return failures


def check(probe_scripts: bool = True) -> list[str]:
    """Return one message per missing runtime file; empty means the wheel is complete.

    ``probe_scripts=False`` checks only packaged files.
    """
    try:
        installed = version(DIST_NAME)
    except PackageNotFoundError:
        return [f"{DIST_NAME} is not installed in {sys.prefix}"]
    # Deferred so this loads when rebrew is not installed (the reported failure).
    import rebrew

    package = Path(rebrew.__file__).resolve().parent
    print(f"{DIST_NAME} {installed} from {package}", file=sys.stderr)
    missing: list[str] = []
    for entry, kind in RUNTIME_ENTRIES:
        path = package / entry
        present = path.is_dir() if kind == "dir" else path.is_file()
        if not present:
            missing.append(f"missing {kind} {path}")
    missing.extend(f"missing file {path}" for path in missing_skill_manifests(package))
    missing.extend(unexpected_installed_files(package))
    missing.extend(missing_declared_files(package))
    if probe_scripts:
        missing.extend(unusable_console_scripts())
    return missing


def main() -> int:
    missing = check()
    for message in missing:
        print(f"error: {message}", file=sys.stderr)
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
