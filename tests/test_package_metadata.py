"""Declared-package contract — the wheel METADATA must match the source.

Three things break on a user's machine and nowhere else, so they need a gate
here rather than a report:

* a third-party top-level import in ``src/rebrew`` that no
  ``[project].dependencies`` / optional-extra line claims — the wheel
  installs cleanly, then the command that imports it dies with ImportError;
* a requirement nothing under ``src/rebrew`` imports, which installs on every
  user's machine and is reachable by no code, so it only widens the
  install-time and CVE surface until the import that justified it is dropped;
* a ``[project.scripts]`` target that no longer resolves (renamed module,
  dropped ``main_entry``) — pip writes a console script that fails on first
  run, and the only test run of it would be on someone else's box.

``check_sdist_wheel.py`` covers which *files* ship; this covers what the
metadata *declares*.
"""

from __future__ import annotations

import ast
import importlib
import re
import sys
import tomllib
from functools import cache
from importlib.metadata import distribution
from pathlib import Path, PurePosixPath
from typing import Any
lazy from collections.abc import Mapping

import pytest
from collect_inventory import start_collect_only
from parse_util import package_py_files, package_py_text, read_test_file
from session_cache import build_once
from stmt_walk import iter_statements

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "rebrew"

# Import names whose normalized (PEP 503) distribution name differs; every
# other module must match its import name.
_IMPORT_NAME_TO_DISTRIBUTION = {
    "elftools": "pyelftools",
    "flirt": "python-flirt",
    "tree_sitter": "tree-sitter",
    "tree_sitter_c": "tree-sitter-c",
    "yaml": "pyyaml",
}

# Reverse map: the module name a declared distribution must appear under to
# count as used.
_DISTRIBUTION_TO_IMPORT_NAME = {v: k for k, v in _IMPORT_NAME_TO_DISTRIBUTION.items()}

# Imports exempt from the declaration check, each with the distribution,
# extra, or tool environment that supplies it.
_OPTIONAL_IMPORTS = {
    "angr": "prove extra; matching/prove.py raises a clear error without it, "
    "and doctor/ reports it as missing",
    "declib": "binsync extra; only rebrew.binsync.serial touches it",
    "m2c": "m2c dependency group (commit-pinned), never in wheel METADATA; "
    "decompiler.py find_spec-probes it and drops the backend when absent",
    "ppdeep": "no requirement ships it: a user-installed PyPI distribution for "
    "the ssdeep family; fingerprints.py probes it and omits the key when absent",
    "pypcode": "no requirement ships it: a `prove` extra install via angr, or a "
    "kuna tool env; decompiler.py probes uv tool roots and falls back",
    "rapidfuzz": "core wheel requirement, also checked by the scoring preflight",
    "resembl": "similarity dependency group, never in wheel METADATA",
    "tlsh": "no requirement ships it: a user-installed PyPI distribution for "
    "TLSH; fingerprints.py probes it and omits the key when absent",
}

# Helpers that import a module by name, hidden from the `import` scan; each
# literal passed to one is a dependency edge the manifest must account for.
# Matched on the callee's last dotted component, so attribute calls
# (``importlib.util.find_spec("m2c")``, decompiler.py's only m2c path) count.
# New optional-import helpers join this set.
_DYNAMIC_IMPORT_HELPERS = frozenset(
    {"__import__", "_optional_backend", "find_spec", "import_module"}
)

# Wheel requirements no ``src/rebrew`` module imports, present only to floor a
# transitive edge. Every entry (including one whose import was dropped) needs
# the reason users still get it installed.
_PIN_ONLY_REQUIREMENTS = {
    "gitpython": "angr pulls it for its own VCS access; the floor carries the "
    "RCE-class advisory fix (3.1.58+) that angr's own range does not",
    "idna": "httpx pulls it for IDNA; the floor forces the Unicode-property DoS "
    "fix (3.15+) through httpx's tree, which is left unpinned upstream",
}

# ``rebrew`` is the package under test, not its own dependency.
_LOCAL_IMPORTS = {"rebrew"}

# No lock distribution is reachable only through the lock: declib's
# ``setuptools``/``toml`` edges are reachable via the lock graph, so this set
# stays empty until a stanza appears that no declared requirement reaches.
_LOCK_ONLY_DISTRIBUTIONS: set[str] = set()

_DEV_TREES = ("tests", "tools")


@cache
def _pyproject() -> dict[str, object]:
    """Parsed ``pyproject.toml``; declaration gates re-read the same manifest."""
    with (ROOT / "pyproject.toml").open("rb") as fh:
        return tomllib.load(fh)


@cache
def _declared_distributions() -> set[str]:
    """Every distribution name the wheel METADATA can pull, across all extras."""
    project = _pyproject()["project"]
    assert isinstance(project, dict)
    specs: list[str] = list(project["dependencies"])
    for extra in project["optional-dependencies"].values():
        specs.extend(extra)
    names = set()
    for spec in specs:
        # Strip the version floor and any environment marker.
        requirement = spec.split(";", 1)[0]
        name = requirement.split("[", 1)[0].split(">", 1)[0]
        name = name.split("<", 1)[0].split("=", 1)[0].split("!", 1)[0]
        name = name.split("~", 1)[0].split(" ", 1)[0]
        if "@" in name:
            name = name.split("@", 1)[0]
        names.add(name.strip().lower())
    return names


@cache
def _local_module_names() -> set[str]:
    """Top-level modules this repo ships, so a sibling import is not third-party.

    Read off the filesystem rather than kept by hand: a test module that
    imports another test module is the common case, and a list of those
    names would need editing on every new helper. Cached: several
    declaration gates walk the same trees for stems only.
    """
    names = set(_LOCAL_IMPORTS)
    for tree in (SRC, *(ROOT / name for name in _DEV_TREES)):
        for path in package_py_files(tree):
            names.add(path.stem)
    names.add("tools")
    return names


@cache
def _tests_py_files() -> tuple[Path, ...]:
    """``tests/**/*.py`` paths; collection audits re-walk the same tree."""
    return tuple(
        path for path in sorted((ROOT / "tests").rglob("*.py")) if "__pycache__" not in path.parts
    )


def _imported_modules(
    root: Path = SRC, scanned: Mapping[Path, frozenset[str]] | None = None
) -> set[str]:
    """Top-level modules imported, statically or by name, under ``root``.

    A path in *scanned* (a :func:`_shared_imports` map) is read from it. Any
    other file is parsed once per process, whichever file or directory scan
    reaches it first. The suite does not rewrite a path it has already scanned.
    """
    paths = [root] if root.is_file() else root.rglob("*.py")
    known = scanned or {}
    found: set[str] = set()
    for path in paths:
        found |= known[path] if path in known else _file_imports(path)
    return found


def _shared_imports(
    tmp_path_factory: pytest.TempPathFactory, name: str, trees: tuple[Path, ...]
) -> dict[Path, frozenset[str]]:
    """:func:`_file_imports` of every file under *trees*, scanned once per session.

    The first xdist worker to ask parses the files; the others read its
    result, so a repo scan costs one parse per file per session.
    """

    def _scan(_directory: Path) -> dict[str, list[str]]:
        return {
            path.relative_to(ROOT).as_posix(): sorted(_file_imports(path))
            for tree in trees
            for path in tree.rglob("*.py")
        }

    _, scanned = build_once(tmp_path_factory, f"package-metadata-{name}", _scan)
    return {ROOT / rel: frozenset(names) for rel, names in scanned.items()}


@pytest.fixture(scope="module")
def src_imports(tmp_path_factory: pytest.TempPathFactory) -> dict[Path, frozenset[str]]:
    """Each file's imports under ``src/rebrew``."""
    return _shared_imports(tmp_path_factory, "src-imports", (SRC,))


@pytest.fixture(scope="module")
def dev_imports(tmp_path_factory: pytest.TempPathFactory) -> dict[Path, frozenset[str]]:
    """Each file's imports under the dev trees (``tests/``, ``tools/``)."""
    return _shared_imports(
        tmp_path_factory, "dev-imports", tuple(ROOT / name for name in _DEV_TREES)
    )


@cache
def _file_imports(path: Path) -> frozenset[str]:
    found: set[str] = set()
    # Package bodies share parse_util's text cache (src scan only); dev-tree
    # files keep a direct read — tmp_path probes never enter the cache there.
    text = package_py_text(path) if path.is_relative_to(SRC) else path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))
    # A dynamic-import call spells its helper's name, so a file that names none
    # needs only its statements, which hold every import.
    dynamic = any(helper in text for helper in _DYNAMIC_IMPORT_HELPERS)
    for node in ast.walk(tree) if dynamic else iter_statements(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module.split(".", 1)[0])
        elif isinstance(node, ast.Call):
            if _callee_name(node.func).rsplit(".", 1)[-1] not in _DYNAMIC_IMPORT_HELPERS:
                continue
            for arg in node.args:
                if not isinstance(arg, ast.Constant) or not isinstance(arg.value, str):
                    continue
                if arg.value.startswith("."):
                    continue
                found.add(arg.value.split(".", 1)[0])
    return frozenset(found)


def _callee_name(func: ast.expr) -> str:
    """The dotted path a call target spells out, or "" when it is computed."""
    parts: list[str] = []
    node: ast.expr = func
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join([node.id, *reversed(parts)])


def _requirement_name(spec: str) -> str:
    """The distribution name of one requirement specifier, lowercased."""
    return re.split(r"[\s\[<>=!~@;]", spec, maxsplit=1)[0].strip().lower()


def _unbounded(specs: list[str]) -> list[str]:
    """Requirements with a floor but no ceiling.

    A resolver takes the newest admissible version, so an uncapped floor lets
    the next major of the package land in a user's environment the day it is
    published, with no review step in between.
    """
    # Check only the specifier part: a ``<`` in the environment marker
    # (``python_version < '3.15'``) is not a version ceiling.
    return [
        s
        for s in specs
        if ">=" in s.split(";", 1)[0]
        and "<" not in s.split(";", 1)[0]
        and "==" not in s.split(";", 1)[0]
    ]


def _broad_zero_x(specs: list[str]) -> list[str]:
    """0.x requirements whose ceiling admits the next minor (a breaking
    change under 0.x versioning, as typer 0.29 demonstrated)."""
    # A <0.N ceiling bounds the minor; <1 (or no ceiling) admits any 0.x.
    return [
        s
        for s in specs
        if re.search(r">=0\.\d+", s.split(";", 1)[0])
        and not re.search(r"<0\.\d+", s.split(";", 1)[0])
    ]


def _unpinned(specs: list[str]) -> list[str]:
    """Requirements a resolver can move without the manifest changing.

    A version specifier is a floor; a direct reference (``name @ url``) pins
    the artifact but says nothing about *which* revision of a moving VCS it
    is, so those are returned too and checked separately.
    """
    return [s for s in specs if not any(op in s for op in ("==", ">=", "~=", "<", ">", "!="))]


class TestDeclaredDependencies:
    def test_every_third_party_import_is_declared(
        self, src_imports: Mapping[Path, frozenset[str]]
    ) -> None:
        """An import with no Requires-Dist line installs cleanly and fails at
        runtime, so the stdlib set comes from the running interpreter."""
        stdlib = set(sys.stdlib_module_names)
        declared = _declared_distributions()
        undeclared = set()
        for name in _imported_modules(SRC, src_imports):
            if name in stdlib or name in _LOCAL_IMPORTS or name in _OPTIONAL_IMPORTS:
                continue
            if name in declared or _IMPORT_NAME_TO_DISTRIBUTION.get(name, name) in declared:
                continue
            undeclared.add(name)
        assert not undeclared, (
            "imported but not declared in [project].dependencies or an extra "
            f"(add a floor, or an entry in _OPTIONAL_IMPORTS with its reason): "
            f"{sorted(undeclared)}"
        )

    def test_every_declared_requirement_is_imported(
        self, src_imports: Mapping[Path, frozenset[str]]
    ) -> None:
        """A requirement nothing imports is installed on every user's machine
        and reachable by nothing, so it widens the install-time and CVE surface
        for no feature.  Its ``Requires-Dist`` line reads as a contract the code
        keeps, so only the code failing reveals the rot.

        Scoped to the requirements that reach the wheel METADATA (the runtime
        list and the extras).  A dev group is never installed for a user, and
        half of it is invoked as a tool rather than imported, so gating it
        would encode the tool-versus-library split as an allowlist.
        """
        imported = _imported_modules(SRC, src_imports)
        unused = []
        for name in sorted(_declared_distributions()):
            if name in _PIN_ONLY_REQUIREMENTS:
                continue
            import_name = _DISTRIBUTION_TO_IMPORT_NAME.get(name, name)
            if import_name in imported or import_name.replace("_", "-") in imported:
                continue
            unused.append(name)
        assert not unused, (
            "declared in [project].dependencies or an extra but imported "
            f"nowhere under src/rebrew: {unused} (remove the requirement, or "
            "give it an entry in _PIN_ONLY_REQUIREMENTS with the reason it "
            "still ships)"
        )

    def test_every_lock_distribution_is_reachable_or_declared_lock_only(self) -> None:
        """A lock stanza no manifest line reaches is dead weight in every
        ``uv sync`` and the SBOM: it carries CVE surface no feature uses.

        Reachable means declared directly, or reachable through a declared
        package's own ``dependencies`` in the lock (declib's ``setuptools`` /
        ``toml`` edges are reachable that way). ``_LOCK_ONLY_DISTRIBUTIONS``
        is the declared exception slot when a stanza has no such path.
        """
        lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
        packages = lock["package"]
        by_name: dict[str, dict[str, Any]] = {}
        for package in packages:
            assert isinstance(package, dict)
            name = str(package["name"]).lower()
            by_name.setdefault(name, package)
        declared: set[str] = set(_declared_distributions())
        for group in _pyproject()["dependency-groups"].values():
            for spec in group:
                declared.add(_requirement_name(spec).lower())
        reachable: set[str] = set()
        stack = [name for name in declared if name in by_name]
        while stack:
            current = stack.pop()
            if current in reachable:
                continue
            reachable.add(current)
            for dep in by_name[current].get("dependencies", []):
                assert isinstance(dep, dict)
                dep_name = str(dep["name"]).lower()
                if dep_name in by_name and dep_name not in reachable:
                    stack.append(dep_name)
        unreachable = set(by_name) - reachable - _LOCK_ONLY_DISTRIBUTIONS - {"rebrew"}
        assert not unreachable, (
            "lock distributions no declared requirement reaches "
            f"(prune via `uv lock`, or declare why it stays in "
            f"_LOCK_ONLY_DISTRIBUTIONS): {sorted(unreachable)}"
        )
        assert set(by_name) >= _LOCK_ONLY_DISTRIBUTIONS, (
            "_LOCK_ONLY_DISTRIBUTIONS names a distribution absent from the lock"
        )

    def test_dependency_floors_are_present(self) -> None:
        """A bare requirement lets a resolver pick a version with a known
        advisory; every floor here tracks an audited uv.lock version."""
        project = _pyproject()["project"]
        assert isinstance(project, dict)
        floored = [
            spec
            for spec in project["dependencies"]
            if not any(op in spec for op in ("==", ">=", "~=", "<", ">", "!="))
            and not re.fullmatch(r"[A-Za-z0-9_-]+ @ https://[^ ]+#sha256=[0-9a-f]{64}", spec)
        ]
        assert not floored, f"unversioned runtime requirements: {floored}"

    @pytest.mark.parametrize("extra", sorted(_pyproject()["project"]["optional-dependencies"]))
    def test_extra_floors_are_present(self, extra: str) -> None:
        """The extras ship in the wheel METADATA, so a bare name there resolves
        without the floor the runtime list carries.  A package pulled by an
        extra lands in the user's env under the same advisories."""
        assert not _unpinned(_pyproject()["project"]["optional-dependencies"][extra]), (
            f"unversioned requirements in the {extra} extra: "
            f"{_unpinned(_pyproject()['project']['optional-dependencies'][extra])}"
        )

    @pytest.mark.parametrize("group", sorted(_pyproject()["dependency-groups"]))
    def test_group_floors_are_present(self, group: str) -> None:
        """A dev group is resolved by `uv sync` on every contributor machine
        and in CI, so a bare name there is an unpinned advisory path too.

        Two requirements are legitimately bare: a `[tool.uv.sources]` entry
        pins the artifact itself, by path (the sibling ``resembl`` checkout)
        or by a commit-pinned direct reference (``m2c``).  A name that
        carries neither a version specifier nor a source is unpinned.
        """
        sources = _pyproject().get("tool", {}).get("uv", {}).get("sources", {})
        assert isinstance(sources, dict)
        unpinned = [
            spec
            for spec in _unpinned(_pyproject()["dependency-groups"][group])
            if " @ " not in spec and _requirement_name(spec) not in sources
        ]
        assert not unpinned, f"unversioned requirements in the {group} group: {unpinned}"

    @pytest.mark.parametrize("group", sorted(_pyproject()["dependency-groups"]))
    def test_group_requirements_have_a_ceiling(self, group: str) -> None:
        """Same rule as the runtime list: a floor with no ceiling lets the
        next major resolve itself.  A `[tool.uv.sources]` entry is exempt: it
        pins the artifact itself, by path or by a commit-pinned reference.
        """
        sources = _pyproject().get("tool", {}).get("uv", {}).get("sources", {})
        assert isinstance(sources, dict)
        unbounded = [
            spec
            for spec in _unbounded(_pyproject()["dependency-groups"][group])
            if _requirement_name(spec) not in sources
        ]
        assert not unbounded, f"uncapped requirements in the {group} group: {unbounded}"

    def test_runtime_and_extra_requirements_have_a_ceiling(self) -> None:
        """Both lists reach a user as Requires-Dist, where an uncapped floor
        is the whole compatibility contract the resolver sees."""
        project = _pyproject()["project"]
        assert isinstance(project, dict)
        unbounded = _unbounded(project["dependencies"])
        for extra, specs in project["optional-dependencies"].items():
            assert not _unbounded(specs), (
                f"uncapped requirements in the {extra} extra: {_unbounded(specs)}"
            )
        assert not unbounded, f"uncapped runtime requirements: {unbounded}"

    def test_zero_x_requirements_stop_at_next_minor(self) -> None:
        """A ``<1`` ceiling on a 0.x floor admits every future 0.x minor,
        each of which may break as a major would (typer 0.29 removed
        ``TyperPath`` under ``>=0.27,<1``). Lock-free installs resolve the
        newest admissible version, so the ceiling must name the minor."""
        project = _pyproject()["project"]
        assert isinstance(project, dict)
        specs: list[str] = list(project["dependencies"])
        for extra in project["optional-dependencies"].values():
            specs.extend(extra)
        for group in _pyproject()["dependency-groups"].values():
            specs.extend(group)
        broad = _broad_zero_x(specs)
        assert not broad, f"0.x requirements admitting a breaking minor: {broad}"

    def test_vcs_requirements_are_commit_pinned(self) -> None:
        """A git requirement is the one dependency a lock can silently re-point
        at a new commit: the URL survives, the content does not.  Every
        ``name @ git+…`` therefore ends in a full commit, never a branch, tag,
        or short SHA (uv resolves those on every sync)."""
        specs: list[str] = []
        for group in _pyproject()["dependency-groups"].values():
            specs.extend(group)
        for extra in _pyproject()["project"]["optional-dependencies"].values():
            specs.extend(extra)
        floating = [
            spec for spec in specs if " @ git+" in spec and not re.search(r"@[0-9a-f]{40}$", spec)
        ]
        assert not floating, f"git requirements not pinned to a commit: {floating}"

    def test_https_requirements_carry_sha256(self) -> None:
        """An https direct reference names its artifact; without a ``#sha256``
        fragment a republished asset at the same URL resolves silently.  The
        group-floor gate exempts every `` @ `` spec, so an unhashed group URL
        (the ``atheris`` fuzz specs carry one on each branch) would pass every
        other gate here.  The environment marker after ``;`` is not part of the
        URL, so it is stripped before the fragment is read."""
        project = _pyproject()["project"]
        assert isinstance(project, dict)
        specs: list[str] = list(project["dependencies"])
        for extra in project["optional-dependencies"].values():
            specs.extend(extra)
        for group in _pyproject()["dependency-groups"].values():
            specs.extend(group)
        unhashed = [
            spec
            for spec in specs
            if " @ https://" in spec and not re.search(r"#sha256=[0-9a-f]{64}(?:\s|$|;)", spec)
        ]
        assert not unhashed, f"https requirements without a sha256 pin: {unhashed}"

    def test_lock_artifacts_carry_sha256_hashes(self) -> None:
        """Every registry/url lock artifact records a sha256 hash.

        uv writes ``hash = "sha256:..."`` on each sdist/wheel it locks, and
        ``uv sync --locked`` refuses bytes that do not match.  A stanza
        stripped of its hash (hand edit, partial regen) would sync
        unverified artifacts while passing the reachability gate above;
        the SBOM gate only sampled >10 hashed components.  Editable,
        directory, and git sources carry no downloadable artifact hash:
        the git pin is commit-checked by
        ``test_vcs_requirements_are_commit_pinned`` and the directory pin
        by the sibling-checkout gates.
        """
        lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
        unhashed: list[str] = []
        for package in lock["package"]:
            assert isinstance(package, dict)
            source = package.get("source") or {}
            assert isinstance(source, dict)
            if "registry" not in source and "url" not in source and "archive" not in source:
                continue
            name = str(package["name"])
            artifacts: list[dict[str, Any]] = []
            if isinstance(package.get("sdist"), dict):
                artifacts.append(package["sdist"])
            artifacts.extend(w for w in package.get("wheels", []) if isinstance(w, dict))
            assert artifacts, f"lock package {name} carries no sdist/wheels artifact"
            for artifact in artifacts:
                digest = str(artifact.get("hash", ""))
                if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                    unhashed.append(f"{name}: {artifact.get('url', artifact)}")
        assert not unhashed, (
            f"lock artifacts without a sha256 hash (regen via `uv lock`): {unhashed}"
        )


# Distribution names a dependency group carries without a Python import
# anywhere in the tree, each for a reason other than "it was already there".
# A new entry needs that reason; deleting a group line makes the test below
# name it, so the table cannot rot into a silent allowance.
_GROUP_TOOL_ONLY = {
    "ty": "type gate over the configured file list; no module imports it",
    "pre-commit": "the hook runner (`make check`, .pre-commit-config.yaml); no module imports it",
    "ruff": "lint gate over the tree; no module imports it",
    "skills-ref": "the pre-commit 'Validate Agent Skills' hook binary; no module imports it",
    "slipcover": "coverage gate over `make test`; no module imports it",
    "pytest-xdist": "full-suite workers; pytest loads the pytest11 entry point and "
    "tests/pytest_ansi_env.py only injects -n",
}

#: Dev-tree imports that never run in rebrew's environment, with the reason.
#: Each is imported only by a script a test runs under another interpreter,
#: or probed by name for an optional user-installed backend no gate ships.
_EXTERNAL_INTERPRETER_IMPORTS = {
    "tests/binsync_peer.py": {
        "binsync": "run under REBREW_BINSYNC_PYTHON; "
        "BinSync (with PySide6) is not a rebrew dependency",
    },
    "tests/test_fingerprints.py": {
        "ppdeep": "user-installed PyPI distribution; fingerprints.py probes it "
        "and omits the ssdeep key when absent (see _OPTIONAL_IMPORTS)",
        "tlsh": "user-installed PyPI distribution; fingerprints.py probes it "
        "and omits the tlsh key when absent (see _OPTIONAL_IMPORTS)",
    },
    "tools/bench_hotpaths.py": {
        "threadpoolctl": "optional user-installed live pool counter; "
        "_pin_native_thread_env returns the env pin when it is absent",
    },
}


class TestDevTreeDependencies:
    """The manifest's dev half has the same contract as the shipped half.

    A third-party import under ``tests/`` or ``tools/`` with no dev-group entry
    reaches a contributor who runs ``uv sync --frozen`` and fails there, on a
    machine that never sees the optional extras; a group line nothing imports
    installs on every contributor and widens the same surface for nothing.  The
    runtime list has gates for both directions above; these are their dev-tree
    counterparts.
    """

    @staticmethod
    def _dev_trees() -> list[Path]:
        return [ROOT / name for name in _DEV_TREES]

    @staticmethod
    def _declared_everywhere() -> set[str]:
        groups = _pyproject().get("dependency-groups", {})
        assert isinstance(groups, dict)
        return _declared_distributions() | {
            _requirement_name(spec) for group in groups.values() for spec in group
        }

    def test_import_scan_parses_each_file_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tree = tmp_path / "pkg"
        tree.mkdir()
        (tree / "a.py").write_text(
            'import os\nimport importlib\nimportlib.import_module("json")\n', encoding="utf-8"
        )
        (tree / "b.py").write_text("import sys\n", encoding="utf-8")
        parsed: list[str] = []
        real_parse = ast.parse

        def _count(source: str, filename: str = "<unknown>", *args: Any, **kwargs: Any) -> ast.AST:
            parsed.append(filename)
            return real_parse(source, filename, *args, **kwargs)

        monkeypatch.setattr(ast, "parse", _count)
        found = _imported_modules(tree)
        assert {"os", "json", "sys"} <= found
        assert sorted(parsed) == sorted(str(path) for path in tree.glob("*.py"))
        parsed.clear()
        assert _imported_modules(tree) == found
        assert parsed == []

    def test_every_dev_tree_import_is_declared(
        self, dev_imports: Mapping[Path, frozenset[str]]
    ) -> None:
        stdlib = set(sys.stdlib_module_names)
        declared = self._declared_everywhere()
        local = _local_module_names()
        undeclared: set[str] = set()
        # ``dev_imports`` already scanned every file under the dev trees;
        # walk that map instead of a second rglob + per-file re-lookup.
        for path, imported in dev_imports.items():
            external = _EXTERNAL_INTERPRETER_IMPORTS.get(path.relative_to(ROOT).as_posix(), {})
            for name in imported:
                if name in stdlib or name in local or name in external:
                    continue
                if name in declared or _IMPORT_NAME_TO_DISTRIBUTION.get(name, name) in declared:
                    continue
                undeclared.add(name)
        assert not undeclared, (
            "imported by a test or tool with no requirement line (add it to the "
            "matching [dependency-groups] entry): "
            f"{sorted(undeclared)}"
        )

    def test_external_interpreter_exception_is_file_scoped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
        monkeypatch.setattr(self, "_declared_everywhere", lambda: set())
        tests = tmp_path / "tests"
        tests.mkdir()
        peer = tests / "binsync_peer.py"
        peer.write_text("import binsync\n", encoding="utf-8")
        # The allowlist covers binsync_peer only; feed the same per-file
        # import map the session scan would have built for these paths.
        self.test_every_dev_tree_import_is_declared({peer: frozenset({"binsync"})})
        ordinary = tests / "ordinary_test.py"
        ordinary.write_text("import binsync\n", encoding="utf-8")
        with pytest.raises(AssertionError, match="binsync"):
            self.test_every_dev_tree_import_is_declared(
                {peer: frozenset({"binsync"}), ordinary: frozenset({"binsync"})}
            )

    def test_every_group_requirement_is_reachable(
        self,
        src_imports: Mapping[Path, frozenset[str]],
        dev_imports: Mapping[Path, frozenset[str]],
    ) -> None:
        groups = _pyproject().get("dependency-groups", {})
        assert isinstance(groups, dict)
        imported = set()
        scanned = {**src_imports, **dev_imports}
        for tree in [SRC, *self._dev_trees()]:
            for name in _imported_modules(tree, scanned):
                imported.add(_IMPORT_NAME_TO_DISTRIBUTION.get(name, name))
        unused = sorted(
            name
            for name in {_requirement_name(spec) for group in groups.values() for spec in group}
            if name not in imported and name not in _GROUP_TOOL_ONLY
        )
        assert not unused, (
            f"declared in a dependency group but imported by nothing: {unused} "
            "(drop the line, or record why in _GROUP_TOOL_ONLY)"
        )

    def test_tool_only_allowances_still_exist(self) -> None:
        """An allowance for a dropped group line would silence the test above
        for a dependency the project no longer carries."""
        declared = self._declared_everywhere()
        stale = sorted(set(_GROUP_TOOL_ONLY) - declared)
        assert not stale, f"_GROUP_TOOL_ONLY names absent requirements: {stale}"


class TestPackagedDataFiles:
    """Every non-``.py`` file under ``src/rebrew`` must reach the wheel.

    A ``package-data`` glob that stops matching (a moved skill directory, a
    renamed template) drops the file silently: the wheel installs, the suite
    stays green because it runs from the source tree, and the command that
    reads the asset — ``rebrew skills list``, ``rebrew init`` — fails on the
    user's machine.  ``tools/check_sdist_wheel.py`` catches this, but only in
    ``make sdist-check`` against a built artifact.
    """

    @staticmethod
    @cache
    def _data_files() -> tuple[PurePosixPath, ...]:
        """Every non-``.py`` file under ``src/rebrew``, relative to the
        package directory: setuptools matches ``package-data`` globs there,
        not from the distribution root. Cached: three tests re-walked the
        same tree (five ``rglob``s) for one list."""
        return tuple(
            PurePosixPath(path.relative_to(SRC).as_posix())
            for path in sorted(SRC.rglob("*"))
            if path.is_file() and path.suffix != ".py" and "__pycache__" not in path.parts
        )

    @staticmethod
    def _excluded(files: tuple[PurePosixPath, ...]) -> list[PurePosixPath]:
        patterns = _pyproject()["tool"]["setuptools"]["exclude-package-data"]["rebrew"]
        return [f for f in files if any(f.full_match(p) for p in patterns)]

    def test_every_data_file_is_matched_by_package_data(self) -> None:
        """A file no pattern matches, and no exclusion claims, is dropped
        from the wheel."""
        patterns = _pyproject()["tool"]["setuptools"]["package-data"]["rebrew"]
        files = self._data_files()
        excluded = {str(f) for f in self._excluded(files)}
        dropped = [str(f) for f in files if not any(f.full_match(p) for p in patterns)]
        dropped = [f for f in dropped if f not in excluded]
        assert not dropped, (
            "in src/rebrew, no [tool.setuptools.package-data] pattern matches "
            f"(add a glob, or list it under exclude-package-data): {dropped}"
        )

    def test_packaged_assets_are_present(self) -> None:
        """The three assets ``rebrew init`` copies out of the installed
        package, checked by name. Each is read through an existence guard
        that would otherwise skip a missing scaffold asset quietly."""
        shipped = {str(f) for f in self._data_files()} - {
            str(f) for f in self._excluded(self._data_files())
        }
        for required in (
            "AGENTS.md.template",
            "PRINCIPLES.md",
            "agent-skills/rebrew-workflow/SKILL.md",
        ):
            assert required in shipped, f"{required} would not ship in the wheel"

    def test_exclusions_cover_the_subpackage_agents_docs_only(self) -> None:
        """``exclude-package-data`` must stay scoped to the contributor-only
        ``AGENTS.md``; a wider pattern would drop a runtime asset with no
        failing test until a user's command misses it."""
        excluded = {str(f) for f in self._excluded(self._data_files())}
        expected = {str(f) for f in self._data_files() if f.name == "AGENTS.md"}
        assert excluded == expected


class TestDeclaredScripts:
    @staticmethod
    def _scripts() -> dict[str, str]:
        project = _pyproject()["project"]
        assert isinstance(project, dict)
        return project["scripts"]

    def test_only_unified_cli_is_installed(self) -> None:
        """New commands belong under rebrew, without another executable in PATH."""
        assert self._scripts() == {
            "rebrew": "rebrew.app.main:main",
        }

    def test_every_script_target_resolves(self) -> None:
        """pip writes each console script unconditionally; a bad target only
        fails when the user runs it."""
        for name, target in self._scripts().items():
            module_name, _, attribute = target.partition(":")
            assert module_name.startswith("rebrew."), (
                f"{name}: entry point outside the package: {target}"
            )
            assert attribute, f"{name}: entry point has no attribute: {target}"
            module = importlib.import_module(module_name)
            assert hasattr(module, attribute), f"{name}: {module_name} has no {attribute}"

    def test_every_script_is_a_console_script(self) -> None:
        """A ``gui_scripts`` target would need a desktop entry; this is a
        terminal tool and ships no .desktop file."""
        entry_points = distribution("rebrew").entry_points
        assert entry_points, "rebrew is not installed with entry points"
        assert {ep.group for ep in entry_points} == {"console_scripts"}

    def test_only_rebrew_script_is_allowed(self) -> None:
        """ADR 027/014 plus AGENTS.md Never: only ``rebrew`` ships.

        A ``rebrew-<command>`` script is a contract violation, not a
        compliant name — the old ``startswith("rebrew-")`` check passed
        exactly the scripts this rule forbids. ``test_only_unified_cli``
        pins the exact table; this pins the forbidden shape directly so
        relaxing that table cannot silently re-allow extra executables.
        """
        names = set(self._scripts())
        assert names == {"rebrew"}, f"unexpected console scripts: {sorted(names)!r}"

    def test_package_modules_have_main_entry_files(self) -> None:
        """``python -m rebrew.<package>`` needs a ``__main__.py``; a package
        ``__init__`` guard alone fails with 'No module named ...__main__'.
        Every package module exposing ``main_entry`` must ship one, and the
        top-level ``rebrew`` package must expose ``python -m rebrew``."""
        import importlib.util

        modules: list[str] = ["rebrew"]
        for path in sorted(SRC.rglob("__init__.py")):
            if "__pycache__" in path.parts:
                continue
            text = package_py_text(path)
            if "def main_entry" in text:
                rel = path.parent.relative_to(ROOT / "src")
                modules.append(".".join(rel.parts))
        missing: list[str] = []
        for module_name in modules:
            spec = importlib.util.find_spec(module_name)
            assert spec is not None and spec.origin is not None, module_name
            main_file = Path(spec.origin).parent / "__main__.py"
            if not main_file.is_file():
                missing.append(module_name)
        assert not missing, f"package(s) with main_entry but no __main__.py: {missing}"


#: Module names a *test gate* may skip on, each mapped to the distribution
#: that supplies it.  ``pytest.importorskip`` and ``find_spec`` gates hide a
#: whole file (or test) behind one name; a typo there collects nothing and the
#: suite stays green, so every gated name must resolve to a declared
#: requirement.  Stdlib names (``fcntl``) are exempt below, not here.
_GATED_TEST_IMPORTS = {
    "angr": "prove extra",
    "capstone": "core requirement",
    "declib": "binsync extra",
    "lief": "core requirement",
    "m2c": "m2c dependency group",
    "pefile": "transitive of angr/cle in the lock; gates one checksum test",
    "ppdeep": "user-installed PyPI distribution; test_fingerprints probes it "
    "by name to prove the stub backend is reachable, absent key is the "
    "expected bare-run state (see _OPTIONAL_IMPORTS)",
    "resembl": "similarity dependency group",
    "tlsh": "user-installed PyPI distribution; test_fingerprints probes it "
    "by name to prove the stub backend is reachable, absent key is the "
    "expected bare-run state (see _OPTIONAL_IMPORTS)",
}

#: Calls that gate a test file or test on one module name.  The plain
#: function names are matched, so ``pytest.importorskip`` and
#: ``importlib.util.find_spec`` both read; a monkeypatched ``find_spec`` with
#: a computed argument is not a gate and is skipped.
_GATE_HELPERS = frozenset({"importorskip", "find_spec"})


@cache
def _gated_module_names(path: Path) -> frozenset[str]:
    """Module names *path* gates tests on, from ``importorskip``/``find_spec`` literals."""
    text = read_test_file(path)
    if not any(helper in text for helper in _GATE_HELPERS):
        return frozenset()
    found: set[str] = set()
    for node in ast.walk(ast.parse(text, filename=str(path))):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        called = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
        if called not in _GATE_HELPERS or not node.args:
            continue
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value:
            found.add(first.value.split(".", 1)[0])
    return frozenset(found)


class TestGatedTestImports:
    """Every gated test name resolves to a declared distribution.

    ``pytest.importorskip("declib")`` at module scope drops the file from
    collection when the import fails, so a misspelled or undeclared name
    hides tests with no red anywhere.  The dev-tree import gate above
    checks real ``import`` statements only; it cites ``declib``/``angr`` via
    ``_OPTIONAL_IMPORTS`` for ``src/``, never for a test gate.  This is its
    counterpart for gates: stdlib names pass, every other name must map to
    a distribution declared in ``[project]`` or a dependency group, and the
    table above must stay exact so a dropped requirement cannot hide behind
    a stale allowance.
    """

    def test_every_gated_name_is_declared(self) -> None:
        stdlib = set(sys.stdlib_module_names)
        declared = TestDevTreeDependencies._declared_everywhere()
        from tools.coverage_shards import discover_test_files

        undeclared: set[str] = set()
        gated: set[str] = set()
        for path in discover_test_files(ROOT / "tests"):
            for name in _gated_module_names(path):
                gated.add(name)
                if name in stdlib or name in _GATED_TEST_IMPORTS:
                    continue
                if name in declared or _IMPORT_NAME_TO_DISTRIBUTION.get(name, name) in declared:
                    continue
                undeclared.add(name)
        assert not undeclared, (
            "gates a test file/test on an undeclared module (add the requirement "
            "line, or a _GATED_TEST_IMPORTS entry with its reason): "
            f"{sorted(undeclared)}"
        )
        stale = sorted(
            name for name in _GATED_TEST_IMPORTS if name not in gated and name not in stdlib
        )
        assert not stale, f"_GATED_TEST_IMPORTS names no live gate: {stale}"


class TestTopLevelExports:
    """``from rebrew import *`` binds what ``__all__`` names.

    The top-level package resolves its public names through ``__getattr__``
    so importing it does not load the compile stack.  A name missing from
    ``__all__`` is still reachable by attribute but dropped from a
    star-import, which is how a consumer library loses ``ProjectConfig``
    with no error anywhere.
    """

    #: The names the package docstring advertises, each resolved lazily.
    PUBLIC_NAMES = (
        "CompareResult",
        "CompareStatus",
        "ConfigError",
        "ProjectConfig",
        "RebrewError",
        "ToolchainError",
        "compile_and_compare",
        "get_toolchain",
        "iter_library_headers",
        "iter_sources",
        "load_config",
    )

    def test_all_names_every_lazy_export(self) -> None:
        import rebrew

        missing = sorted(set(self.PUBLIC_NAMES) - set(rebrew.__all__))
        assert not missing, f"`from rebrew import *` drops {missing}"

    def test_star_import_binds_the_lazy_names(self) -> None:
        import rebrew

        namespace: dict[str, object] = {}
        exec("from rebrew import *", namespace)  # ruff: ignore[exec] -- exec of ``from rebrew import *`` is the public-API contract under test
        missing = [name for name in self.PUBLIC_NAMES if name not in namespace]
        assert not missing, f"`from rebrew import *` bound none of {missing}"
        assert namespace["__version__"] == rebrew.__version__


class TestCollectedTestFiles:
    """Every pytest test file under ``tests/`` reaches collection or names its skip.

    Following imports proves a file was reached, not that its tests were
    collected: a renamed file, a ``python_files`` narrowing, or a new
    module-level gate drops a file's tests with the suite still green.
    The child run is the full-suite collect (about 30 s here, once per
    session through ``build_once``); a file missing in it is excused only
    when ``-rs`` names it, which is how the declib/angr-gated files skip
    whole in a venv without those extras. Discovery is recursive
    (``rglob``) over pytest's default ``python_files`` (``test_*.py`` and
    ``*_test.py``): pytest collects ``tests/sub/test_*.py`` and
    ``tests/sub/helper_test.py`` too, so a top-level or single-pattern
    glob would leave a nested or suffix-named file's tests unchecked.
    """

    def test_every_test_file_is_collected_or_named_skipped(
        self, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        # Overlap the collect subprocess with the file walk below: the
        # collect spends its seconds importing every test module while
        # this test only needs the ``tests/`` file names, so running them
        # sequentially pays both back to back (mirrors coverage shards).
        collecting = start_collect_only(tmp_path_factory)
        files = {
            path.relative_to(ROOT).as_posix()
            for path in _tests_py_files()
            if path.name.startswith("test_") or path.name.endswith("_test.py")
        }
        output = collecting.finish()
        out = str(output["stdout"]) + str(output["stderr"])
        assert output["returncode"] == 0, (
            str(output["stdout"])[-2000:] + str(output["stderr"])[-2000:]
        )
        collected = {
            line.split("::", 1)[0]
            for line in out.splitlines()
            if line.startswith("tests/") and "::" in line
        }
        skipped = set(re.findall(r"SKIPPED \[\d+\] (tests/\S+?):\d+:", out))
        accounted = collected | skipped
        assert files, "no test files found"
        assert accounted == files, (
            "collected-or-named-skipped test files differ from pytest's "
            "python_files set (test_*.py and *_test.py) "
            f"(never collected or named: {sorted(files - accounted)}; "
            f"collected but not a test file: {sorted(accounted - files)})"
        )

    def test_no_stray_tests_outside_test_files(self) -> None:
        """A pytest-shaped test in a non-test module runs nowhere.

        Renaming ``test_x.py`` to ``checks_x.py`` keeps the file but loses
        every test; the glob above cannot see it. Top-level ``test_*``
        functions and ``Test*`` classes holding ``test_*`` methods are
        what pytest would collect if the name matched. Recursive, like
        pytest: a stray in a subdirectory runs nowhere too.
        """
        stray: list[str] = []
        for path in _tests_py_files():
            if path.name.startswith("test_") or path.name.endswith("_test.py"):
                continue
            tree = ast.parse(read_test_file(path), filename=str(path))
            for node in tree.body:
                if isinstance(
                    node, (ast.FunctionDef, ast.AsyncFunctionDef)
                ) and node.name.startswith("test_"):
                    stray.append(f"{path.relative_to(ROOT)}:{node.name}")
                elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
                    for member in node.body:
                        if isinstance(
                            member, (ast.FunctionDef, ast.AsyncFunctionDef)
                        ) and member.name.startswith("test_"):
                            stray.append(f"{path.relative_to(ROOT)}:{node.name}.{member.name}")
        assert not stray, (
            f"tests pytest never collects (file matches neither test_*.py nor *_test.py): {stray}"
        )

    def test_every_dashboard_script_is_driven_by_a_collected_test(self) -> None:
        """Every ``dashboard_*.mjs`` interaction script runs under a collected test.

        Pytest collects the Python driver, not the JS: each script runs
        only when ``test_dashboard.py`` names it in a ``_run_script(...)``
        call. A new script nobody names (or a deleted call) rots green,
        exactly as an uncollected ``test_*.py`` would. ``dashboard_dom.mjs``
        is the shared stub-DOM helper the scripts import, never a driver.
        """
        tests_dir = ROOT / "tests"
        scripts = {
            path.name
            for path in tests_dir.glob("dashboard_*.mjs")
            if path.name != "dashboard_dom.mjs"
        }
        assert scripts, "no dashboard interaction scripts found"
        driver = read_test_file(tests_dir / "test_dashboard.py")
        driven = set(re.findall(r"_run_script\(\s*[\"'](dashboard_\w+\.mjs)[\"']", driver))
        assert scripts == driven, (
            "dashboard interaction scripts differ from the _run_script calls in "
            f"test_dashboard.py (undriven scripts: {sorted(scripts - driven)}; "
            f"calls naming no script: {sorted(driven - scripts)})"
        )

    def test_every_fuzz_harness_is_driven_by_a_collected_test(self) -> None:
        """Every ``fuzz_*.py`` harness body runs under a collected test.

        ``fuzz_*.py`` matches no ``python_files`` pattern, so a harness
        whose only driver is atheris (``TestOneInput``) or a property twin
        named only in its docstring runs nowhere in ``make test``: the
        suite stays green while the harness body rots unexecuted. Every
        harness must either expose ``TestOneInput`` driven here on fixed
        inputs, or be named by a collected ``test_*.py`` driver that
        calls ``run_one_input``/``TestOneInput``. The typecheck-coverage
        list does not count: it imports the module for ty, it never
        calls the harness.
        """
        import types

        tests_dir = ROOT / "tests"
        harnesses = sorted(p for p in tests_dir.glob("fuzz_*.py") if p.stem != "fuzz_seeds")
        assert harnesses, "no fuzz harnesses found"
        this_file = Path(__file__).name
        # Only a driver naming a harness entry point can drive one; keep
        # those bodies once instead of rescanning every collected test
        # file (and its marker substrings) per harness.
        drivers = [
            text
            for p in _tests_py_files()
            if (p.name.startswith("test_") or p.name.endswith("_test.py"))
            and p.name not in {this_file, "test_typecheck_coverage.py"}
            and (
                (text := read_test_file(p)) and ("run_one_input" in text or "TestOneInput" in text)
            )
        ]
        seed = (tests_dir / "fixtures" / "mini_pe.exe").read_bytes()[:2048]
        inputs = (b"", b"x", b"hello world", b"\x00" * 64, b"!<arch>\n", bytes(range(256)), seed)
        driven: list[str] = []
        undriven: list[str] = []
        for harness in harnesses:
            calls_it = any(harness.stem in text for text in drivers)
            if calls_it:
                driven.append(harness.name)
                continue
            source = harness.read_text(encoding="utf-8")
            if "def TestOneInput" not in source:
                undriven.append(f"{harness.name} (no TestOneInput, no collecting driver)")
                continue
            # Drive TestOneInput here with a stub atheris: the harness
            # imports it unconditionally, and the ordinary run has no
            # libFuzzer. The stub keeps Setup/Fuzz inert; the call itself
            # is the assertion (harnesses raise only on invariant breaks).
            stub = types.ModuleType("atheris")
            stub.Setup = lambda *args, **kwargs: None  # type: ignore[attr-defined]
            stub.Fuzz = lambda *args, **kwargs: None  # type: ignore[attr-defined]
            had_atheris = "atheris" in sys.modules
            previous = sys.modules.get("atheris")
            sys.modules["atheris"] = stub
            spec = importlib.util.spec_from_file_location(harness.stem, harness)
            assert spec is not None and spec.loader is not None
            module = importlib.util.module_from_spec(spec)
            failure: str | None = None
            try:
                spec.loader.exec_module(module)
                for data in inputs:
                    module.TestOneInput(data)
            except Exception as exc:  # named below, not swallowed
                failure = f"{harness.name}: {type(exc).__name__}: {exc}"
            finally:
                if had_atheris and previous is not None:
                    sys.modules["atheris"] = previous
                else:
                    sys.modules.pop("atheris", None)
            if failure is None:
                driven.append(harness.name)
            else:
                undriven.append(failure)
        assert driven, "no fuzz harness driven"
        assert not undriven, f"fuzz harnesses no collected test drives: {undriven}"


class TestRuffSelectorList:
    """The ruff select list carries each code once.

    A duplicate selector is inert (ruff unions the set), so nothing fails
    when one creeps back in: the list silently claims more gating than it
    does. RUF201 would catch it, but it also rewrites all 1200+
    convention-coded selectors to names, so it stays off and this test
    pins the dedup instead.
    """

    def test_no_duplicate_rule_selectors(self) -> None:
        data = _pyproject()
        tool = data["tool"]
        assert isinstance(tool, dict)
        ruff = tool["ruff"]
        assert isinstance(ruff, dict)
        lint = ruff["lint"]
        assert isinstance(lint, dict)
        select = lint["select"]
        kept = [code for code in select if isinstance(code, str)]
        # One Counter pass: kept.count(code) per distinct code is O(n^2) in
        # the ~1200 selectors.
        from collections import Counter

        duplicates = sorted(code for code, count in Counter(kept).items() if count > 1)
        assert not duplicates, f"duplicate ruff selectors: {duplicates}"
