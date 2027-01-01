"""One parse of ``src/rebrew`` for every test that reads the package's syntax.

The layering, cycle, import, exception, provenance-tag, temp-dir and public
surface gates each parsed the whole package, about 5 CPU-s apiece.
:func:`package_scan` parses it once per session and shares the facts those
tests assert on through :func:`session_cache.build_once`.
"""

from __future__ import annotations

import ast
import gc
import re
import subprocess
from pathlib import Path
from typing import Any, NamedTuple
lazy from collections.abc import Iterator

from session_cache import build_once, shared_root
from stmt_walk import iter_statements
lazy import pytest

from tools.check_layering import check_layering
from tools.detect_cycles import detect_cycles
from tools.public_surface import clear_function_bodies, public_surface, surface_at_ref

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "rebrew"

#: Helpers that import a module by name.
DYNAMIC_IMPORT_HELPERS = frozenset(
    {"__import__", "_optional_backend", "find_spec", "import_module"}
)
#: Calls whose first argument (or ``prefix``) names a sandbox directory.
SANDBOX_FACTORIES = frozenset({"writable_temp_dir", "make_sandbox_dir"})
_CALLEES = DYNAMIC_IMPORT_HELPERS | SANDBOX_FACTORIES
#: Keyword or dict key whose literal value is kept, whatever the callee.
_TAG = "updated_by"
_KEPT_RE = re.compile("|".join(sorted({_TAG, *_CALLEES})))

type Surface = dict[str, dict[str, tuple[str, ...]]]


class Import(NamedTuple):
    """One import statement; ``level`` is None for ``import x``."""

    line: int
    level: int | None
    module: str | None
    names: list[str]


class Literal(NamedTuple):
    """A string passed to a call, or stored in a dict (``callee`` ``{}``)."""

    callee: str
    #: Position of a positional argument, else the keyword or dict key.
    slot: str
    value: str


class FileFacts(NamedTuple):
    imports: list[Import]
    #: ``(name, bare base names)`` of every class.
    classes: list[tuple[str, list[str]]]
    #: Arguments of :data:`_CALLEES` calls, and every ``updated_by`` value.
    literals: list[Literal]


class PackageScan(NamedTuple):
    files: dict[Path, FileFacts]
    layering: list[str]
    cycles: list[list[str]]
    surface: Surface
    #: The surface at the last tag; None when git cannot read one.
    tagged_surface: Surface | None


def _string(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _naming(tree: ast.Module, text: str) -> Iterator[ast.stmt]:
    """The module-level statements whose source spells a name :func:`_literals` keeps."""
    lines = [text.count("\n", 0, found.start()) + 1 for found in _KEPT_RE.finditer(text)]
    end = 0
    for statement in tree.body:
        # From the previous statement's end: a decorator precedes its function's line.
        start, end = end, statement.end_lineno or statement.lineno
        if any(start <= line <= end for line in lines):
            yield statement


def _literals(statement: ast.stmt) -> Iterator[Literal]:
    for node in ast.walk(statement):
        slots: list[tuple[str, ast.expr]]
        if isinstance(node, ast.Call):
            callee = getattr(node.func, "attr", getattr(node.func, "id", ""))
            slots = [(str(position), arg) for position, arg in enumerate(node.args)]
            slots += [(kw.arg or "**", kw.value) for kw in node.keywords]
        elif isinstance(node, ast.Dict):
            callee = "{}"
            slots = [(_string(k) or "", v) for k, v in zip(node.keys, node.values, strict=True)]
        else:
            continue
        for slot, value in slots:
            text = _string(value)
            if text is not None and (callee in _CALLEES or slot == _TAG):
                yield Literal(callee, slot, text)


def file_facts(tree: ast.Module, text: str) -> FileFacts:
    """What the gates read from one parsed module; *text* is its source."""
    facts = FileFacts([], [], [])
    for node in iter_statements(tree):
        if isinstance(node, ast.Import):
            facts.imports.append(Import(node.lineno, None, None, [a.name for a in node.names]))
        elif isinstance(node, ast.ImportFrom):
            names = [a.name for a in node.names]
            facts.imports.append(Import(node.lineno, node.level, node.module, names))
        elif isinstance(node, ast.ClassDef):
            bases = [b.id for b in node.bases if isinstance(b, ast.Name)]
            facts.classes.append((node.name, bases))
    for statement in _naming(tree, text):
        facts.literals.extend(_literals(statement))
    return facts


def _tag(root: Path) -> str | None:
    proc = subprocess.run(
        ["git", "describe", "--tags", "--abbrev=0"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.stdout.strip() or None if proc.returncode == 0 else None


def scan_package(package: Path, repo: Path) -> dict[str, Any]:
    """Parse each file under *package* once; the JSON form of :class:`PackageScan`."""
    facts: dict[str, FileFacts] = {}
    #: Source to its tree without function bodies, which the import graph and
    #: the surface never read; whole trees of the package take 400 MB.
    trees: dict[str, ast.Module] = {}
    last: ast.Module | None = None

    def _parse(raw: bytes, path: Path) -> ast.Module:
        nonlocal last
        if last is not None:
            clear_function_bodies(last)
        text = raw.decode("utf-8")
        last = trees[text] = ast.parse(text, filename=str(path))
        facts[path.relative_to(package).as_posix()] = file_facts(last, text)
        return last

    def _shared(source: str | bytes, path: Path) -> ast.Module:
        text = source if isinstance(source, str) else source.decode("utf-8")
        tree = trees.get(text)
        if tree is None:
            tree = trees[text] = clear_function_bodies(ast.parse(text, filename=str(path)))
        return tree

    layering = [str(violation) for violation in check_layering(str(package), parse=_parse)]
    for path in package.rglob("*.py"):
        if path.relative_to(package).as_posix() not in facts:  # entry points it skips
            _parse(path.read_bytes(), path)
    if last is not None:
        clear_function_bodies(last)
    tag = _tag(repo)
    return {
        "files": facts,
        "layering": layering,
        "cycles": detect_cycles(str(package), parse=_shared),
        "surface": public_surface(package, parse=_shared),
        "tagged_surface": tag and surface_at_ref(tag, package, cwd=repo, parse=_shared),
    }


def _surface(value: Any) -> Surface:
    return {module: {k: tuple(v) for k, v in names.items()} for module, names in value.items()}


def load_scan(package: Path, value: dict[str, Any]) -> PackageScan:
    """:func:`scan_package`'s result, read back from JSON."""
    files = {
        package / rel: FileFacts(
            [Import(*row) for row in imports],
            [(name, bases) for name, bases in classes],
            [Literal(*row) for row in literals],
        )
        for rel, (imports, classes, literals) in value["files"].items()
    }
    tagged = value["tagged_surface"]
    return PackageScan(
        files,
        value["layering"],
        value["cycles"],
        _surface(value["surface"]),
        None if tagged is None else _surface(tagged),
    )


def _scan(_directory: Path) -> dict[str, Any]:
    # Syntax trees form no reference cycles, so collecting them frees nothing.
    gc.disable()
    try:
        return scan_package(SRC, ROOT)
    finally:
        gc.enable()


_LOADED: dict[Path, PackageScan] = {}


def package_scan(tmp_path_factory: pytest.TempPathFactory) -> PackageScan:
    """The session's scan of ``src/rebrew``, read back once per process."""
    root = shared_root(tmp_path_factory)
    if root not in _LOADED:
        _, value = build_once(tmp_path_factory, "package-scan", _scan)
        _LOADED[root] = load_scan(SRC, value)
    return _LOADED[root]
