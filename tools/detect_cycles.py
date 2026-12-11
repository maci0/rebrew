"""detect_cycles.py — find import-time cycles within the ``rebrew`` package.

Builds a module graph from the **module-level** ``import rebrew.*`` /
``from rebrew.* import ...`` and relative ``from .x import ...`` references in
every ``.py`` under a package root, and reports cycles via Tarjan's SCC.

Imports in function bodies and ``if TYPE_CHECKING:`` guards are
import-time-safe and not edges. A module-scope PEP 810 ``lazy import`` is an
edge: a cycle through it surfaces at first use instead of load.

Run from the repo root::

    python tools/detect_cycles.py

Also importable for tests::

    from tools.detect_cycles import detect_cycles
    assert detect_cycles("src/rebrew") == []
"""

lazy import ast
lazy import os
lazy from collections import defaultdict
lazy from pathlib import Path


def _module_level_imports(stmts: list[ast.stmt]) -> list[ast.Import | ast.ImportFrom]:
    """Yield import nodes at module scope, skipping function/class bodies."""
    found: list[ast.Import | ast.ImportFrom] = []
    for node in stmts:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            found.append(node)
        elif isinstance(node, ast.If):
            # `if TYPE_CHECKING:` guards never execute at runtime.
            if isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING":
                continue
            found.extend(_module_level_imports(node.body))
            found.extend(_module_level_imports(node.orelse))
        elif isinstance(node, ast.Try):
            found.extend(_module_level_imports(node.body))
            for handler in node.handlers:
                found.extend(_module_level_imports(handler.body))
            found.extend(_module_level_imports(node.orelse))
            found.extend(_module_level_imports(node.finalbody))
    return found


def _get_imports(filepath: str | Path, package_prefix: str, *, module_name: str = "") -> list[str]:
    path = filepath if isinstance(filepath, Path) else Path(filepath)
    try:
        raw = path.read_bytes()
    except Exception:
        return []
    if b"import" not in raw:
        return []
    try:
        tree = ast.parse(raw, filename=str(path))
    except Exception:
        return []
    is_init = path.name == "__init__.py"
    imports: list[str] = []
    for node in _module_level_imports(tree.body):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(package_prefix):
                    imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                # Resolve ``from .sibling``/``from ..pkg`` against
                # *module_name*'s package, or relative cycles go unseen.
                if not module_name:
                    continue
                parts = module_name.split(".")
                # __init__ modules are the package itself; a plain module's
                # package drops its last segment.
                pkg_parts = parts if is_init else parts[:-1]
                up = node.level - 1
                if up > len(pkg_parts):
                    continue
                base = pkg_parts[: len(pkg_parts) - up] if up else pkg_parts
                resolved = ".".join([*base, *(node.module.split(".") if node.module else [])])
                if resolved.startswith(package_prefix):
                    imports.append(resolved)
            elif node.module and node.module.startswith(package_prefix):
                imports.append(node.module)
    return imports


def _unparseable_modules(root: str) -> list[str]:
    """Return module names whose files fail to parse, sorted.

    The cycle walk reads imports through the AST, so an unparseable file
    contributes no edges and its cycles go unseen. Naming it lets
    main() refuse instead of reporting the graph clean.
    """
    bad: list[str] = []
    package_root = str(Path(root).parent)
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for file in sorted(files):
            if not file.endswith(".py"):
                continue
            path = Path(dirpath) / file
            try:
                ast.parse(path.read_bytes(), filename=str(path))
            except Exception:
                rel = os.path.relpath(path, package_root)
                mod_name = rel[:-3].replace(os.sep, ".")
                if file == "__init__.py":
                    mod_name = mod_name[: -len(".__init__")]
                bad.append(mod_name)
    return sorted(bad)


def detect_cycles(root: str) -> list[list[str]]:
    """Return strongly-connected components (size > 1) of the import graph.

    *root* is the package directory, e.g. ``"src/rebrew"``. Module names come
    from paths relative to *root*'s parent, so absolute paths and non-``src/``
    checkouts work alike.
    """
    root = os.path.normpath(root)
    package_root = str(Path(root).parent)
    # Sets, not lists: repeated ``import rebrew.x`` / ``from rebrew.x import …``
    # lines would otherwise make Tarjan revisit the same successor.
    edges: dict[str, set[str]] = defaultdict(set)
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for file in sorted(files):
            if not file.endswith(".py"):
                continue
            path = Path(dirpath) / file
            rel = os.path.relpath(path, package_root)
            mod_name = rel[:-3].replace(os.sep, ".")
            if file == "__init__.py":
                mod_name = mod_name[: -len(".__init__")]
            for imp in _get_imports(path, "rebrew", module_name=mod_name):
                edges[mod_name].add(imp)

    # Tarjan's strongly connected components algorithm
    index_counter = [0]
    index: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    cycles: list[list[str]] = []

    def strongconnect(node: str) -> None:
        index[node] = index_counter[0]
        lowlink[node] = index_counter[0]
        index_counter[0] += 1
        stack.append(node)
        on_stack.add(node)

        for successor in edges.get(node, []):
            if successor not in index:
                strongconnect(successor)
                lowlink[node] = min(lowlink[node], lowlink[successor])
            elif successor in on_stack:
                lowlink[node] = min(lowlink[node], index[successor])

        if lowlink[node] == index[node]:
            scc: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                scc.append(w)
                if w == node:
                    break
            if len(scc) > 1:
                cycles.append(sorted(scc))

    for node in sorted(edges.keys()):
        if node not in index:
            strongconnect(node)

    cycles.sort()
    return cycles


def main() -> None:
    unparseable = _unparseable_modules("src/rebrew")
    if unparseable:
        print("Unparseable modules (no edges read, cycles unchecked):")
        for name in unparseable:
            print(name)
        raise SystemExit(1)
    cycles = detect_cycles("src/rebrew")
    if cycles:
        print("Cycles found:")
        for c in cycles:
            print(c)
        raise SystemExit(1)
    print("No cycles found.")


if __name__ == "__main__":
    main()
