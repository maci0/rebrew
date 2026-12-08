"""detect_cycles.py — find import-time cycles within the ``rebrew`` package.

Parses every ``.py`` file under a package root for **module-level**
``import rebrew.*`` / ``from rebrew.* import ...`` and relative
``from .x import ...`` references, builds a module
dependency graph, and runs Tarjan's strongly-connected-components algorithm to
report any cycles.

Only module-scope imports count as edges: imports inside function bodies and
``if TYPE_CHECKING:`` guards are import-time-safe by construction and do not
create cycles that break loading.  A PEP 810 ``lazy import`` at module scope
still counts as an edge: it defers the dependency to first use, so a cycle
through it surfaces there rather than at load, and the graph keeps it visible.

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
    try:
        tree = ast.parse(Path(filepath).read_bytes(), filename=str(filepath))
    except Exception:
        return []
    imports: list[str] = []
    for node in _module_level_imports(tree.body):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(package_prefix):
                    imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                # ``from .sibling import x`` / ``from ..pkg import y``:
                # resolve against *module_name*'s package. Without this a
                # cycle spelled relatively is invisible to the graph.
                if not module_name:
                    continue
                parts = module_name.split(".")
                # __init__ modules are the package itself; a plain module's
                # package drops its last segment.
                pkg_parts = parts if Path(filepath).name == "__init__.py" else parts[:-1]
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


def detect_cycles(root: str) -> list[list[str]]:
    """Return strongly-connected components (size > 1) of the import graph.

    *root* is the package directory, e.g. ``"src/rebrew"``.  Module names are
    derived from file paths relative to the directory that contains *root*
    (``src/`` for the default layout), so absolute paths and non-``src/``
    checkouts work the same way.
    """
    root = os.path.normpath(root)
    package_root = str(Path(root).parent)
    edges: dict[str, list[str]] = defaultdict(list)
    for dirpath, dirs, files in os.walk(root):
        dirs.sort()
        for file in sorted(files):
            if not file.endswith(".py"):
                continue
            path = Path(dirpath) / file
            rel = os.path.relpath(path, package_root)
            mod_name = rel[:-3].replace(os.sep, ".")
            if file == "__init__.py":
                mod_name = mod_name[: -len(".__init__")]
            for imp in _get_imports(path, "rebrew", module_name=mod_name):
                edges[mod_name].append(imp)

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
    cycles = detect_cycles("src/rebrew")
    if cycles:
        print("Cycles found:")
        for c in cycles:
            print(c)
        raise SystemExit(1)
    print("No cycles found.")


if __name__ == "__main__":
    main()
