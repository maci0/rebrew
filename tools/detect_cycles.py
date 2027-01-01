"""detect_cycles.py — find import-time cycles within the ``rebrew`` package.

Builds a module graph from the **module-level** ``import rebrew.*`` /
``from rebrew.* import ...`` and relative ``from .x import ...`` references in
every ``.py`` under a package root, and reports cycles via Tarjan's SCC.

Imports in function bodies and ``if TYPE_CHECKING:`` guards are
import-time-safe and not edges, except a module-scope string
``import_module("rebrew.…")`` load, which runs at load like an import.
A module-scope PEP 810 ``lazy import`` is an edge: a cycle through it
surfaces at first use instead of load. ``from rebrew.pkg import name``
also edges to the parent package ``rebrew.pkg`` (it loads first), so a
cycle through the package initializer is seen; self-imports are cycles.

Run from the repo root::

    python tools/detect_cycles.py

Also importable for tests::

    from tools.detect_cycles import detect_cycles
    assert detect_cycles("src/rebrew") == []
"""

lazy import ast
lazy import os
lazy from collections import defaultdict
lazy from collections.abc import Callable
lazy from pathlib import Path


def _module_level_imports(stmts: list[ast.stmt]) -> list[ast.Import | ast.ImportFrom]:
    """Yield import nodes at module scope, skipping function/class bodies.

    Loops, ``with`` blocks, ``match`` cases, and ``try*`` suites run at
    module scope like ``if``/``try`` bodies, so their imports are module
    edges too; only function and class bodies defer.
    """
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
        elif isinstance(node, (ast.Try, ast.TryStar)):
            found.extend(_module_level_imports(node.body))
            for handler in node.handlers:
                found.extend(_module_level_imports(handler.body))
            found.extend(_module_level_imports(node.orelse))
            found.extend(_module_level_imports(node.finalbody))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            found.extend(_module_level_imports(node.body))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            found.extend(_module_level_imports(node.body))
            found.extend(_module_level_imports(node.orelse))
        elif isinstance(node, ast.Match):
            for case in node.cases:
                found.extend(_module_level_imports(case.body))
    return found


def _parse(raw: bytes, path: Path) -> ast.Module:
    return ast.parse(raw, filename=str(path))


def _parse_module(
    filepath: str | Path, parse: Callable[[bytes, Path], ast.Module] = _parse
) -> tuple[ast.Module | None, bool]:
    """Parse one file, returning ``(tree, unparseable)``.

    ``(None, False)`` is an unreadable file; ``(None, True)`` is a file that
    fails to parse. One read + one parse: ``main`` runs both walks and used
    to pay both twice (784 reads / 784 parses on ``src/rebrew``, ~2.8s).
    """
    path = filepath if isinstance(filepath, Path) else Path(filepath)
    try:
        raw = path.read_bytes()
    except Exception:
        return None, False
    try:
        return parse(raw, path), False
    except Exception:
        return None, True


def _imports_from_tree(
    tree: ast.Module, package_prefix: str, *, module_name: str = "", is_init: bool = False
) -> list[str]:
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
                if resolved.startswith(package_prefix) and resolved:
                    # ``from . import sibling`` reaches the submodule each
                    # alias names, not only the package ``.`` resolves to;
                    # ``from .sibling import name`` reaches the submodule
                    # itself (and its parent package, which loads first).
                    if node.module:
                        imports.append(resolved)
                        parent = ".".join(resolved.split(".")[:-1])
                        # Parent edge only for the risky ``from . import x`` /
                        # ``from ..pkg import x`` shape: the resolved module
                        # IS the importer's own package (or an ancestor the
                        # importer lives in). A sibling-submodule import
                        # (``from .loaders import x``) edges to the submodule
                        # alone; the parent loads first but a cycle through
                        # it only bites when the parent's own attributes are
                        # read at load, which the ``from . import`` edge
                        # already captures.
                        if (
                            parent
                            and module_name
                            and parent != module_name
                            and (module_name == parent or module_name.startswith(parent + "."))
                            and resolved == parent + "." + resolved.rsplit(".", 1)[-1]
                            and len(resolved.split(".")) == len(parent.split(".")) + 1
                            and resolved.rsplit(".", 1)[0] == parent
                            and node.level > 1
                        ):
                            imports.append(parent)
                    else:
                        imports.extend(
                            f"{resolved}.{a.name}" if a.name != "*" else resolved
                            for a in node.names
                        )
                        imports.append(resolved)
            elif node.module and node.module.startswith(package_prefix):
                if node.module == package_prefix:
                    imports.extend(
                        f"{node.module}.{a.name}"
                        for a in node.names
                        if a.name != "*" and f"{node.module}.{a.name}" != module_name
                    )
                    if any(a.name == "*" for a in node.names):
                        imports.append(node.module)
                else:
                    if node.module != module_name:
                        imports.append(node.module)
                    parent = ".".join(node.module.split(".")[:-1])
                    # Same risky shape, absolute spelling: importing from
                    # one's own package (``from rebrew.catalog import x``
                    # inside ``rebrew.catalog.grid``) loads the package
                    # initializer, so edge to it; importing a sibling
                    # submodule does not cycle through the initializer.
                    if node.module == parent and module_name and parent != module_name:
                        imports.append(parent)
    # Module-scope string loads run at import time like an import statement.
    # ``import_module(".mutator", __name__)`` inside a function is deferred and
    # not walked here: only module-level statements (headers included) count.
    # Walk module-level statements directly (``_module_level_imports`` yields
    # only import nodes, not the expression statements carrying loads).

    def _all_module_stmts(stmts: list[ast.stmt]) -> list[ast.stmt]:
        out: list[ast.stmt] = []
        for n in stmts:
            out.append(n)
            if isinstance(n, ast.If):
                if isinstance(n.test, ast.Name) and n.test.id == "TYPE_CHECKING":
                    continue
                out.extend(_all_module_stmts(n.body))
                out.extend(_all_module_stmts(n.orelse))
            elif isinstance(n, (ast.Try, ast.TryStar)):
                out.extend(_all_module_stmts(n.body))
                for h in n.handlers:
                    out.extend(_all_module_stmts(h.body))
                out.extend(_all_module_stmts(n.orelse))
                out.extend(_all_module_stmts(n.finalbody))
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                out.extend(_all_module_stmts(n.body))
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.While)):
                out.extend(_all_module_stmts(n.body))
                out.extend(_all_module_stmts(n.orelse))
            elif isinstance(n, ast.Match):
                for c in n.cases:
                    out.extend(_all_module_stmts(c.body))
        return out

    for node in _all_module_stmts(tree.body):
        exprs: list[ast.AST] = []
        for field in ("value", "test", "iter", "subject", "exc", "cause", "msg"):
            expr = getattr(node, field, None)
            if isinstance(expr, ast.expr):
                exprs.append(expr)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            exprs.extend(node.decorator_list)
            if isinstance(node, ast.ClassDef):
                exprs.extend(node.bases)
            else:
                exprs.extend(
                    [*node.args.defaults, *[d for d in node.args.kw_defaults if d is not None]]
                )
        if isinstance(node, ast.With | ast.AsyncWith):
            exprs.extend(item.context_expr for item in node.items)
        if isinstance(node, ast.AnnAssign):
            exprs.append(node.value if node.value is not None else node.annotation)
        stack2: list[ast.AST] = list(exprs)
        seen2: set[int] = set()
        while stack2:
            cur = stack2.pop()
            if id(cur) in seen2:
                continue
            seen2.add(id(cur))
            if isinstance(cur, ast.Lambda):
                stack2.extend(
                    [*cur.args.defaults, *[d for d in cur.args.kw_defaults if d is not None]]
                )
                continue
            if isinstance(cur, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                if cur.generators:
                    stack2.append(cur.generators[0].iter)
                continue
            if isinstance(cur, ast.Call):
                fn = getattr(cur.func, "attr", getattr(cur.func, "id", ""))
                if fn == "import_module" and cur.args and isinstance(cur.args[0], ast.Constant):
                    name = cur.args[0].value
                    if isinstance(name, str) and name.startswith(package_prefix):
                        imports.append(name)
                    elif isinstance(name, str) and name.startswith(".") and module_name:
                        parts = module_name.split(".")
                        pkg_parts = parts if is_init else parts[:-1]
                        dots = len(name) - len(name.lstrip("."))
                        rest = name[dots:]
                        if dots - 1 <= len(pkg_parts):
                            base = (
                                pkg_parts[: len(pkg_parts) - (dots - 1)] if dots > 1 else pkg_parts
                            )
                            resolved = (
                                ".".join([*base, *rest.split(".")]) if rest else ".".join(base)
                            )
                            if resolved.startswith(package_prefix) and resolved:
                                imports.append(resolved)
            stack2.extend(ast.iter_child_nodes(cur))
    return imports


def _get_imports(filepath: str | Path, package_prefix: str, *, module_name: str = "") -> list[str]:
    path = filepath if isinstance(filepath, Path) else Path(filepath)
    tree, _bad = _parse_module(path)
    if tree is None:
        return []
    return _imports_from_tree(
        tree, package_prefix, module_name=module_name, is_init=path.name == "__init__.py"
    )


def _module_name(path: Path, package_root: str, file: str) -> str:
    rel = os.path.relpath(path, package_root)
    mod_name = rel[:-3].replace(os.sep, ".")
    if file == "__init__.py":
        mod_name = mod_name[: -len(".__init__")]
    return mod_name


def _collect_graph(
    root: str, parse: Callable[[bytes, Path], ast.Module] = _parse
) -> tuple[dict[str, set[str]], list[str]]:
    """One walk: import edges plus unparseable module names.

    Sets, not lists: repeated ``import rebrew.x`` lines would otherwise
    make Tarjan revisit the same successor.
    """
    root = os.path.normpath(root)
    package_root = str(Path(root).parent)
    edges: dict[str, set[str]] = defaultdict(set)
    bad: list[str] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for file in files:
            if not file.endswith(".py"):
                continue
            path = Path(dirpath) / file
            mod_name = _module_name(path, package_root, file)
            tree, failed = _parse_module(path, parse)
            if failed:
                bad.append(mod_name)
                continue
            if tree is None:
                edges[mod_name]  # unreadable: keep the node, no edges
                continue
            for imp in _imports_from_tree(
                tree, "rebrew", module_name=mod_name, is_init=file == "__init__.py"
            ):
                edges[mod_name].add(imp)
    return dict(edges), sorted(bad)


def _cycles_from_edges(edges: dict[str, set[str]]) -> list[list[str]]:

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
            # A singleton with a self-edge is a cycle too (``import rebrew.a``
            # inside ``rebrew.a``); Tarjan alone never promotes it.
            if len(scc) > 1 or node in edges.get(node, ()):
                cycles.append(sorted(scc))

    for node in sorted(edges.keys()):
        if node not in index:
            strongconnect(node)

    cycles.sort()
    return cycles


def detect_cycles(
    root: str, parse: Callable[[bytes, Path], ast.Module] = _parse
) -> list[list[str]]:
    """Return strongly-connected components (size > 1) of the import graph.

    *root* is the package directory, e.g. ``"src/rebrew"``. Module names come
    from paths relative to *root*'s parent, so absolute paths and non-``src/``
    checkouts work alike. *parse* may return a shared tree without function bodies.
    """
    edges, _bad = _collect_graph(root, parse)
    return _cycles_from_edges(edges)


def main() -> None:
    # One walk for both facts: the unparseable pass and the edge pass each
    # used to read + parse every file (784 reads / 784 parses, ~2.8s).
    edges, unparseable = _collect_graph("src/rebrew")
    if unparseable:
        print("Unparseable modules (no edges read, cycles unchecked):")
        for name in unparseable:
            print(name)
        raise SystemExit(1)
    cycles = _cycles_from_edges(edges)
    if cycles:
        print("Cycles found:")
        for c in cycles:
            print(c)
        raise SystemExit(1)
    print("No cycles found.")


if __name__ == "__main__":
    main()
