"""check_layering.py — enforce the import-direction rules ``detect_cycles.py`` cannot see.

``detect_cycles.py`` answers "does the import graph fold back on itself?".
It says nothing about direction, so a module can stay cycle-free and still
reach the wrong way across the package.  Four rules are enforced here, all of
which the tree satisfies today:

**Leaf helpers stay leaves.**  Any module may import ``rebrew.utils``. Its
only allowed Rebrew dependency is ``rebrew.errors``.

**The composition layer is a sink.**  ``app.plugin``, ``app.builtins``,
``app.main`` and ``dashboard`` build the Typer app and know every command; nothing they import
depends on them back.  A module that imports one at *module scope* joins the
app's dependency graph and makes a leaf into a peer of the app, so only the
layer itself may do it; a PEP 810 `lazy` import defers the load but not that
edge.

**A subpackage reaches outward only through its declared externals.**  Every
``src/rebrew/<package>/AGENTS.md`` states the externals that package may
import, and that line is what keeps ``matcher/`` from becoming a peer of the
CLI it drives. The allowlists below come from those files.
``tests/test_check_layering.py`` fails when a name in the tool is no longer
documented, so the two cannot diverge quietly. This rule counts imports
inside TYPE_CHECKING blocks as well as runtime imports. The catalog's
deliberate deferred ``formats.binary_loader`` import is still an edge.  A
string ``importlib.import_module("rebrew.…")`` load is an edge too, so a
deferred load cannot hide a direction the graph would forbid; a
``__getattr__`` loader's own string table is the one exception the packages
with one cover by listing their own submodule below.

**A library does not import a command.**  A module that builds a Typer app or
defines ``main_entry`` is a command, and a module that does neither is a
library.  A library reaching into a command inherits that command's console
surface, so the logic the two share belongs in a module the command imports
rather than the other way round: ``coverage.toml`` reads the normalizers from
``coverage.db`` and never from ``coverage.build_db``, which implements the command.  A
command is detected from the tree (a ``main_entry`` or an ``app = typer.Typer``
assignment). This rule reads every import that runs, function bodies
included, and skips ``if TYPE_CHECKING:`` blocks: ``errors`` re-exports the
command modules' exception types for a type checker, which loads nothing.
``DEFERRED_LIBRARY_COMMAND_EDGES`` is empty. A new entry is a regression.

``__main__`` modules are entry leaves: nothing imports them, so importing
their own package (and, for the top-level ``rebrew.__main__``, the
composition layer) is the wiring ``python -m`` exists to do, not a
library reaching into a command. The layering rules therefore skip
``__main__`` modules entirely.

Run from the repo root::

    python tools/check_layering.py

Also importable for tests::

    from tools.check_layering import check_layering
    assert check_layering("src/rebrew") == []
"""

from dataclasses import dataclass
from typing import override
lazy import ast
lazy import os
lazy from collections.abc import Iterator
lazy from pathlib import Path

#: Modules that assemble the Typer app.  Nothing outside this set may import
#: them at module scope.
COMPOSITION_LAYER = frozenset(
    {"rebrew.app.plugin", "rebrew.app.builtins", "rebrew.app.main", "rebrew.coverage.dashboard"}
)

#: Modules allowed to import no other rebrew module beyond the error
#: hierarchy: ``rebrew.errors`` defines ``RebrewError`` and its subclasses
#: without importing anything from the package, so it sits below every leaf.
LEAF_MODULES = frozenset({"rebrew.utils"})
LEAF_ALLOWED_IMPORTS = frozenset({"rebrew.errors"})

#: Each subpackage's ``AGENTS.md`` "Externals" as dotted names relative to
#: ``rebrew``. ``workspace`` covers ``workspace.status``, while
#: ``binsync.export`` grants ``ghidra/`` only that ``binsync/`` module.
#: Own submodules are allowed implicitly.
PACKAGE_EXTERNALS: dict[str, frozenset[str]] = {
    "app": frozenset(
        {
            "cli",
            "errors",
            "registry",
            "telemetry",
            "utils",
        }
    ),
    "binary": frozenset(
        {
            "angr_analysis",
            "buildsys.layout_meta",
            "c_syntax.float_const",
            "c_syntax.parser",
            "c_syntax.vtordisp",
            "catalog",
            "catalog.inventory",
            "cli",
            "compare.similar",
            "compiler.cache",
            "compiler.toolchain",
            "compiler.xtensa",
            "config",
            "data.layout",
            "data.ownership",
            "data.scan",
            "errors",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.dfm",
            "formats.import_table",
            "formats.lzexe",
            "formats.ne_analysis",
            "formats.win16_res",
            "formats.ne_loader",
            "formats.pdb",
            "formats.pe_headers",
            "formats.pe_symbols",
            "init_profiles",
            "library.flirt",
            "library.identify",
            "metadata.anchors",
            "metadata.binding_history",
            "metadata.bindings",
            "metadata.data",
            "metadata.functions",
            "metadata.storage",
            "naming",
            "registry",
            "source.discovery",
            "source.rename_ops",
            "status_style",
            "symbol_addrs",
            "toolchain_detect",
            "utils",
        }
    ),
    "binsync": frozenset(
        {
            "c_syntax.parser",
            "c_syntax.struct_parser",
            "c_syntax.types",
            "catalog",
            "cli",
            "compiler.overrides",
            "config",
            "cross_import",
            "data.scan",
            "errors",
            "formats.binary_loader",
            "metadata.bindings",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "metadata.storage",
            "naming",
            "source.discovery",
            "source.rename_ops",
            "utils",
            "verify.hash",
            "workspace.names",
        }
    ),
    "buildsys": frozenset(
        {
            "binary.gate",
            "c_syntax.parser",
            "c_syntax.types",
            "catalog.loaders",
            "catalog.registry",
            "cli",
            "compiler",
            "compiler.cache",
            "compiler.compile",
            "compiler.delphi16",
            "compiler.overrides",
            "compiler.temp_dirs",
            "compiler.toolchain",
            "compiler.unshare",
            "config",
            "cu_map",
            "errors",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.pe_headers",
            "formats.pe_image",
            "library.identify",
            "limits",
            "lint.cflags",
            "metadata.anchors",
            "metadata.bindings",
            "metadata.coordinated",
            "metadata.data",
            "metadata.functions",
            "metadata.locking",
            "metadata.storage",
            "naming",
            "skeleton",
            "source.c_rename",
            "source.discovery",
            "source.selection",
            "symbol_addrs",
            "toolchain_detect",
            "utils",
            "verify.cache",
            "verify.hash",
            "workspace",
            "data.ownership",
            "formats.coff",
        }
    ),
    "c_syntax": frozenset(
        {
            "binary.analysis",
            "cli",
            "compiler.compile",
            "compiler.overrides",
            "compiler.temp_dirs",
            "config",
            "data.ownership",
            "decompiler",
            "errors",
            "formats.binary_loader",
            "formats.relocations",
            "metadata.bindings",
            "metadata.coordinated",
            "metadata.data",
            "metadata.functions",
            "metadata.storage",
            "source.contracts",
            "source.discovery",
            "source.rename_ops",
            "utils",
            "verify.hash",
            "workspace.config",
            "formats.import_table",
        }
    ),
    "catalog": frozenset(
        {
            "binary.sections",
            "cli",
            "config",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.import_table",
            "function_providers",
            "metadata.bindings",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "present",
            "source.discovery",
            "status",
            "utils",
            "verify.hash",
            "workspace",
        }
    ),
    "compare": frozenset(
        {
            "angr_analysis",
            "binary.analysis",
            "binary.asm",
            "binary.cfg_ged",
            "binary.similarity",
            "catalog",
            "cli",
            "compiler.compile",
            "compiler.overrides",
            "compiler.temp_dirs",
            "config",
            "data.ownership",
            "data.scan",
            "errors",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.relocations",
            "formats.xtensa",
            "function_providers",
            "matcher",
            "matcher.parsers",
            "matcher.scoring",
            "matching.semantics",
            "matching.sweep",
            "metadata.bindings",
            "metadata.data",
            "metadata.functions",
            "metadata.native_identity",
            "source.discovery",
            "source.rename_ops",
            "utils",
            "workspace.status",
        }
    ),
    "compiler": frozenset(
        {
            "compare.coff_reloc",
            "config",
            "errors",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.ne_loader",
            "formats.ne_relocations",
            "formats.xtensa",
            "matcher.parsers",
            "metadata.functions",
            "registry",
            "source.discovery",
            "telemetry",
            "utils",
            "workspace",
        }
    ),
    "config": frozenset(
        {
            "buildsys.layout_meta",
            "compiler.cache",
            "compiler.toolchain",
            "compiler.toolchain_paths",
            "compiler.toolchain_spec",
            "errors",
            "formats.binary_loader",
            "formats.pe_headers",
            "metadata.storage",
            "registry",
            "utils",
            "workspace",
        }
    ),
    "coverage": frozenset(
        {
            "binary.analysis",
            "binary.sections",
            "catalog.loaders",
            "catalog.pipeline",
            "cli",
            "compression",
            "config",
            "data.ownership",
            "data.scan",
            "depgraph",
            "errors",
            "formats.binary_loader",
            "formats.import_table",
            "formats.ne_loader",
            "metadata.bindings",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "metadata.storage",
            "source.discovery",
            "source.rename_ops",
            "status",
            "status_style",
            "telemetry",
            "theme",
            "utils",
            "verify.cache",
            "verify.hash",
            "workspace",
            "naming",
            "status.collect",
        }
    ),
    "cross_import": frozenset(
        {
            "angr_analysis",
            "binary.analysis",
            "c_syntax.parser",
            "catalog",
            "catalog.loaders",
            "cli",
            "compare.coff_reloc",
            "compare.similar",
            "compiler.cache",
            "compiler.compile",
            "compiler.overrides",
            "config",
            "formats.binary_loader",
            "formats.relocations",
            "matcher.scoring",
            "metadata.anchors",
            "metadata.binding_history",
            "metadata.bindings",
            "metadata.coordinated",
            "metadata.data",
            "metadata.functions",
            "source.discovery",
            "source.layout",
            "source.split",
            "utils",
            "verify.cli",
            "workspace.status",
        }
    ),
    "data": frozenset(
        {
            "binary.analysis",
            "binary.sections",
            "buildsys.layout_meta",
            "c_syntax.cast_rewrite",
            "c_syntax.parser",
            "c_syntax.types",
            "catalog",
            "cli",
            "config",
            "errors",
            "formats.archives",
            "formats.binary_loader",
            "formats.coff",
            "formats.ne_loader",
            "formats.pe_headers",
            "metadata.anchors",
            "metadata.binding_history",
            "metadata.bindings",
            "metadata.coordinated",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "metadata.storage",
            "object_evidence",
            "present",
            "source.discovery",
            "source.rename_ops",
            "status_style",
            "utils",
            "workspace",
        }
    ),
    "doctor": frozenset(
        {
            "binsync.git",
            "binsync.serial",
            "catalog",
            "cli",
            "compiler.cache",
            "compiler.compile",
            "compiler.toolchain",
            "config",
            "decompiler",
            "errors",
            "formats.binary_loader",
            "ghidra",
            "library.flirt",
            "library.match",
            "matching.prove",
            "metadata.bindings",
            "metadata.sqlite",
            "metadata.storage",
            "source.discovery",
            "toolchain_cli",
            "toolchain_detect",
            "utils",
            "wibo",
            "workspace.config",
        }
    ),
    "formats": frozenset(
        {
            "errors",
            "registry",
            "utils",
        }
    ),
    "ghidra": frozenset(
        {
            "binsync.export",
            "binsync.importer",
            "binsync.serial",
            "binsync.state",
            "catalog",
            "cli",
            "config",
            "errors",
            "formats.binary_loader",
            "metadata.document",
            "status_style",
            "telemetry",
            "utils",
        }
    ),
    "library": frozenset(
        {
            "binary.analysis",
            "c_syntax.parser",
            "catalog",
            "catalog.loaders",
            "cli",
            "compiler.compile",
            "compiler.overrides",
            "compiler.toolchain",
            "compiler.toolchain_paths",
            "config",
            "data.layout",
            "errors",
            "formats.archives",
            "formats.binary_loader",
            "formats.coff",
            "formats.import_table",
            "metadata.binding_history",
            "metadata.bindings",
            "metadata.data",
            "metadata.functions",
            "metadata.storage",
            "naming",
            "native_review",
            "source.binding",
            "source.discovery",
            "source.rename_ops",
            "toolchain_detect",
            "utils",
            "workspace.config",
        }
    ),
    "lint": frozenset(
        {
            "c_syntax.parser",
            "c_syntax.type_metadata",
            "catalog",
            "cli",
            "compiler.overrides",
            "config",
            "data.layout",
            "formats.binary_loader",
            "init",
            "metadata.anchors",
            "metadata.binding_history",
            "metadata.bindings",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "metadata.source_provenance",
            "metadata.source_schema",
            "metadata.storage",
            "source.discovery",
            "source.rename_ops",
            "utils",
            "workspace.config",
            "workspace.names",
            "workspace.status",
        }
    ),
    "matcher": frozenset(
        {
            "compare.coff_reloc",
            "compiler.cache",
            "compiler.compile",
            "compiler.temp_dirs",
            "compiler.toolchain",
            "compiler.toolchain_spec",
            "config",
            "errors",
            "flag_data",
            "flags",
            "formats.binary_loader",
            "formats.omf16",
            "formats.xtensa",
            "metadata.locking",
            "metadata.sqlite",
            "registry",
            "utils",
        }
    ),
    "matching": frozenset(
        {
            "angr_analysis",
            "binary.analysis",
            "binary.sections",
            "c_syntax.parser",
            "call_progress",
            "catalog",
            "cli",
            "compare.alignment",
            "compare.coff_reloc",
            "compare.near_analysis",
            "compiler",
            "compiler.cache",
            "compiler.compile",
            "compiler.overrides",
            "compiler.temp_dirs",
            "compiler.toolchain",
            "config",
            "decompiler",
            "errors",
            "flag_data",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.import_table",
            "formats.pe_headers",
            "limits",
            "matcher",
            "matcher.core",
            "matcher.mutator",
            "matcher.parsers",
            "matcher.scoring",
            "metadata.bindings",
            "metadata.data",
            "metadata.functions",
            "metadata.storage",
            "present",
            "source.c_rename",
            "source.discovery",
            "source.rename_ops",
            "status_style",
            "utils",
            "verify.cache",
            "verify.hash",
            "workspace.config",
            "workspace.status",
        }
    ),
    "metadata": frozenset(
        {
            "c_syntax.parser",
            "compiler.toolchain",
            "config",
            "errors",
            "registry",
            "source.discovery",
            "source.rename_ops",
            "utils",
            "workspace",
        }
    ),
    "ops": frozenset(
        {
            "binary.analysis",
            "binary.analyze",
            "binary.asm",
            "binary.cfg_ged",
            "binary.crypto_scan",
            "binary.describe",
            "binary.discover",
            "binary.fingerprints",
            "binary.imports",
            "binary.pe_info",
            "binary.strings",
            "binary.xrefs",
            "buildsys.splat_config",
            "c_syntax.name_decomp",
            "c_syntax.parser",
            "c_syntax.struct_recover",
            "catalog.loaders",
            "call_progress",
            "cli",
            "compare.instruction_diff",
            "compiler",
            "compiler.compile",
            "compiler.recompile_client",
            "compiler.temp_dirs",
            "compiler.toolchain",
            "config",
            "coverage.input_contract",
            "coverage.project",
            "coverage.report",
            "coverage.site_data",
            "coverage.toml",
            "decompiler",
            "errors",
            "formats.archives",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.import_table",
            "formats.relocations",
            "ghidra",
            "library.flirt",
            "library.gen_flirt_pat",
            "library.identify",
            "limits",
            "matcher.scoring",
            "metadata.anchors",
            "metadata.bindings",
            "metadata.functions",
            "metadata.replication",
            "metadata.sqlite",
            "metadata.storage",
            "metadata_sets",
            "metadata_transfer",
            "naming",
            "project_archive",
            "security_scan",
            "skeleton",
            "source.c_rename",
            "source.discovery",
            "source.rename_ops",
            "telemetry",
            "toolchain_detect",
            "utils",
            "verify.cache",
            "verify.test",
            "workspace",
        }
    ),
    "source": frozenset(
        {
            "binary.analysis",
            "binary.gate",
            "blocker",
            "buildsys.link_order",
            "c_syntax.parser",
            "c_syntax.readability",
            "c_syntax.type_metadata",
            "c_syntax.types",
            "catalog",
            "catalog.loaders",
            "cli",
            "compare.coff_reloc",
            "compiler.cache",
            "compiler.compile",
            "compiler.image_headers",
            "compiler.overrides",
            "compiler.toolchain",
            "config",
            "cu_map",
            "data.layout",
            "errors",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.pe_headers",
            "function_providers",
            "matcher.parsers",
            "metadata.anchors",
            "metadata.binding_history",
            "metadata.bindings",
            "metadata.coordinated",
            "metadata.data",
            "metadata.functions",
            "metadata.locking",
            "metadata.source_provenance",
            "metadata.storage",
            "utils",
            "workspace",
            "c_syntax.operand_rewrite",
            "formats.coff",
        }
    ),
    "status": frozenset(
        {
            "binary.sections",
            "catalog.loaders",
            "cli",
            "compiler.cache",
            "config",
            "data.layout",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.ne_analysis",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "naming",
            "present",
            "source.discovery",
            "status_style",
            "utils",
            "verify.cache",
            "workspace.status",
        }
    ),
    "todo": frozenset(
        {
            "c_syntax.parser",
            "catalog",
            "cli",
            "compiler.compile",
            "config",
            "data.layout",
            "formats.binary_loader",
            "library.identify",
            "library.match",
            "matching.prove",
            "metadata.bindings",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "naming",
            "present",
            "source.discovery",
            "status",
            "status_style",
            "utils",
            "verify.cache",
            "workspace.status",
        }
    ),
    "toolchain_cli": frozenset(
        {
            "cli",
            "compiler.temp_dirs",
            "compiler.toolchain",
            "compiler.toolchain_data",
            "config",
            "formats.coff",
            "toolchain_detect",
            "utils",
            "wibo",
        }
    ),
    "toolchain_detect": frozenset(
        {
            "compiler.toolchain",
            "formats.binary_loader",
            "formats.import_table",
            "formats.lzexe",
            "formats.ne_loader",
            "formats.pdb",
            "registry",
            "utils",
        }
    ),
    "verify": frozenset(
        {
            "binary.analysis",
            "binary.gate",
            "buildsys.check",
            "buildsys.linked_exact",
            "call_progress",
            "catalog",
            "catalog.loaders",
            "cli",
            "compare.alignment",
            "compare.coff_reloc",
            "compare.instruction_diff",
            "compiler.cache",
            "compiler.compile",
            "compiler.context",
            "compiler.delphi_compare",
            "compiler.overrides",
            "compiler.temp_dirs",
            "compiler.toolchain",
            "compiler.unshare",
            "compiler.xtensa",
            "config",
            "data.layout",
            "data.ownership",
            "data.placement",
            "data.verify",
            "errors",
            "formats.binary_loader",
            "formats.pe_headers",
            "function_providers",
            "matcher",
            "matcher.parsers",
            "matching.semantics",
            "metadata.bindings",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "metadata.storage",
            "naming",
            "orphans",
            "present",
            "source.discovery",
            "source.rename_ops",
            "status_style",
            "text_audit",
            "toolchain_detect",
            "utils",
            "workspace",
        }
    ),
    "workspace": frozenset(
        {
            "errors",
            "utils",
        }
    ),
}


@dataclass(frozen=True)
class Violation:
    """One module breaking a direction rule, as ``module: rule -> target``."""

    module: str
    rule: str
    target: str
    line: int

    @override
    def __str__(self) -> str:
        return f"{self.module}:{self.line}: {self.rule}: imports {self.target}"


def _module_name(path: Path, package_root: str) -> str:
    """Fully-qualified module name for *path*, relative to the package root's parent."""
    rel = os.path.relpath(path, package_root)
    name = rel[:-3].replace(os.sep, ".")
    return name[: -len(".__init__")] if name.endswith(".__init__") else name


def _walk_modules(root: str) -> Iterator[tuple[str, Path, bool]]:
    """Yield ``(module name, path, is package)`` for every ``.py`` file under *root*."""
    root = os.path.normpath(root)
    package_root = str(Path(root).parent)
    for dirpath, dirs, files in os.walk(root):
        dirs.sort()
        for file in sorted(files):
            if file.endswith(".py"):
                path = Path(dirpath) / file
                yield _module_name(path, package_root), path, file == "__init__.py"


def _string_load_targets(node: ast.AST, known: set[str]) -> set[str]:
    """The in-tree modules a literal ``import_module("rebrew.…")`` call reaches.

    A string load defers exactly like a function-local import, so the same
    scope rules apply wherever the call sits; it only differs in that no
    import statement names the target for the graph tools to see.
    """
    if not isinstance(node, ast.Call):
        return set()
    func = node.func
    if getattr(func, "attr", getattr(func, "id", "")) != "import_module":
        return set()
    if not node.args or not isinstance(node.args[0], ast.Constant):
        return set()
    name = node.args[0].value
    if not isinstance(name, str) or (name != "rebrew" and not name.startswith("rebrew.")):
        return set()
    targets: set[str] = set()
    rest = name
    while rest:
        if rest in known:
            targets.add(rest)
            break
        rest = rest.rsplit(".", 1)[0] if "." in rest else ""
    return targets


def _expression_calls(node: ast.AST) -> Iterator[ast.Call]:
    """Calls inside one expression, without descending into literal containers.

    A literal's elements are data, not code the module runs to reach a
    dependency, so a ``values = [0, 1, …]`` assignment is never walked
    element by element; a string load tucked inside a container literal is
    the accepted miss (ceiling: write the load as its own assignment).
    Lambdas and comprehensions are deferred code, not this statement's.
    """
    stack: list[ast.AST] = [node]
    while stack:
        current = stack.pop()
        if isinstance(
            current,
            (
                ast.List,
                ast.Tuple,
                ast.Set,
                ast.Dict,
                ast.ListComp,
                ast.SetComp,
                ast.DictComp,
                ast.GeneratorExp,
                ast.Lambda,
            ),
        ):
            continue
        if isinstance(current, ast.Call):
            yield current
        stack.extend(ast.iter_child_nodes(current))


def _statement_string_load_targets(stmt: ast.stmt, known: set[str]) -> set[str]:
    """String-load targets in *stmt*'s own expressions (its suites are other statements)."""
    exprs: list[ast.AST] = []
    for field in ("value", "test", "iter", "subject", "exc", "cause", "msg"):
        expr = getattr(stmt, field, None)
        if isinstance(expr, ast.expr):
            exprs.append(expr)
    if isinstance(stmt, ast.With):
        exprs.extend(item.context_expr for item in stmt.items)
    targets: set[str] = set()
    for expr in exprs:
        for call in _expression_calls(expr):
            targets |= _string_load_targets(call, known)
    return targets


def _runtime_statements(tree: ast.Module) -> Iterator[ast.stmt]:
    """Statements an import can hide in at run time, mirroring :func:`_all_runtime_imports`."""
    stack: list[list[ast.stmt]] = [list(tree.body)]
    while stack:
        for stmt in stack.pop():
            yield stmt
            if isinstance(stmt, (ast.If, ast.Try, ast.ClassDef, ast.FunctionDef, ast.With)):
                if (
                    isinstance(stmt, ast.If)
                    and isinstance(stmt.test, ast.Name)
                    and stmt.test.id == "TYPE_CHECKING"
                ):
                    continue
                if isinstance(stmt, ast.FunctionDef) and stmt.name == "main_entry":
                    continue
                stack.append(list(stmt.body))
                stack.append(list(getattr(stmt, "orelse", [])))
                for handler in getattr(stmt, "handlers", []):
                    stack.append(list(handler.body))
                stack.append(list(getattr(stmt, "finalbody", [])))


def _module_scope_statements(tree: ast.Module) -> Iterator[ast.stmt]:
    """Module-scope statements, mirroring :func:`_module_scope_imports`' suites."""
    stack: list[list[ast.stmt]] = [list(tree.body)]
    while stack:
        for stmt in stack.pop():
            yield stmt
            if isinstance(stmt, (ast.If, ast.Try, ast.ClassDef)):
                if (
                    isinstance(stmt, ast.If)
                    and isinstance(stmt.test, ast.Name)
                    and stmt.test.id == "TYPE_CHECKING"
                ):
                    continue
                stack.append(list(stmt.body))
                stack.append(list(getattr(stmt, "orelse", [])))
                for handler in getattr(stmt, "handlers", []):
                    stack.append(list(handler.body))
                stack.append(list(getattr(stmt, "finalbody", [])))


def _rebrew_targets(
    module: str, is_package: bool, node: ast.Import | ast.ImportFrom, known: set[str]
) -> set[str]:
    """The in-tree modules an import statement reaches."""
    if isinstance(node, ast.ImportFrom):
        if node.level:
            # `.` names the enclosing package, so a package's own ``__init__`` keeps
            # one more segment than a plain module.
            parts = module.split(".")
            cut = len(parts) - node.level + 1 if is_package else len(parts) - node.level
            name = ".".join(parts[:cut] + (node.module.split(".") if node.module else []))
            if name != "rebrew" and not name.startswith("rebrew."):
                return set()
            rest = name
            while rest:
                if rest in known:
                    return {rest}
                rest = rest.rsplit(".", 1)[0] if "." in rest else ""
            return set()
        mod = node.module
        if not mod or (mod != "rebrew" and not mod.startswith("rebrew.")):
            return set()
        rest = mod
        while rest:
            if rest in known:
                return {rest}
            rest = rest.rsplit(".", 1)[0] if "." in rest else ""
        return set()

    targets: set[str] = set()
    for alias in node.names:
        name = alias.name
        if name != "rebrew" and not name.startswith("rebrew."):
            continue
        rest = name
        while rest:
            if rest in known:
                targets.add(rest)
                break
            rest = rest.rsplit(".", 1)[0] if "." in rest else ""
    return targets


def _module_scope_imports(tree: ast.Module) -> Iterator[ast.Import | ast.ImportFrom]:
    """Yield module-scope imports, including PEP 810 ``lazy`` ones.

    Function bodies (including the ``__getattr__`` export loaders) and
    ``if TYPE_CHECKING:`` guards are skipped: a local import runs only when
    its function is called, so neither makes one module depend on another at
    load time.  A module-scope ``lazy import`` is deferred to first use too,
    but it stays in the module's static dependency graph, so an edge here
    still counts.
    """
    stack: list[list[ast.stmt]] = [list(tree.body)]
    while stack:
        for node in stack.pop():
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                yield node
            elif isinstance(node, (ast.If, ast.Try)):
                if (
                    isinstance(node, ast.If)
                    and isinstance(node.test, ast.Name)
                    and node.test.id == "TYPE_CHECKING"
                ):
                    continue
                stack.append(list(node.body))
                stack.append(list(getattr(node, "orelse", [])))
                for handler in getattr(node, "handlers", []):
                    stack.append(list(handler.body))
                stack.append(list(getattr(node, "finalbody", [])))
            elif isinstance(node, ast.ClassDef):
                stack.append(list(node.body))


def _owning_package(module: str) -> str | None:
    """The subpackage a module lives in, or ``None`` at the package root."""
    parts = module.split(".")
    return parts[1] if len(parts) > 2 else None


def _is_declared_external(package: str, target: str) -> bool:
    """Whether *package* lists *target* (a name relative to ``rebrew``) as an external."""
    allowed = PACKAGE_EXTERNALS[package]
    if target in allowed:
        return True
    rest = target
    while "." in rest:
        rest = rest.rsplit(".", 1)[0]
        if rest in allowed:
            return True
    return False


_BODY_ONLY_STMTS = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.With,
    ast.AsyncWith,
    ast.ExceptHandler,
    ast.match_case,
)
_BODY_ORELSE_STMTS = (ast.If, ast.For, ast.AsyncFor, ast.While)
_TRY_STMTS = (ast.Try, ast.TryStar)
_COMPOUND_STMT_SET = frozenset((*_BODY_ONLY_STMTS, *_BODY_ORELSE_STMTS, *_TRY_STMTS, ast.Match))


def _statement_nodes(tree: ast.Module) -> Iterator[ast.AST]:
    """Walk statement suites, including exception handlers and match cases."""
    pending: list[ast.AST] = list(tree.body)
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, _BODY_ONLY_STMTS):
            pending.extend(node.body)
        elif isinstance(node, _BODY_ORELSE_STMTS):
            pending.extend(node.body)
            if node.orelse:
                pending.extend(node.orelse)
        elif isinstance(node, _TRY_STMTS):
            pending.extend(node.body)
            if node.orelse:
                pending.extend(node.orelse)
            if node.finalbody:
                pending.extend(node.finalbody)
            if node.handlers:
                pending.extend(node.handlers)
        elif isinstance(node, ast.Match):
            pending.extend(node.cases)


def _package_externals(
    module: str,
    is_package: bool,
    known: set[str],
    tree: ast.Module,
    *,
    has_import_module: bool = True,
) -> list[Violation]:
    """Imports that leave *module*'s subpackage for something it did not declare.

    This reads every import in the file, including lazy imports. For example, catalog's
    ``formats.binary_loader`` edge is deliberately lazy.  Imports of the package's own
    modules are the package's business, not an outward reach.
    """
    package = _owning_package(module)
    if package is None or package not in PACKAGE_EXTERNALS:
        return []
    violations: list[Violation] = []
    for node in _statement_nodes(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            targets = _rebrew_targets(module, is_package, node, known)
        elif has_import_module and isinstance(node, ast.stmt):
            targets = _statement_string_load_targets(node, known)
        else:
            targets = set()
        for target in targets:
            # The package root loads before any submodule, so `from rebrew
            # import __version__` adds no edge the import did not already have.
            if target in (module, "rebrew"):
                continue
            rest = target[len("rebrew.") :]
            if rest.split(".")[0] == package:
                continue
            if not _is_declared_external(package, rest):
                violations.append(
                    Violation(
                        module,
                        "undeclared package external",
                        target,
                        getattr(node, "lineno", 0),
                    )
                )
    return violations


def _all_runtime_imports(tree: ast.Module) -> Iterator[ast.Import | ast.ImportFrom]:
    """Yield every import that runs, lazy ones inside function bodies included.

    ``if TYPE_CHECKING:`` blocks are skipped for the reason
    :func:`_module_scope_imports` gives: a type-only re-export never executes,
    so it cannot make one module depend on another at run time.
    """
    stack: list[list[ast.stmt]] = [list(tree.body)]
    while stack:
        for node in stack.pop():
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                yield node
            elif isinstance(node, (ast.If, ast.Try, ast.ClassDef, ast.FunctionDef, ast.With)):
                if (
                    isinstance(node, ast.If)
                    and isinstance(node.test, ast.Name)
                    and node.test.id == "TYPE_CHECKING"
                ):
                    continue
                if isinstance(node, ast.FunctionDef) and node.name == "main_entry":
                    continue
                stack.append(list(node.body))
                stack.append(list(getattr(node, "orelse", [])))
                for handler in getattr(node, "handlers", []):
                    stack.append(list(handler.body))
                stack.append(list(getattr(node, "finalbody", [])))


def _is_command_node(node: ast.AST) -> bool:
    """True when *node* defines ``main_entry`` or assigns ``app = ...Typer(...)``."""
    if isinstance(node, ast.FunctionDef) and node.name == "main_entry":
        return True
    if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
        func = node.value.func
        if getattr(func, "attr", getattr(func, "id", "")) != "Typer":
            return False
        return any(isinstance(t, ast.Name) and t.id == "app" for t in node.targets) or any(
            isinstance(t, ast.Attribute) and t.attr == "app" for t in node.targets
        )
    return False


def _is_command_module(tree: ast.Module) -> bool:
    """Whether *tree* defines ``main_entry`` or assigns a ``typer.Typer`` app."""
    return any(_is_command_node(node) for node in _statement_nodes(tree))


#: Library modules reaching a command for a name the command does not own, one
#: edge each, named so the debt is visible rather than implied by a wildcard.
#: Empty. Adding an edge here would mask a layering violation.
DEFERRED_LIBRARY_COMMAND_EDGES: frozenset[tuple[str, str]] = frozenset()

#: Composition-sink edges that must stay deferred imports inside functions:
#: schema needs the composed umbrella to render its document, and
#: recommend --apply dispatches through it; promoting either to module
#: scope would cycle back through every command the umbrella mounts.
COMPOSITION_DEFERRED_EDGES: frozenset[tuple[str, str]] = frozenset(
    {
        ("rebrew.recommend", "rebrew.app.main"),
        ("rebrew.schema_cmd", "rebrew.app.main"),
    }
)


#: Command-handler submodules split out of :mod:`rebrew.ops` (a command).
#: Treating them as commands prevents non-command libraries from importing them
#: while letting the op worker dispatch command modules directly.
COMMAND_DISPATCH_MODULES = frozenset(
    {"rebrew.ops.handlers_analysis", "rebrew.ops.handlers_project"}
)


def check_layering(root: str) -> list[Violation]:
    """Return every import-direction violation under *root*.

    *root* is the package directory, e.g. ``"src/rebrew"``.
    """
    root = os.path.normpath(root)
    modules = list(_walk_modules(root))
    known = {name for name, _, _ in modules}
    commands = set()
    violations: list[Violation] = []
    library_edges: list[Violation] = []
    for module, path, is_package in modules:
        # ``__main__`` is an entry leaf (see the module docstring): it is
        # never imported, so its own-package wiring is not a layering edge.
        if module == "__main__" or module.endswith(".__main__"):
            continue
        try:
            raw = path.read_bytes()
            parsed = ast.parse(raw, filename=str(path))
        except SyntaxError:
            continue
        has_import_module = b"import_module" in raw
        is_command = module in COMMAND_DISPATCH_MODULES
        check_command = not is_command and (b"main_entry" in raw or b"Typer" in raw)
        is_leaf = module in LEAF_MODULES
        in_composition = module in COMPOSITION_LAYER
        package = _owning_package(module)
        check_externals = package is not None and package in PACKAGE_EXTERNALS
        mod_library_edges: list[Violation] = []

        # Single-pass AST walk tracking (module_scope, runtime_scope) flags
        # equivalent to _module_scope_imports, _all_runtime_imports,
        # _is_command_module, and _package_externals.
        stack: list[tuple[list[ast.stmt], bool, bool]] = [(parsed.body, True, True)]
        while stack:
            stmts, mod_scope, runtime = stack.pop()
            for node in stmts:
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    targets = _rebrew_targets(module, is_package, node, known)
                    if targets:
                        lineno = node.lineno
                        for target in targets:
                            if target != module:
                                if (
                                    runtime
                                    and not is_command
                                    and (module, target) not in DEFERRED_LIBRARY_COMMAND_EDGES
                                ):
                                    mod_library_edges.append(
                                        Violation(
                                            module,
                                            "library imports a command",
                                            target,
                                            lineno,
                                        )
                                    )
                                if mod_scope:
                                    if is_leaf and target not in LEAF_ALLOWED_IMPORTS:
                                        violations.append(
                                            Violation(module, "leaf module", target, lineno)
                                        )
                                    elif target in COMPOSITION_LAYER and not in_composition:
                                        violations.append(
                                            Violation(
                                                module,
                                                "composition-layer import",
                                                target,
                                                lineno,
                                            )
                                        )
                                if (
                                    runtime
                                    and target in COMPOSITION_LAYER
                                    and not in_composition
                                    and (module, target) not in COMPOSITION_DEFERRED_EDGES
                                ):
                                    violations.append(
                                        Violation(
                                            module,
                                            "composition-layer import",
                                            target,
                                            lineno,
                                        )
                                    )
                            if check_externals and target not in (module, "rebrew"):
                                rest = target[7:]
                                if rest.partition(".")[0] != package and not _is_declared_external(
                                    package, rest
                                ):
                                    violations.append(
                                        Violation(
                                            module,
                                            "undeclared package external",
                                            target,
                                            lineno,
                                        )
                                    )
                    continue

                if check_command and not is_command and _is_command_node(node):
                    is_command = True
                if has_import_module:
                    str_targets = _statement_string_load_targets(node, known)
                    if str_targets:
                        lineno = node.lineno
                        for target in str_targets:
                            if target != module:
                                if (
                                    runtime
                                    and not is_command
                                    and (module, target) not in DEFERRED_LIBRARY_COMMAND_EDGES
                                ):
                                    mod_library_edges.append(
                                        Violation(
                                            module,
                                            "library imports a command",
                                            target,
                                            lineno,
                                        )
                                    )
                                if mod_scope:
                                    if is_leaf and target not in LEAF_ALLOWED_IMPORTS:
                                        violations.append(
                                            Violation(module, "leaf module", target, lineno)
                                        )
                                    elif target in COMPOSITION_LAYER and not in_composition:
                                        violations.append(
                                            Violation(
                                                module,
                                                "composition-layer import",
                                                target,
                                                lineno,
                                            )
                                        )
                            if check_externals and target not in (module, "rebrew"):
                                rest = target[7:]
                                if rest.partition(".")[0] != package and not _is_declared_external(
                                    package, rest
                                ):
                                    violations.append(
                                        Violation(
                                            module,
                                            "undeclared package external",
                                            target,
                                            lineno,
                                        )
                                    )

                ntype = type(node)
                if ntype not in _COMPOUND_STMT_SET:
                    continue
                if ntype is ast.If:
                    assert isinstance(node, ast.If)
                    is_tc = isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING"
                    c_mod = mod_scope and not is_tc
                    c_run = runtime and not is_tc
                    if node.orelse:
                        stack.append((node.orelse, c_mod, c_run))
                    stack.append((node.body, c_mod, c_run))
                elif ntype is ast.Try:
                    assert isinstance(node, ast.Try)
                    if node.finalbody:
                        stack.append((node.finalbody, mod_scope, runtime))
                    for handler in node.handlers:
                        stack.append((handler.body, mod_scope, runtime))
                    if node.orelse:
                        stack.append((node.orelse, mod_scope, runtime))
                    stack.append((node.body, mod_scope, runtime))
                elif ntype is ast.ClassDef:
                    assert isinstance(node, ast.ClassDef)
                    stack.append((node.body, mod_scope, runtime))
                elif ntype is ast.FunctionDef:
                    assert isinstance(node, ast.FunctionDef)
                    c_run = runtime and node.name != "main_entry"
                    stack.append((node.body, False, c_run))
                elif ntype is ast.With:
                    assert isinstance(node, ast.With)
                    stack.append((node.body, False, runtime))
                elif isinstance(node, _BODY_ONLY_STMTS):
                    stack.append((node.body, False, False))
                elif isinstance(node, _BODY_ORELSE_STMTS):
                    if node.orelse:
                        stack.append((node.orelse, False, False))
                    stack.append((node.body, False, False))
                elif isinstance(node, ast.TryStar):
                    if node.finalbody:
                        stack.append((node.finalbody, False, False))
                    for handler in node.handlers:
                        stack.append((handler.body, False, False))
                    if node.orelse:
                        stack.append((node.orelse, False, False))
                    stack.append((node.body, False, False))
                elif isinstance(node, ast.Match):
                    for case in node.cases:
                        stack.append((case.body, False, False))

        if is_command:
            commands.add(module)
        elif mod_library_edges:
            library_edges.extend(mod_library_edges)

    violations.extend(edge for edge in library_edges if edge.target in commands)
    unique = list(dict.fromkeys(violations))
    return sorted(unique, key=lambda v: (v.module, v.line, v.target))


def main() -> None:
    violations = check_layering("src/rebrew")
    if violations:
        print("Layering violations:")
        for violation in violations:
            print(violation)
        raise SystemExit(1)
    print("No layering violations found.")


if __name__ == "__main__":
    main()
