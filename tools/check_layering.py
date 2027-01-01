"""check_layering.py — enforce the import-direction rules ``detect_cycles.py`` cannot see.

``detect_cycles.py`` finds cycles, not direction: a cycle-free module can still
reach the wrong way. Four rules, all satisfied by the tree today:

**Leaf helpers stay leaves.**  Any module may import ``rebrew.utils``; its only
allowed Rebrew dependency is ``rebrew.errors``.

**The composition layer is a sink.**  ``app.plugin``, ``app.builtins``,
``app.main`` and ``dashboard`` build the Typer app and know every command;
nothing they import depends on them. A *module-scope* import of one joins the
app's dependency graph, making a leaf a peer of the app, so only the layer
itself may do it; a PEP 810 `lazy` import defers the load, not the edge.

**A subpackage reaches outward only through its declared externals.**  Each
``src/rebrew/<package>/AGENTS.md`` lists the externals that package may import
(keeping e.g. ``matcher/`` from becoming a peer of the CLI it drives); the
allowlists below mirror those files, and ``tests/test_check_layering.py``
fails when a name here is no longer documented. Counts TYPE_CHECKING and
runtime imports. The catalog's deliberate deferred ``formats.binary_loader``
import is still an edge, as is a string
``importlib.import_module("rebrew.…")`` load, so deferral cannot hide a
forbidden direction; the one exception is a ``__getattr__`` loader's own string
table, covered by listing the package's own submodule below.

**A library does not import a command.**  A command is a module that builds a
Typer app or defines ``main_entry`` (detected from the tree: a ``main_entry``
or an ``app = typer.Typer`` assignment); anything else is a library. A library
importing a command inherits its console surface, so shared logic belongs in a
module the command imports: ``coverage.toml`` reads the normalizers from
``coverage.db``, never from ``coverage.build_db``, which implements the
command. Reads every import that runs, function bodies included, and skips
``if TYPE_CHECKING:`` blocks (``errors`` re-exports command exception types
for a type checker, which loads nothing). ``DEFERRED_LIBRARY_COMMAND_EDGES``
is empty; a new entry is a regression.

``__main__`` modules are entry leaves and skipped entirely: nothing imports
them, and importing their own package (plus the composition layer, for the
top-level ``rebrew.__main__``) is the ``python -m`` wiring, not a library
reaching into a command.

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
lazy from collections.abc import Callable, Iterator
lazy from pathlib import Path

#: Modules assembling the Typer app; only these may import each other at module scope.
COMPOSITION_LAYER = frozenset(
    {"rebrew.app.plugin", "rebrew.app.builtins", "rebrew.app.main", "rebrew.coverage.dashboard"}
)

#: Modules that may import only the error hierarchy, theme tokens, and lazy
#: runtime helpers: all three import nothing from the package, so all sit
#: below every leaf.
LEAF_MODULES = frozenset({"rebrew.utils"})
LEAF_ALLOWED_IMPORTS = frozenset({"rebrew.errors", "rebrew.theme", "rebrew.utils_runtime"})

#: Each subpackage's ``AGENTS.md`` "Externals" as dotted names relative to
#: ``rebrew``. ``workspace`` covers ``workspace.status``, while
#: ``binsync.export`` grants ``ghidra/`` only that ``binsync/`` module.
#: Own submodules are allowed implicitly.
PACKAGE_EXTERNALS: dict[str, frozenset[str]] = {
    "app": frozenset(
        {
            "cache_scope",
            "cli",
            "errors",
            "help_layout",
            "registry",
            "telemetry",
            "theme",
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
            "cache_scope",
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
            "fact_cache",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.dfm",
            "formats.elf_cpp",
            "formats.import_table",
            "formats.lzexe",
            "formats.ne_analysis",
            "formats.ne_loader",
            "formats.pdb",
            "formats.pe_headers",
            "formats.pe_symbols",
            "formats.win16_res",
            "init_profiles",
            "library.flirt",
            "library.identify",
            "matcher.scoring",
            "metadata.anchors",
            "metadata.binding_history",
            "metadata.bindings",
            "metadata.data",
            "metadata.functions",
            "metadata.storage",
            "naming",
            "present",
            "registry",
            "source.c_rename",
            "source.discovery",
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
            "compiler.cache",
            "compiler.overrides",
            "config",
            "cross_import",
            "data.scan",
            "errors",
            "fact_cache",
            "formats.binary_loader",
            "metadata.bindings",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "metadata.storage",
            "naming",
            "source.c_rename",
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
            "data.ownership",
            "errors",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.coff",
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
            "present",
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
        }
    ),
    "c_syntax": frozenset(
        {
            "binary.analysis",
            "cache_scope",
            "cli",
            "compiler.compile",
            "compiler.overrides",
            "compiler.temp_dirs",
            "config",
            "data.ownership",
            "decompiler",
            "errors",
            "fact_cache",
            "formats.binary_loader",
            "formats.import_table",
            "formats.relocations",
            "metadata.bindings",
            "metadata.coordinated",
            "metadata.data",
            "metadata.functions",
            "metadata.storage",
            "source.c_rename",
            "source.contracts",
            "source.discovery",
            "source.rename_ops",
            "utils",
            "verify.hash",
            "workspace.config",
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
            "status_style",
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
            "compiler.xtensa",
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
            "metadata.document",
            "metadata.functions",
            "metadata.native_identity",
            "source.c_rename",
            "source.discovery",
            "status_style",
            "symbol_addrs",
            "utils",
            "workspace.status",
        }
    ),
    "compiler": frozenset(
        {
            "cache_scope",
            "compare.coff_reloc",
            "config",
            "errors",
            "fact_cache",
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
            "naming",
            "source.c_rename",
            "source.discovery",
            "status",
            "status.collect",
            "status_style",
            "telemetry",
            "theme",
            "utils",
            "verify.cache",
            "verify.hash",
            "workspace",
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
            "compare.alignment",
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
            "fact_cache",
            "formats.archives",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.coff",
            "formats.import_table",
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
            "source.c_rename",
            "source.discovery",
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
            "compiler.host",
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
            "cache_scope",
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
    "layout": frozenset(
        {
            "c_syntax.conditionals",
            "c_syntax.parser",
            "cli",
            "compiler.compile",
            "compiler.overrides",
            "compiler.toolchain",
            "config",
            "data.layout",
            "data.ownership",
            "errors",
            "formats.binary_loader",
            "formats.binary_model",
            "metadata.anchors",
            "metadata.bindings",
            "metadata.coordinated",
            "metadata.data",
            "metadata.functions",
            "source.c_rename",
            "source.layout",
            "source.rehoming",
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
            "errors",
            "formats.archives",
            "formats.binary_loader",
            "formats.coff",
            "formats.import_table",
            "formats.omf16",
            "metadata.binding_history",
            "metadata.bindings",
            "metadata.data",
            "metadata.functions",
            "metadata.storage",
            "naming",
            "native_review",
            "source.binding",
            "source.c_rename",
            "source.discovery",
            "toolchain_detect",
            "utils",
            "workspace.config",
        }
    ),
    "lint": frozenset(
        {
            "c_syntax.conditionals",
            "c_syntax.parser",
            "c_syntax.type_metadata",
            "catalog",
            "cli",
            "compiler.overrides",
            "config",
            "data.layout",
            "data.ownership",
            "formats.binary_loader",
            "init",
            "init_skills",
            "metadata.anchors",
            "metadata.binding_history",
            "metadata.bindings",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "metadata.source_provenance",
            "metadata.source_schema",
            "metadata.storage",
            "source.c_rename",
            "source.discovery",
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
            "compiler.xtensa",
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
            "status_style",
            "telemetry",
            "utils",
            "verify.cache",
            "verify.hash",
            "workspace.config",
            "workspace.status",
        }
    ),
    "metadata": frozenset(
        {
            "c_syntax.conditionals",
            "c_syntax.parser",
            "compiler.toolchain",
            "config",
            "errors",
            "fact_cache",
            "registry",
            "source.c_rename",
            "source.discovery",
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
            "call_progress",
            "catalog.loaders",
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
            "c_syntax.conditionals",
            "c_syntax.operand_rewrite",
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
            "fact_cache",
            "formats.binary_loader",
            "formats.binary_model",
            "formats.coff",
            "formats.pe_headers",
            "function_providers",
            "matcher.parsers",
            "metadata.anchors",
            "metadata.binding_history",
            "metadata.bindings",
            "metadata.coordinated",
            "metadata.data",
            "metadata.document",
            "metadata.functions",
            "metadata.locking",
            "metadata.source_provenance",
            "metadata.storage",
            "status_style",
            "utils",
            "workspace",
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
            "angr_analysis",
            "c_syntax.parser",
            "catalog",
            "cli",
            "compiler.compile",
            "config",
            "data.layout",
            "formats.binary_loader",
            "library.identify",
            "library.match",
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
            "compiler.action_worker",
            "compiler.host",
            "compiler.temp_dirs",
            "compiler.toolchain",
            "compiler.toolchain_data",
            "config",
            "formats.binary_loader",
            "formats.coff",
            "present",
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
            "compiler.host",
            "compiler.context",
            "compiler.delphi_compare",
            "compiler.overrides",
            "compiler.result",
            "compiler.temp_dirs",
            "compiler.toolchain",
            "compiler.xtensa",
            "config",
            "data.layout",
            "data.ownership",
            "data.placement",
            "data.verify",
            "errors",
            "formats.binary_loader",
            "formats.binary_model",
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
            "object_evidence",
            "orphans",
            "present",
            "source.c_rename",
            "source.discovery",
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
        # Same prune as ``detect_cycles``: ``__pycache__`` never holds source.
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for file in files:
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


def _statement_string_load_targets(stmt: ast.stmt, known: set[str]) -> set[str]:
    """String-load targets in *stmt*'s own header expressions.

    Covers every expression the statement itself evaluates before its suites
    (its suites are walked as statements of their own): assignment/RHS,
    return, condition, decorators, defaults, base classes, annotations, and
    ``with`` items. Only calls matter, not literal elements: a
    ``values = [0, 1, …]`` assignment yields no calls however deeply it is
    walked, so containers are descended like any other node and a load
    tucked inside one counts. Lambdas and comprehensions at module scope do
    run their outermost iterable/first iterable once at load, so that part
    counts; the deferred remainder does not.
    """
    exprs: list[ast.AST] = []

    def _add(value: object) -> None:
        if isinstance(value, ast.expr):
            exprs.append(value)
        elif isinstance(value, list):
            exprs.extend(item for item in value if isinstance(item, ast.expr))

    for field in ("value", "test", "iter", "subject", "exc", "cause", "msg"):
        _add(getattr(stmt, field, None))
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        # Decorators run at definition; defaults and bases too. Annotations
        # count as evaluated unless ``from __future__ import annotations``
        # deferred them — the checker treats every header uniformly, so a
        # string load in an annotation is flagged like any other.
        _add(stmt.decorator_list)
        if isinstance(stmt, ast.ClassDef):
            _add(stmt.bases)
            _add(stmt.keywords)
        else:
            args = stmt.args
            _add([*args.defaults, *[d for d in args.kw_defaults if d is not None]])
            params = [
                *args.posonlyargs,
                *args.args,
                *args.kwonlyargs,
                args.vararg,
                args.kwarg,
            ]
            _add([p.annotation for p in params if p is not None and p.annotation is not None])
            _add(stmt.returns)
    if isinstance(stmt, ast.AnnAssign):
        _add(stmt.annotation)
        _add(stmt.value)
    if isinstance(stmt, ast.With | ast.AsyncWith):
        exprs.extend(item.context_expr for item in stmt.items)
    if isinstance(stmt, (ast.For, ast.AsyncFor)):
        _add(stmt.target)
    if isinstance(stmt, ast.ExceptHandler):
        _add(stmt.type)
    # ``match`` subject was added above via ``subject``; case guards/patterns
    # belong to cases (statements in their own right), not this header.
    targets: set[str] = set()
    seen: set[int] = set()
    stack: list[ast.AST] = list(exprs)
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, ast.Lambda):
            # Only defaults evaluate when the lambda is created.
            args = current.args
            stack.extend([*args.defaults, *[d for d in args.kw_defaults if d is not None]])
            continue
        if isinstance(
            current,
            (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp),
        ):
            # Comprehension: only the outermost iterable runs eagerly.
            gens = current.generators
            if gens:
                stack.append(gens[0].iter)
            continue
        if isinstance(current, ast.Call):
            targets |= _string_load_targets(current, known)
        stack.extend(ast.iter_child_nodes(current))
    return targets


def _resolve_known(name: str, known: set[str]) -> str | None:
    """Longest known prefix of *name*, or ``None`` when no prefix is in-tree."""
    rest = name
    while rest:
        if rest in known:
            return rest
        rest = rest.rsplit(".", 1)[0] if "." in rest else ""
    return None


def _rebrew_targets(
    module: str, is_package: bool, node: ast.Import | ast.ImportFrom, known: set[str]
) -> set[str]:
    """The in-tree modules an import statement reaches.

    ``from rebrew import cli`` and ``from . import sibling`` name the package
    but reach the submodule in each alias, so aliases extend the base name
    (``rebrew.cli``, one level deeper) before resolving; a plain attribute
    re-export (``__version__``) has no such known submodule and keeps the
    package itself as the target.
    """
    if isinstance(node, ast.ImportFrom):
        if node.level:
            # `.` names the enclosing package, so a package's own ``__init__`` keeps
            # one more segment than a plain module.
            parts = module.split(".")
            cut = len(parts) - node.level + 1 if is_package else len(parts) - node.level
            base = parts[:cut] + (node.module.split(".") if node.module else [])
            name = ".".join(base)
            if name != "rebrew" and not name.startswith("rebrew."):
                return set()
            targets: set[str] = set()
            for alias in node.names:
                if alias.name == "*":
                    resolved = _resolve_known(name, known)
                    if resolved:
                        targets.add(resolved)
                    continue
                resolved = _resolve_known(".".join([*base, alias.name]), known)
                # ``from . import name`` where ``name`` is an attribute of the
                # package, not a submodule, still reaches the package itself.
                targets.add(resolved or name if name in known else resolved or "")
            return {t for t in targets if t}
        mod = node.module
        if not mod or (mod != "rebrew" and not mod.startswith("rebrew.")):
            return set()
        targets = set()
        for alias in node.names:
            if alias.name == "*":
                resolved = _resolve_known(mod, known)
                if resolved:
                    targets.add(resolved)
                continue
            resolved = _resolve_known(f"{mod}.{alias.name}", known)
            targets.add(resolved or mod if mod in known else resolved or "")
        return {t for t in targets if t}

    targets: set[str] = set()
    for alias in node.names:
        name = alias.name
        if name != "rebrew" and not name.startswith("rebrew."):
            continue
        resolved = _resolve_known(name, known)
        if resolved:
            targets.add(resolved)
    return targets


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


def _is_command_node(node: ast.AST) -> bool:
    """True when *node* defines ``main_entry`` or assigns ``app = ...Typer(...)``."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "main_entry":
        return True
    if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
        func = node.value.func
        if getattr(func, "attr", getattr(func, "id", "")) != "Typer":
            return False
        return any(isinstance(t, ast.Name) and t.id == "app" for t in node.targets) or any(
            isinstance(t, ast.Attribute) and t.attr == "app" for t in node.targets
        )
    return False


#: Library-to-command edges for names the command does not own, one per edge so
#: the debt is visible. Empty; adding one masks a layering violation.
DEFERRED_LIBRARY_COMMAND_EDGES: frozenset[tuple[str, str]] = frozenset()

#: Composition-sink edges that must stay function-level deferred imports: schema
#: renders from the composed umbrella and recommend --apply dispatches through
#: it; at module scope either would cycle through every mounted command.
COMPOSITION_DEFERRED_EDGES: frozenset[tuple[str, str]] = frozenset(
    {
        ("rebrew.recommend", "rebrew.app.main"),
        ("rebrew.schema_cmd", "rebrew.app.main"),
    }
)


#: Command-handler submodules split out of :mod:`rebrew.ops` (a command), treated
#: as commands so libraries cannot import them while the op worker dispatches
#: command modules directly.
COMMAND_DISPATCH_MODULES = frozenset(
    {"rebrew.ops.handlers_analysis", "rebrew.ops.handlers_project"}
)


def _parse(raw: bytes, path: Path) -> ast.Module:
    return ast.parse(raw, filename=str(path))


def check_layering(
    root: str, parse: Callable[[bytes, Path], ast.Module] = _parse
) -> list[Violation]:
    """Return every import-direction violation under *root*.

    *root* is the package directory, e.g. ``"src/rebrew"``. A caller that reads
    the same modules shares its trees through *parse*.
    """
    root = os.path.normpath(root)
    modules = list(_walk_modules(root))
    known = {name for name, _, _ in modules}
    commands = set()
    violations: list[Violation] = []
    library_edges: list[Violation] = []
    for module, path, is_package in modules:
        # ``__main__`` is an entry leaf (module docstring); its wiring is not an edge.
        if module == "__main__" or module.endswith(".__main__"):
            continue
        try:
            raw = path.read_bytes()
            parsed = parse(raw, path)
        except SyntaxError as exc:
            # An unparseable file never reaches the checks below, so it
            # would pass clean while carrying any import. Report it as a
            # violation instead of silently dropping the case.
            violations.append(
                Violation(
                    module, "unparseable module", f"line {exc.lineno or '?'}", exc.lineno or 0
                )
            )
            continue
        has_import_module = b"import_module" in raw
        is_command = module in COMMAND_DISPATCH_MODULES
        check_command = not is_command and (b"main_entry" in raw or b"Typer" in raw)
        is_leaf = module in LEAF_MODULES
        in_composition = module in COMPOSITION_LAYER
        package = _owning_package(module)
        check_externals = package is not None and package in PACKAGE_EXTERNALS
        mod_library_edges: list[Violation] = []

        # Walk once, tracking module and runtime scope separately.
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
                elif ntype in (ast.FunctionDef, ast.AsyncFunctionDef):
                    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    c_run = runtime and node.name != "main_entry"
                    stack.append((node.body, False, c_run))
                elif ntype in (ast.With, ast.AsyncWith):
                    assert isinstance(node, (ast.With, ast.AsyncWith))
                    stack.append((node.body, mod_scope, runtime))
                elif isinstance(node, _BODY_ONLY_STMTS):
                    stack.append((node.body, False, False))
                elif isinstance(node, _BODY_ORELSE_STMTS):
                    # Loops run their bodies at whatever scope encloses them,
                    # as ``If`` above does; dropping scope here hid every
                    # import under a module-level loop from all three rules.
                    if node.orelse:
                        stack.append((node.orelse, mod_scope, runtime))
                    stack.append((node.body, mod_scope, runtime))
                elif isinstance(node, ast.TryStar):
                    if node.finalbody:
                        stack.append((node.finalbody, mod_scope, runtime))
                    for handler in node.handlers:
                        stack.append((handler.body, mod_scope, runtime))
                    if node.orelse:
                        stack.append((node.orelse, mod_scope, runtime))
                    stack.append((node.body, mod_scope, runtime))
                elif isinstance(node, ast.Match):
                    for case in node.cases:
                        stack.append((case.body, mod_scope, runtime))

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
