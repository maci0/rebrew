"""public_surface.py — the public import surface of ``rebrew``, read from the AST.

CONTRIBUTING.md keeps the import surface unfrozen: a removal, move, or
signature change there ships in a minor with a ``**Breaking:**`` entry.
``tests/test_public_surface.py`` checks for moved helpers that previously
went unflagged. It compares two trees without loading optional extras or
running package code.

A name is part of the surface when it is

- a module-level function, class, type alias, or constant whose name does not
  start with ``_``,
- a public method or public class attribute of a public class, or
- an intra-package re-export, in either spelling this tree uses
  (``from .x import y`` and ``from rebrew.x import y``), plus every import in an
  ``__init__.py`` that names a sibling — the accidental public API path, since
  a name the package defines elsewhere is still importable from here.  A
  re-export carries the origin's descriptor, so moving a definition into a
  sibling that keeps importing it changes no import path and reads as no
  change; a third-party or stdlib import is not a re-export, because that name
  is not rebrew's to move.

Descriptors are compared as text, so a changed default, a dropped parameter, a
reordered argument, a new base class, and a changed constant all read as a
change rather than as the same name.  A default written as a module constant
(``max_size: int = NO_MAX_SIZE``) is resolved to that constant's value first:
naming it is not a signature change, while a value that moved is.  Two
value-preserving spellings read as the same name for the same reason: a keyword
argument in a constant's constructor call that repeats the field's own default
(``CliComponent(..., is_group=False)``), and a parameter annotation widened to
admit ``None`` where the default already passed one.  A tuple, list or dict
constant that only appends entries (a command added at the end of its
``DOMAIN_COMPONENTS`` family) keeps every old entry where it was and is a feature.

Run from the repo root::

    python tools/public_surface.py > surface.json
    python tools/public_surface.py --diff v6.94.0        # delta against a tag

The same module reads the dashboard's route table (:func:`dashboard_routes`),
which the note contract below covers the same way: a path the browser's
``get()`` still calls is a break a client sees as a 404.

Also importable for tests::

    from tools.public_surface import diff_surfaces, public_surface
    removed, changed, added = diff_surfaces(public_surface("src/rebrew"), old)
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import TypeGuard, override
lazy import argparse
lazy import copy
lazy import os
lazy import subprocess
lazy import sys
lazy from collections.abc import Iterable, Mapping

PKG_ROOT = Path("src") / "rebrew"

#: Module name of a package's ``__init__.py``, which re-exports in the open.
_INIT = "__init__"

#: A literal is anything ``ast.literal_eval`` can turn into a constant; a
#: computed module-level binding has no stable text to compare.
_Literal = ast.Constant | ast.Tuple | ast.List | ast.Set | ast.Dict | ast.UnaryOp

#: A scalar value a name may be replaced by before the tool stops following it.
#: A composite (a tuple, a list, a dict) is left as spelled: substituting it
#: would put an ``ast.Constant`` where the AST has no such node.
ConstValue = str | int | float | bool | None


def _is_const(value: object) -> TypeGuard[ConstValue]:
    return isinstance(value, (str, int, float, bool, type(None)))


#: How many ``from .x import NAME`` hops a default may travel while the value
#: is resolved.  Past this the name is compared as spelled, which is the same
#: answer the literal path gives for an unresolved import.
_MAX_CONST_HOPS = 4

#: Package the tree was cut from; an absolute import names its sibling.
_PACKAGE = "rebrew"

#: How many modules a re-export may travel before its origin's descriptor is
#: taken as spelled.  Past this the chain is a cycle or longer than any real one.
_MAX_REEXPORT_HOPS = 8

#: Marks a descriptor whose name this module imports rather than defines.  The
#: rest of the entry names the module it comes from, in this tool's module
#: namespace, until :func:`_resolve_reexports` replaces it with that module's
#: own descriptor for the same name.
_REEXPORT = "\0re-export "

#: Returned when a name's value cannot be read out of the AST.
_UNRESOLVED = object()


# --- argument and descriptor rendering -----------------------------------


def _render_annotation(arg: ast.arg) -> str:
    """Render the declared type, using a Typer marker for option or argument calls."""
    ann = arg.annotation
    if isinstance(ann, ast.Call) and _called_name(ann.func).rsplit(".", 1)[-1] in {
        "Option",
        "Argument",
    }:
        return f"{arg.arg}: Typer"
    return f"{arg.arg}: {_render_expr(ann)}" if ann else arg.arg


def _called_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _render_arg(arg: ast.arg, default: ast.expr | None = None) -> str:
    text = _render_annotation(arg)
    if default is None:
        return f"!{text}"
    typer_call = _as_typer_call(default)
    if typer_call is None:
        return f"{text}={_render_expr(default)}"
    # Retain positional literals such as defaults and flag names. Help text
    # lives in a keyword argument and stays out of the signature descriptor.
    literals = [a for a in typer_call.args if isinstance(a, ast.Constant)]
    required = (
        bool(literals) and isinstance(literals[0], ast.Constant) and (literals[0].value is Ellipsis)
    )
    rendered = ", ".join(repr(a.value) for a in literals)
    return f"{'!' if required else ''}{text}=typer({rendered})"


def _as_typer_call(node: ast.expr) -> ast.Call | None:
    if isinstance(node, ast.Call) and _called_name(node.func).rsplit(".", 1)[-1] in {
        "Option",
        "Argument",
    }:
        return node
    return None


def _render_expr(node: ast.expr | None) -> str:
    if node is None:
        return ""
    if isinstance(node, _Literal):
        try:
            return repr(ast.literal_eval(node))
        except ValueError, TypeError, SyntaxError, MemoryError, RecursionError:
            return ast.unparse(node)
    return ast.unparse(node)


def _render_positional(args: list[ast.arg], defaults: list[ast.expr]) -> list[str]:
    """Defaults bind to the trailing arguments, so pad from the end."""
    pad = len(args) - len(defaults)
    return [_render_arg(a) for a in args[:pad]] + [
        _render_arg(a, d) for a, d in zip(args[pad:], defaults, strict=True)
    ]


def _render_args(args: ast.arguments) -> list[str]:
    parts = _render_positional(list(args.posonlyargs), [])
    parts += _render_positional(list(args.args), list(args.defaults))
    if args.posonlyargs:
        parts.append("/")
    if args.vararg:
        parts.append(f"*{_render_arg(args.vararg)}")
    parts += [_render_arg(a, d) for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=True)]
    if args.kwarg:
        parts.append(f"**{_render_arg(args.kwarg)}")
    return parts


def _render_returns(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    if node.returns is None:
        return ""
    return f"-> {_render_expr(node.returns)}"


# --- constant resolution --------------------------------------------------


def _import_target(node: ast.ImportFrom, module: str) -> str:
    """The package-relative module ``node`` imports *from*, empty for the package."""
    if not node.level:
        name = node.module or ""
        return name[len(_PACKAGE) + 1 :] if name.startswith(f"{_PACKAGE}.") else name
    parts = module.split(".")
    base = ".".join(parts[: len(parts) - node.level])
    if not node.module:
        return base
    return f"{base}.{node.module}" if base else node.module


def _resolve_value(
    name: str,
    module: str,
    defined: Mapping[str, Mapping[str, ast.expr]],
    imported: Mapping[str, Mapping[str, str]],
    hops: int,
    seen: frozenset[tuple[str, str]],
) -> object:
    """The value ``module``'s ``name`` binds, or ``_UNRESOLVED``.

    A module constant is a default written under its own name, so both trees
    carry the same value even where only the spelling moved.  Follow the
    import to the module that defines it; a computed binding, a third-party
    import, or a cycle gives up and leaves the name to be compared as spelled.
    """
    node = defined.get(module, {}).get(name)
    if node is not None:
        try:
            value = ast.literal_eval(node)
        except ValueError, TypeError, SyntaxError, MemoryError, RecursionError:
            return _UNRESOLVED
        return value if _is_const(value) else _UNRESOLVED
    origin = imported.get(module, {}).get(name) if hops else None
    if origin is None or (origin, name) in seen:
        return _UNRESOLVED
    return _resolve_value(name, origin, defined, imported, hops - 1, seen | {(origin, name)})


def _constant_values(trees: Mapping[str, ast.Module]) -> dict[str, dict[str, ConstValue]]:
    """Per module, the constants a signature may name, resolved to their values."""
    defined = {module: _literal_bindings(tree.body) for module, tree in trees.items()}
    imported = {
        module: {
            alias.asname or alias.name: _import_target(node, module)
            for node in tree.body
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
            if alias.name != "*"
        }
        for module, tree in trees.items()
    }
    values: dict[str, dict[str, ConstValue]] = {}
    for module in trees:
        resolved: dict[str, ConstValue] = {}
        for name in set(defined[module]) | set(imported[module]):
            value = _resolve_value(name, module, defined, imported, _MAX_CONST_HOPS, frozenset())
            if value is not _UNRESOLVED and _is_const(value):
                resolved[name] = value
        values[module] = resolved
    return values


class _SubstituteConstants(ast.NodeTransformer):
    """Replace a resolvable constant name with the value it binds.

    A Typer option hides its default in a call, so the replacement has to cover
    the whole signature expression, not only a bare name. Function and method
    bodies are not part of a surface descriptor, so they are not walked: a
    longer body must not add name visits.
    """

    def __init__(self, values: Mapping[str, ConstValue]) -> None:
        self._values = values

    def _visit_signature(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> ast.FunctionDef | ast.AsyncFunctionDef:
        args = self.visit(node.args)
        if not isinstance(args, ast.arguments):
            raise TypeError("signature substitution must keep the arguments")
        node.args = args
        if node.returns is not None:
            returns = self.visit(node.returns)
            if not isinstance(returns, ast.expr):
                raise TypeError("return substitution must keep the expression")
            node.returns = returns
        return node

    @override
    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.FunctionDef:
        visited = self._visit_signature(node)
        if not isinstance(visited, ast.FunctionDef):
            raise TypeError("signature substitution must keep the function")
        return visited

    @override
    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AsyncFunctionDef:
        visited = self._visit_signature(node)
        if not isinstance(visited, ast.AsyncFunctionDef):
            raise TypeError("signature substitution must keep the function")
        return visited

    @override
    def visit_ClassDef(self, node: ast.ClassDef) -> ast.ClassDef:
        bases: list[ast.expr] = []
        for base in node.bases:
            visited_base = self.visit(base)
            if not isinstance(visited_base, ast.expr):
                raise TypeError("base substitution must keep the expression")
            bases.append(visited_base)
        node.bases = bases
        body: list[ast.stmt] = []
        for stmt in node.body:
            if not isinstance(
                stmt,
                (ast.FunctionDef, ast.AsyncFunctionDef, ast.Assign, ast.AnnAssign, ast.ClassDef),
            ):
                body.append(stmt)
                continue
            visited_stmt = self.visit(stmt)
            if not isinstance(visited_stmt, ast.stmt):
                raise TypeError("statement substitution must keep the statement")
            body.append(visited_stmt)
        node.body = body
        return node

    @override
    def visit_Assign(self, node: ast.Assign) -> ast.Assign:
        # A binding target is a name, not the value it takes: substituting it
        # would rewrite the module's own constant declarations.
        return ast.copy_location(ast.Assign(node.targets, self.visit(node.value)), node)

    @override
    def visit_AnnAssign(self, node: ast.AnnAssign) -> ast.AnnAssign:
        return ast.copy_location(
            ast.AnnAssign(
                node.target,
                self.visit(node.annotation),
                self.visit(node.value) if node.value is not None else None,
                node.simple,
            ),
            node,
        )

    @override
    def visit_Name(self, node: ast.Name) -> ast.expr:
        if node.id not in self._values:
            return node
        return ast.copy_location(ast.Constant(self._values[node.id]), node)


# --- class field defaults -------------------------------------------------

#: Declared default of each public class field, by bare class name.  A class
#: defined under one name in two modules is left out: a caller written against
#: the other one would get the wrong defaults, and the name alone cannot say
#: which was meant.
FieldDefaults = dict[str, dict[str, str]]


def _class_field_defaults(trees: Mapping[str, ast.Module]) -> FieldDefaults:
    out: dict[str, dict[str, str]] = {}
    duplicated: set[str] = set()
    for tree in trees.values():
        for node in tree.body:
            if not isinstance(node, ast.ClassDef) or not _public(node.name):
                continue
            if node.name in out:
                duplicated.add(node.name)
            out.setdefault(node.name, {}).update(
                {
                    field: _render_expr(value)
                    for field, value in _literal_bindings(node.body).items()
                }
            )
    for name in duplicated:
        del out[name]
    return out


class _DropRedundantKeywords(ast.NodeTransformer):
    """Drop a keyword that repeats the field's own default.

    A constant spelled as constructor calls is compared as text, so removing a
    redundant ``is_group=False`` would read as a changed value.  Only a keyword
    whose value already equals the declared default is dropped; a keyword that
    carries a different value is what a consumer sees and stays.
    """

    def __init__(self, defaults: FieldDefaults) -> None:
        self._defaults = defaults

    @override
    def visit_Call(self, node: ast.Call) -> ast.expr:
        call = self.generic_visit(node)
        assert isinstance(call, ast.Call)
        if not isinstance(node.func, ast.Name):
            return call
        fields = self._defaults.get(node.func.id)
        if fields is None:
            return call
        call.keywords = [
            kw
            for kw in call.keywords
            if kw.arg is None or fields.get(kw.arg) != _render_expr(kw.value)
        ]
        return call


# --- module surface -------------------------------------------------------


def _public(name: str) -> bool:
    return not name.startswith("_")


def _function_descriptor(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
    kind = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    return (f"{kind} {node.name}", *_render_args(node.args), _render_returns(node))


def _class_descriptor(node: ast.ClassDef) -> tuple[str, ...]:
    return (f"class {node.name}", *(ast.unparse(b) for b in node.bases))


def _type_alias_descriptor(node: ast.TypeAlias) -> tuple[str, ...]:
    """``type X = Y`` — a public name consumers annotate/import by, like a class."""
    name = node.name.id if isinstance(node.name, ast.Name) else ast.unparse(node.name)
    return (f"type {name}", _render_expr(node.value))


def _body_functions(body: Iterable[ast.stmt]) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [
        n
        for n in body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and _public(n.name)
    ]


def _literal_bindings(body: Iterable[ast.stmt]) -> dict[str, ast.expr]:
    """Every name this body binds to a literal, private ones included."""
    out: dict[str, ast.expr] = {}
    for node in body:
        targets: list[ast.expr]
        if isinstance(node, ast.Assign) and isinstance(node.value, _Literal):
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.value, _Literal):
            targets = [node.target]
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                out[target.id] = node.value
    return out


def _literal_constants(
    body: Iterable[ast.stmt], defaults: FieldDefaults
) -> dict[str, tuple[str, ...]]:
    out: dict[str, tuple[str, ...]] = {}
    for name, value in _literal_bindings(body).items():
        if not _public(name):
            continue
        node = ast.fix_missing_locations(
            _DropRedundantKeywords(defaults).visit(copy.deepcopy(value))
        )
        out[name] = (_render_expr(node),)
    return out


def _module_names(
    tree: ast.Module, module: str, defaults: FieldDefaults
) -> dict[str, tuple[str, ...]]:
    """Every public name this module binds at module level, with its descriptor."""
    out: dict[str, tuple[str, ...]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _public(node.name):
            out[node.name] = _function_descriptor(node)
        elif (
            isinstance(node, ast.TypeAlias)
            and isinstance(node.name, ast.Name)
            and _public(node.name.id)
        ):
            out[node.name.id] = _type_alias_descriptor(node)
        elif isinstance(node, ast.ClassDef) and _public(node.name):
            out[node.name] = _class_descriptor(node)
            for member in _body_functions(node.body):
                out[f"{node.name}.{member.name}"] = _function_descriptor(member)
            for name, value in _literal_constants(node.body, defaults).items():
                out[f"{node.name}.{name}"] = value
        elif (
            isinstance(node, ast.ImportFrom)
            and (origin := _re_export_target(node, module)) is not None
        ):
            for alias in node.names:
                if _public(alias.asname or alias.name):
                    out[alias.asname or alias.name] = (_REEXPORT + origin,)
    out.update(_literal_constants(tree.body, defaults))
    return out


def _re_export_target(node: ast.ImportFrom, module: str) -> str | None:
    """The package module *node* re-exports from, or ``None`` for an outside import.

    A relative ``from .utils import x`` is always one, and so is the absolute
    ``from rebrew.utils import x`` this tree writes everywhere.  An absolute
    import of a stdlib or third-party module is not: the name is not rebrew's
    to move or reshape, and a third-party signature is not this tool's to
    render.  A package ``__init__`` keeps re-exporting whatever it imports
    from a sibling, which is how the root exposes a submodule's names; an
    external import there (``typing.Any`` in ``todo/__init__.py``) is no more
    rebrew's than it is anywhere else, and dropping it read as a removal.
    """
    name = node.module or ""
    if not node.level and not (name == _PACKAGE or name.startswith(f"{_PACKAGE}.")):
        return None
    # ``from . import submodule`` names no module of its own; the bound name is
    # a submodule, which no surface describes, so the placeholder is left to
    # compare as spelled.
    return _import_target(node, module)


def _resolve_reexports(surface: dict[str, dict[str, tuple[str, ...]]]) -> None:
    """Give every re-export the shape of what it re-exports, in place.

    A name a module imports from a sibling is importable from that module
    either way, so the import path did not change when the definition moved
    into the sibling: ``from rebrew.cli import untrusted_text`` broke on
    nothing when the function itself moved to ``rebrew.utils`` and ``cli``
    kept importing it.  Scoring the alias as a removal made a working import
    read as a break, which is the one thing this tool must not do.  A chain
    resolves hop by hop; one that never lands on a definition (a cycle, or a
    name a sibling re-exports in turn) keeps the placeholder, which compares as
    the same spelled path in both trees.
    """
    for _ in range(_MAX_REEXPORT_HOPS):
        resolved = 0
        for names in surface.values():
            for name, descriptor in list(names.items()):
                if not descriptor[0].startswith(_REEXPORT):
                    continue
                origin_mod = surface.get(descriptor[0][len(_REEXPORT) :], {})
                origin = origin_mod.get(name)
                if origin is None or origin[0].startswith(_REEXPORT):
                    continue
                names[name] = origin
                if origin[0].startswith("class "):
                    prefix = f"{name}."
                    for member, member_desc in origin_mod.items():
                        if member.startswith(prefix) and member not in names:
                            names[member] = member_desc
                resolved += 1
        if not resolved:
            return


def _module_name(path: Path, root: Path) -> str:
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    if rel.startswith("../"):
        raise ValueError(f"{path} is not under {root}")
    parts = rel[: -len(".py")].split("/")
    if parts[-1] == _INIT:
        parts.pop()
    return ".".join(parts)


def _surface_from_tree(
    tree: ast.Module,
    module: str,
    constants: Mapping[str, ConstValue],
    defaults: FieldDefaults,
) -> dict[str, tuple[str, ...]]:
    """Score one already-parsed module.

    Constant substitution reuses that tree. A second parse would repeat the
    same bytes for every module on every surface read.
    """
    scored = tree
    if constants:
        rewritten = _SubstituteConstants(constants).visit(tree)
        if not isinstance(rewritten, ast.Module):
            raise TypeError("constant substitution must keep the module")
        scored = rewritten
    return _module_names(scored, module, defaults)


def _parse_surface_module(body: str, path: Path) -> ast.Module:
    """Parse *body* and clear function bodies, keeping signatures and class fields."""
    tree = ast.parse(body, filename=str(path))
    pending = list(tree.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            node.body.clear()
        elif isinstance(node, ast.ClassDef):
            pending.extend(node.body)
    return tree


def public_surface(
    root: Path = PKG_ROOT, source: Mapping[Path, str] | None = None
) -> dict[str, dict[str, tuple[str, ...]]]:
    """Map ``rebrew.module`` to the public names it binds and their descriptors.

    ``source`` supplies the text per absolute path instead of reading the tree,
    so the same routine scores a tagged tree. Each module is parsed once.
    """
    paths: list[Path] = []
    if source is not None:
        paths = sorted(p for p in source if p.suffix == ".py")
    else:
        paths = sorted(root.rglob("*.py"))
    # Every module is parsed before any is scored: a default may name a
    # constant another module defines, and the value is what has to match.
    entries: list[tuple[str, Path, str]] = []
    for path in paths:
        body = source[path] if source is not None else path.read_text(encoding="utf-8")
        entries.append((_module_name(path, root), path, body))
    if len({module for module, _path, _body in entries}) != len(entries):
        raise ValueError("two paths resolved to one module name")
    trees = {module: _parse_surface_module(body, path) for module, path, body in entries}
    constants = _constant_values(trees)
    defaults = _class_field_defaults(trees)
    surface = {
        module: _surface_from_tree(
            trees[module],
            module,
            constants.get(module, {}),
            defaults,
        )
        for module, path, _body in entries
    }
    # Last, because a re-export can only borrow the origin's shape once every
    # module has been scored.
    _resolve_reexports(surface)
    return surface


# --- comparing two trees --------------------------------------------------

#: A surface delta, per module: what a consumer can no longer do, what changed
#: shape, and what is new.
Removed = dict[str, dict[str, tuple[str, ...]]]
Changed = dict[str, dict[str, tuple[tuple[str, ...], tuple[str, ...]]]]
Added = dict[str, dict[str, tuple[str, ...]]]

#: Suffix a parameter annotation gains when it is widened to admit ``None``.
_OPTIONAL = " | None"


def _appends_only_optional(before: tuple[str, ...], after: tuple[str, ...]) -> bool:
    """True when ``after`` only adds parameters, each carrying a default.

    Compare parameter descriptors by membership so Typer flags can move or
    appear mid-list. This heuristic does not check positional call compatibility.
    With existing **kwargs, require the entire parameter list to match.
    """
    if before[0] != after[0] or before[-1] != after[-1]:
        return False
    old_params = list(before[1:-1])
    new_params = list(after[1:-1])
    if any(p.startswith("**") for p in old_params):
        return old_params == new_params
    rest = list(new_params)
    for param in old_params:
        if param not in rest:
            return False
        rest.remove(param)
    return all(not p.startswith("!") and "=" in p for p in rest)


def _unwiden(param: str) -> str:
    """Drop a ``| None`` the parameter annotation gained."""
    head, sep, default = param.partition("=")
    return head[: -len(_OPTIONAL)] + sep + default if head.endswith(_OPTIONAL) else param


def _widened_only_optional(before: tuple[str, ...], after: tuple[str, ...]) -> bool:
    """True when the only difference is a parameter annotation admitting ``None``.

    ``va: str = typer.Option(None, ...)`` already hands the callback ``None``
    when the flag is absent, so declaring it ``str | None`` corrects the
    annotation without changing what any caller passes.  The return type is
    compared as spelled: a widened return hands a caller a value it did not get
    before, and stays a break.
    """
    if before[0] != after[0] or before[-1] != after[-1]:
        return False
    return [_unwiden(p) for p in before[1:-1]] == [_unwiden(p) for p in after[1:-1]]


def _appended_only(before: ast.expr, after: ast.expr) -> bool:
    """True when ``after`` keeps ``before`` and only appends entries.

    A registry grows this way (a command appended to its family's tuple): every
    old entry is still there at its old index, or under its old key, so nothing
    that read the old value breaks.  A dropped, edited or reordered entry does.
    """
    if (
        isinstance(before, (ast.Tuple, ast.List))
        and isinstance(after, type(before))
        and type(before) is type(after)
    ):
        old = [ast.dump(e) for e in before.elts]
        return [ast.dump(e) for e in after.elts[: len(old)]] == old
    if isinstance(before, ast.Dict) and isinstance(after, ast.Dict):
        new = {
            ast.dump(k): v for k, v in zip(after.keys, after.values, strict=True) if k is not None
        }
        for key, value in zip(before.keys, before.values, strict=True):
            if key is None or ast.dump(key) not in new:
                return False
            grown = new[ast.dump(key)]
            if ast.dump(value) != ast.dump(grown) and not _appended_only(value, grown):
                return False
        return True
    return False


def _constant_appended_only(before: tuple[str, ...], after: tuple[str, ...]) -> bool:
    """True when both descriptors are constant values and ``after`` only appended entries."""
    if len(before) != 1 or len(after) != 1:
        return False
    try:
        old = ast.parse(before[0], mode="eval").body
        new = ast.parse(after[0], mode="eval").body
    except SyntaxError:
        return False
    return _appended_only(old, new)


def _is_breaking(before: tuple[str, ...], after: tuple[str, ...]) -> bool:
    if before == after:
        return False
    if before[0].startswith("def ") and after[0].startswith("def "):
        return not (_appends_only_optional(before, after) or _widened_only_optional(before, after))
    return not _constant_appended_only(before, after)


def diff_surfaces(
    old: Mapping[str, Mapping[str, tuple[str, ...]]],
    new: Mapping[str, Mapping[str, tuple[str, ...]]],
) -> tuple[Removed, Changed, Added]:
    """Classify a surface delta as removed, changed, or added names.

    A removed entry, or one whose shape no longer accepts the old call, breaks
    ``from rebrew.x import name``; an added entry, or a signature that only grew
    optional parameters, is a feature.  A name that moved is a removal plus an
    addition, which is the shape of a moved helper.
    """
    removed: Removed = {}
    changed: Changed = {}
    added: Added = {}
    for module in sorted(set(old) | set(new)):
        before = old.get(module, {})
        after = new.get(module, {})
        gone = {k: v for k, v in before.items() if k not in after}
        live = {
            k: (before[k], after[k])
            for k in set(before) & set(after)
            if _is_breaking(before[k], after[k])
        }
        fresh = {k: v for k, v in after.items() if k not in before}
        if gone:
            removed[module] = gone
        if live:
            changed[module] = live
        if fresh:
            added[module] = fresh
    return removed, changed, added


def _git(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _parse_cat_file_batch(names: list[str], payload: bytes) -> dict[str, str]:
    """Split one ``git cat-file --batch`` payload into path to text.

    Objects are in *names* order. A ``missing`` line has no body. Anything
    the batch cannot account for raises, so a short read cannot look like a
    package that deleted those modules.
    """
    found: dict[str, str] = {}
    pos = 0
    limit = len(payload)
    for name in names:
        if pos >= limit:
            raise RuntimeError("git cat-file --batch ended early")
        end = payload.find(b"\n", pos)
        if end < 0:
            raise RuntimeError("git cat-file --batch header was truncated")
        header = payload[pos:end]
        pos = end + 1
        if header.endswith(b" missing"):
            continue
        parts = header.split()
        if len(parts) != 3:
            raise RuntimeError("git cat-file --batch header was not a blob")
        try:
            size = int(parts[2])
        except ValueError as exc:
            raise RuntimeError("git cat-file --batch size was not an integer") from exc
        if size < 0 or pos + size > limit:
            raise RuntimeError("git cat-file --batch blob overruns the output")
        body = payload[pos : pos + size]
        pos += size
        if pos >= limit or payload[pos : pos + 1] != b"\n":
            raise RuntimeError("git cat-file --batch blob was not newline-terminated")
        pos += 1
        if parts[1] == b"blob":
            found[name] = body.decode("utf-8", errors="replace")
    if pos != limit:
        raise RuntimeError("git cat-file --batch output continued past the request")
    return found


def _blobs_at_ref(ref: str, names: list[str], cwd: Path) -> dict[str, str]:
    """Read *names* at *ref* in one ``git cat-file --batch`` process."""
    if not names:
        return {}
    proc = subprocess.run(
        ["git", "cat-file", "--batch"],
        cwd=cwd,
        input="".join(f"{ref}:{name}\n" for name in names).encode(),
        check=False,
        capture_output=True,
    )
    if proc.returncode != 0 or proc.stdout is None:
        detail = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git cat-file --batch failed for {ref}: {detail}")
    return _parse_cat_file_batch(names, proc.stdout)


# --- dashboard routes -----------------------------------------------------

#: Module holding the dashboard's route table, read for the paths it serves.
DASHBOARD_MODULE = Path("src") / "rebrew" / "coverage" / "dashboard.py"
_LEGACY_DASHBOARD_MODULE = Path("src") / "rebrew" / "dashboard.py"

#: Name of the module-level set of every path ``Dashboard.handle`` serves.
_KNOWN_ROUTES = "_KNOWN_ROUTES"

#: How many resolution passes a table written as a union of other sets gets.
_MAX_SET_HOPS = 8

#: Stands in for a module that binds no route table, so the resolver has an
#: expression to read that no set literal can.
_NO_BINDING = ast.Constant(value=None)


def _string_set(node: ast.expr, values: Mapping[str, object]) -> frozenset[str] | None:
    """A set of string literals spelled in this module, or ``None``.

    A route table is a literal set, sometimes wrapped in ``frozenset()`` and
    sometimes the union of two, and its members are literals or names bound to
    a literal.  Anything computed has no stable text to compare, so it reads as
    unreadable rather than as an empty table, which would score every route as
    removed.
    """
    if isinstance(node, ast.Name):
        bound = values.get(node.id)
        return bound if isinstance(bound, frozenset) else None
    if isinstance(node, ast.Call) and _called_name(node.func) in {"frozenset", "set"}:
        if len(node.args) != 1 or node.keywords:
            return None
        node = node.args[0]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = _string_set(node.left, values)
        right = _string_set(node.right, values)
        return None if left is None or right is None else left | right
    if not isinstance(node, (ast.Set, ast.List, ast.Tuple)):
        return None
    members: list[str] = []
    for element in node.elts:
        if isinstance(element, ast.Constant) and isinstance(element.value, str):
            members.append(element.value)
        elif isinstance(element, ast.Name) and isinstance(values.get(element.id), str):
            members.append(str(values[element.id]))
        else:
            return None
    return frozenset(members)


def _module_bindings(tree: ast.Module) -> dict[str, ast.expr]:
    """Every module-level name bound to an expression, annotations included."""
    out: dict[str, ast.expr] = {}
    for node in tree.body:
        targets: list[ast.expr]
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name) and node.value is not None:
                out[target.id] = node.value
    return out


def dashboard_routes(source: str) -> frozenset[str] | None:
    """The paths the dashboard serves, read from the module's route table.

    ``None`` when the table is not spelled as literals, which is the one
    outcome the caller must not score: a table it cannot read is not a table
    with no routes.
    """
    bindings = _module_bindings(ast.parse(source))
    values: dict[str, object] = {}
    for _ in range(_MAX_SET_HOPS):
        if _string_set(bindings.get(_KNOWN_ROUTES, _NO_BINDING), values) is not None:
            break
        for name, node in bindings.items():
            if name in values:
                continue
            constant = _string_set(node, values)
            if constant is not None:
                values[name] = constant
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                values[name] = node.value
    return _string_set(bindings.get(_KNOWN_ROUTES, _NO_BINDING), values)


def routes_at_ref(ref: str, cwd: Path = Path(".")) -> frozenset[str] | None:
    """The dashboard routes as of *ref*, or ``None`` outside a checkout."""
    for candidate in (DASHBOARD_MODULE, _LEGACY_DASHBOARD_MODULE):
        blob = _git("show", f"{ref}:{candidate}", cwd=cwd)
        if blob.returncode == 0:
            return dashboard_routes(blob.stdout)
    return None


def surface_at_ref(
    ref: str, root: Path = PKG_ROOT, cwd: Path = Path(".")
) -> dict[str, dict[str, tuple[str, ...]]] | None:
    """The surface of ``root`` as of ``ref``, or ``None`` outside a checkout.

    The tree listing is one ``git ls-tree``. Every Python blob is then one
    ``git cat-file --batch``, not one ``git show`` per file.
    """
    listing = _git("ls-tree", "-r", "--name-only", ref, "--", str(root), cwd=cwd)
    if listing.returncode != 0:
        return None
    names = [line.strip() for line in listing.stdout.splitlines() if line.strip().endswith(".py")]
    blobs = _blobs_at_ref(ref, names, cwd)
    source = {Path(name).resolve(): text for name, text in blobs.items()}
    return public_surface(root, source=source)


# --- CLI ------------------------------------------------------------------


def _render(descriptor: tuple[str, ...]) -> str:
    if descriptor[0].startswith(_REEXPORT):
        return f"re-export from {descriptor[0][len(_REEXPORT) :]}"
    head, params, _, ret = descriptor[0], descriptor[1:-1], descriptor[-2:-1], descriptor[-1]
    return f"{head}({', '.join(params)}) {ret}".strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=PKG_ROOT, help="package root")
    parser.add_argument("--diff", metavar="REF", help="print the surface delta against a git ref")
    args = parser.parse_args(argv)

    current = public_surface(args.root)
    if args.diff is None:
        for module in sorted(current):
            for name, descriptor in sorted(current[module].items()):
                print(f"{module}.{name}\t{_render(descriptor)}")
        return 0

    old = surface_at_ref(args.diff, args.root)
    if old is None:
        print(f"cannot read {args.diff}: not a git checkout", file=sys.stderr)
        return 1
    removed, changed, added = diff_surfaces(old, current)
    for module, gone in sorted(removed.items()):
        for name, descriptor in sorted(gone.items()):
            print(f"removed  {module}.{name}  ({_render(descriptor)})")
    for module, reshaped in sorted(changed.items()):
        for name, (before, after) in sorted(reshaped.items()):
            print(f"changed  {module}.{name}\n  - {_render(before)}\n  + {_render(after)}")
    for module, fresh in sorted(added.items()):
        for name in sorted(fresh):
            print(f"added    {module}.{name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
