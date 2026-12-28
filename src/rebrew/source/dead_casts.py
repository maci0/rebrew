"""Review C casts under each configured Clang translation context."""

from __future__ import annotations

from dataclasses import dataclass
lazy import hashlib
lazy import itertools
lazy import json
lazy import shutil
lazy import subprocess
lazy import tempfile
lazy from bisect import bisect_left
lazy from contextlib import nullcontext
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_MISMATCH,
    EXPECTED_DIGEST_HELP,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.compiler.compile import effective_compile_flags
lazy from rebrew.compiler.image_headers import ImageHeaders
lazy from rebrew.compiler.overrides import resolve_compile_overrides_cached
lazy from rebrew.config import ProjectConfig, load_config, target_module
lazy from rebrew.metadata.bindings import function_rows_for_file
lazy from rebrew.metadata.functions import load_metadata
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.source.rewrite_gate import (
    apply_verified_rewrite,
    reviewed_link_check,
    rewrite_diff,
)
lazy from rebrew.source.selection import collect_target_sources
lazy from rebrew.utils import (
    argv_operand,
    atomic_write_bytes,
    counted,
    detect_source_encoding,
    file_bytes_equal,
    format_name,
    is_safe_c_ident,
    parse_c_integer_literal,
    rel_display_path,
    resolved_path,
    run_process_group,
    untrusted_ident,
)
lazy from rebrew.workspace import read_config, targets_table

app = typer.Typer(
    help="Review redundant C casts across configured targets.",
    rich_markup_mode="rich",
    epilog="[bold]Examples:[/bold]\n\n  rebrew source drop-dead-casts src/unit.c --dry-run --json",
)


@dataclass(frozen=True, slots=True)
class _Edit:
    """A reviewed source span and its replacement or removable prefix."""

    start: int
    end: int
    operand: int
    removable: bool
    replacement: bytes | None = None
    reason: str = "redundant cast"
    function: str = ""


@dataclass(frozen=True, order=True, slots=True)
class _Copy:
    declaration: int
    use: int
    name: str
    original: str


@dataclass(frozen=True, slots=True)
class _Plan:
    original: bytes
    candidate: bytes
    edits: list[_Edit]
    contexts: list[tuple[str, ...]]
    required: set[tuple[Path, str, str]]
    copies: set[_Copy]


def _type(node: dict[str, Any]) -> str:
    declared = node.get("type", {})
    return str(declared.get("desugaredQualType") or declared.get("qualType") or "")


def _removable(node: dict[str, Any], child: dict[str, Any]) -> bool:
    source, target = _type(child), _type(node)
    if not source or not target or target == "void" or "(" in source or "(" in target:
        return False
    kind = node.get("castKind")
    if kind == "NoOp":
        return source == target and "float" not in source and "double" not in source
    if kind in {
        "IntegralCast",
        "IntegralToBoolean",
        "FloatingCast",
        "FloatingToIntegral",
        "IntegralToFloating",
    }:
        return "*" not in source and "*" not in target
    return (
        kind == "BitCast"
        and source.endswith(" *")
        and target.endswith(" *")
        and "void *" in {source, target}
        and source.count("*") == target.count("*") == 1
    )


def _operand(node: dict[str, Any]) -> dict[str, Any]:
    """Unwrap parentheses and same-type casts."""
    while len(children := node.get("inner", [])) == 1 and (
        node.get("kind") == "ParenExpr"
        or (
            node.get("kind") == "CStyleCastExpr"
            and node.get("castKind") == "NoOp"
            and _type(node) == _type(children[0])
        )
    ):
        node = children[0]
    return node


def _plain_value(node: dict[str, Any]) -> dict[str, Any] | None:
    refs: list[dict[str, Any]] = node.get("inner", [])
    if (
        node.get("kind") == "ImplicitCastExpr"
        and node.get("castKind") == "LValueToRValue"
        and len(refs) == 1
    ):
        ref = _operand(refs[0])
        if ref.get("kind") == "DeclRefExpr":
            return ref
    return None


def _indexed_operands(node: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    children = node.get("inner", [])
    if node.get("kind") == "UnaryOperator" and node.get("opcode") == "*" and len(children) == 1:
        addition = _operand(children[0])
        if addition.get("kind") != "BinaryOperator" or addition.get("opcode") != "+":
            return None
        children = addition.get("inner", [])
    elif node.get("kind") != "ArraySubscriptExpr":
        return None
    if len(children) != 2:
        return None
    base, index = children
    if (
        not _type(base).endswith(" *")
        or _plain_value(base) is None
        or (index.get("kind") != "IntegerLiteral" and _plain_value(index) is None)
    ):
        return None
    return base, index


def _inverse_operand(node: dict[str, Any]) -> dict[str, Any] | None:
    """Recognize a typed address/dereference pair on a plain identifier."""
    children: list[dict[str, Any]] = node.get("inner", [])
    if node.get("kind") != "UnaryOperator" or len(children) != 1:
        return None
    inner = _operand(children[0])
    if inner.get("kind") != "UnaryOperator" or (node.get("opcode"), inner.get("opcode")) not in {
        ("*", "&"),
        ("&", "*"),
    }:
        return None
    children = inner.get("inner", [])
    if len(children) != 1:
        return None
    operand = _operand(children[0])
    if (
        _type(node) != _type(operand)
        or node.get("valueCategory") != operand.get("valueCategory")
        or "volatile" in _type(operand)
    ):
        return None
    if operand.get("kind") == "DeclRefExpr":
        return operand
    if _plain_value(operand) is not None:
        return operand
    return None


def _equality(node: dict[str, Any]) -> tuple[str, list[dict[str, Any]]] | None:
    """Identify plain scalar equality comparisons and their negations."""
    invert = node.get("kind") == "UnaryOperator" and node.get("opcode") == "!"
    if invert:
        operands = node.get("inner", [])
        if len(operands) != 1:
            return None
        node = _operand(operands[0])
    operator = node.get("opcode")
    children: list[dict[str, Any]] = node.get("inner", [])
    if node.get("kind") != "BinaryOperator" or operator not in ("==", "!=") or len(children) != 2:
        return None
    for child in children:
        if child.get("kind") == "IntegerLiteral" or (
            child.get("kind") == "DeclRefExpr"
            and child.get("referencedDecl", {}).get("kind") == "EnumConstantDecl"
        ):
            continue
        ref = _plain_value(child)
        if ref is None or any(word in _type(ref) for word in ("float", "double", "volatile")):
            return None
    return ("!=" if operator == "==" else "==") if invert else operator, children


def _find_edits(
    ast: dict[str, Any],
    path: Path,
    raw: bytes,
    *,
    simplify: bool = False,
    names: dict[int, bytes] | None = None,
    array_bounds: bool = False,
    copies: bool = False,
) -> tuple[dict[tuple[int, int], _Edit], set[str], set[_Copy]]:
    current_file = ""
    path_str = str(path)
    casts: dict[tuple[int, int], _Edit] = {}
    tokens: dict[int, tuple[int, int]] = {}
    functions: set[str] = set()

    def offset(location: dict[str, Any]) -> int | None:
        nonlocal current_file
        if "spellingLoc" in location or "expansionLoc" in location:
            for key in ("spellingLoc", "expansionLoc"):
                sub = location.get(key)
                if sub is not None:
                    offset(sub)
            return None
        file_val = location.get("file")
        if file_val is not None:
            current_file = file_val
        if current_file == path_str and "includedFrom" not in location:
            return location.get("offset")
        return None

    def walk(
        node: dict[str, Any], function: str = "", parent_kind: str = ""
    ) -> tuple[int | None, int | None]:
        start = end = None
        has_loc = "loc" in node
        has_range = "range" in node
        if has_loc and has_range:
            for key in node:
                if key == "loc":
                    offset(node["loc"])
                elif key == "range":
                    rng = node["range"]
                    begin = rng.get("begin")
                    if begin is not None:
                        start = offset(begin)
                    location = rng.get("end")
                    if location is not None:
                        last = offset(location)
                        if last is not None:
                            end = last + location.get("tokLen", 0)
        elif has_loc:
            offset(node["loc"])
        elif has_range:
            rng = node["range"]
            begin = rng.get("begin")
            if begin is not None:
                start = offset(begin)
            location = rng.get("end")
            if location is not None:
                last = offset(location)
                if last is not None:
                    end = last + location.get("tokLen", 0)
        node_kind = node.get("kind", "")
        children = node.get("inner", ())
        is_func_decl = node_kind == "FunctionDecl"
        func_name = node.get("name", "") if is_func_decl else ""
        ranges = [
            walk(
                child,
                func_name if is_func_decl and child.get("kind") == "CompoundStmt" else function,
                node_kind,
            )
            for child in children
        ]
        if simplify and is_func_decl and func_name:
            for child, (body_start, _) in zip(children, ranges, strict=True):
                if child.get("kind") == "CompoundStmt" and body_start is not None:
                    functions.add(func_name)
        if (
            start is not None
            and end is not None
            and ((simplify and function) or node_kind in {"DeclRefExpr", "IntegerLiteral"})
        ):
            tokens[id(node)] = start, end
        if simplify:
            if (
                not copies
                and names is None
                and function
                and start is not None
                and end is not None
                and ranges
                and not (
                    parent_kind == "UnaryExprOrTypeTraitExpr" and node.get("kind") == "ParenExpr"
                )
            ):
                replacement, reason = _simple_expression(node, raw, (start, end), tokens, casts)
                if replacement is not None:
                    casts[start, end] = _Edit(start, end, end, True, replacement, reason, function)
            if (
                names
                and function
                and node.get("kind") == "IntegerLiteral"
                and start in names
                and end is not None
            ):
                replacement = names[start]
                reason = "reviewed integer constant"
                if array_bounds:
                    kind = _type(node)
                    if kind not in ("int", "unsigned int"):
                        return start, end
                    replacement = (
                        b"("
                        + kind.encode("ascii")
                        + b")(sizeof("
                        + replacement
                        + b") / sizeof(*"
                        + replacement
                        + b"))"
                    )
                    reason = "bound of a declared fixed array"
                casts[start, end] = _Edit(start, end, end, True, replacement, reason, function)
            return start, end
        if node.get("kind") == "CStyleCastExpr" and start is not None and end is not None:
            operand = ranges[0][0] if ranges else None
            removable = (
                operand is not None
                and 0 <= start < operand < end <= len(raw)
                and raw[start : start + 1] == b"("
                and b"/*" not in raw[start:operand]
                and b"//" not in raw[start:operand]
                and _removable(node, children[0])
            )
            casts[start, end] = _Edit(start, end, operand or start, removable)
        operand_start, operand_end = ranges[0] if ranges else (None, None)
        if (
            node.get("kind") == "UnaryOperator"
            and start is not None
            and end is not None
            and operand_start is not None
            and operand_end is not None
            and (cast := casts.get((operand_start, operand_end))) is not None
            and cast.removable
            and (indexed := _indexed_operands(node)) is not None
            and indexed[1].get("kind") == "IntegerLiteral"
        ):
            base, index = indexed
            base_range = tokens.get(id(base["inner"][0]))
            index_range = tokens.get(id(index))
            spelling = raw[start:end]
            if (
                base_range is not None
                and index_range is not None
                and start < base_range[0] < base_range[1] <= index_range[0] < index_range[1] <= end
                and not any(marker in spelling for marker in (b"/*", b"//", b"\\", b"\n", b"\r"))
            ):
                replacement = raw[slice(*base_range)] + b"[" + raw[slice(*index_range)] + b"]"
                casts[operand_start, operand_end] = _Edit(
                    start, end, end, True, replacement, "equivalent typed subscript"
                )
        return start, end

    walk(ast)
    return casts, functions, _single_read_copies(ast, tokens) if copies else set()


def _single_read_copies(ast: dict[str, Any], tokens: dict[int, tuple[int, int]]) -> set[_Copy]:
    """Report local initialization copies with exactly one plain read use."""
    declarations: dict[str, tuple[int, str, str]] = {}
    reads: dict[str, list[int]] = {}
    other_uses: set[str] = set()
    pending: list[tuple[dict[str, Any], dict[str, Any]]] = [(ast, {})]
    while pending:
        node, parent = pending.pop()
        children = node.get("inner", [])
        pending.extend((child, node) for child in children)
        position = tokens.get(id(node))
        if (
            node.get("kind") == "VarDecl"
            and not node.get("storageClass")
            and position is not None
            and len(children) == 1
            and (initial := _plain_value(children[0])) is not None
            and _type(node) == _type(initial)
            and "volatile" not in _type(initial)
            and "[" not in _type(initial)
        ):
            declarations[node["id"]] = position[0], node["name"], initial["referencedDecl"]["name"]
        if node.get("kind") == "DeclRefExpr":
            identity = node.get("referencedDecl", {}).get("id")
            if identity is None:
                continue
            if position is not None and _plain_value(parent) is node:
                reads.setdefault(identity, []).append(position[0])
            else:
                other_uses.add(identity)
    return {
        _Copy(start, reads[identity][0], name, original)
        for identity, (start, name, original) in declarations.items()
        if identity not in other_uses and len(reads.get(identity, [])) == 1
    }


def _simple_expression(
    node: dict[str, Any],
    raw: bytes,
    span: tuple[int, int],
    tokens: dict[int, tuple[int, int]],
    edits: dict[tuple[int, int], _Edit],
) -> tuple[bytes | None, str]:
    spelling = raw[slice(*span)]
    if any(marker in spelling for marker in (b"/*", b"//", b"\\", b"\n", b"\r")):
        return None, ""
    child = node["inner"][0]
    child_span = tokens.get(id(child))
    if child_span is None:
        return None, ""
    if node["kind"] == "ParenExpr":
        existing = edits.get(child_span)
        if existing is not None:
            return existing.replacement, existing.reason
        if child["kind"] in {"DeclRefExpr", "IntegerLiteral", "CharacterLiteral"}:
            return raw[slice(*child_span)], "parentheses around an atomic expression"
    if (operand := _inverse_operand(node)) is not None:
        reference = operand if operand["kind"] == "DeclRefExpr" else operand["inner"][0]
        if id(reference) in tokens and id(operand) in tokens and "volatile" not in _type(reference):
            return raw[slice(*tokens[id(reference)])], "cancel address and dereference operators"
    if node["kind"] == "UnaryOperator" and (comparison := _equality(node)) is not None:
        operator, (left, right) = comparison
        left_span, right_span = tokens.get(id(left)), tokens.get(id(right))
        if left_span is not None and right_span is not None:
            between = raw[left_span[1] : right_span[0]].strip()
            if between in (b"==", b"!="):
                return (
                    b"("
                    + raw[slice(*left_span)]
                    + b" "
                    + operator.encode("ascii")
                    + b" "
                    + raw[slice(*right_span)]
                    + b")",
                    "equivalent inverted equality",
                )
    if (
        node["kind"] == "UnaryOperator"
        and child["kind"] in {"ParenExpr", "BinaryOperator"}
        and (indexed := _indexed_operands(node)) is not None
    ):
        base, index = indexed
        base_ref = _plain_value(base)
        index_ref = _plain_value(index)
        base_span = tokens.get(id(base_ref))
        index_span = tokens.get(id(index_ref if index_ref is not None else index))
        if (
            base_ref is not None
            and base_span is not None
            and index_span is not None
            and "volatile" not in _type(base_ref)
            and (index_ref is None or "volatile" not in _type(index_ref))
        ):
            return raw[slice(*base_span)] + b"[" + raw[
                slice(*index_span)
            ] + b"]", "equivalent typed subscript"
    return None, ""


_AST_LOCATIONS = {
    "id",
    "range",
    "loc",
    "typeAliasDeclId",
    "previousDecl",
    "parentDeclContextId",
    "referencedMemberDecl",
    "ownedTagDeclId",
}


def _enum_values(ast: dict[str, Any]) -> dict[str, str]:
    """Read enum values evaluated by Clang, including implicit successors."""
    values: dict[str, str] = {}
    pending = [ast]
    while pending:
        node = pending.pop()
        children = node.get("inner", [])
        pending.extend(children)
        if node.get("kind") != "EnumDecl":
            continue
        previous: int | None = -1
        for member in children:
            if member.get("kind") != "EnumConstantDecl":
                continue
            initializer = member.get("inner", [])
            if not initializer:
                previous = previous + 1 if previous is not None else None
            elif initializer[0].get("kind") == "ConstantExpr":
                # Clang may spell the evaluated constant with a C suffix
                # (``1U``) or hex form; bare int() raises and aborts the
                # whole dead-cast fingerprint for that translation unit.
                raw = initializer[0].get("value")
                try:
                    if type(raw) is str:
                        previous = parse_c_integer_literal(raw)
                    elif type(raw) is int:
                        previous = raw
                    else:
                        previous = None
                except TypeError, ValueError:
                    previous = None
            else:
                previous = None
            if previous is not None:
                values[member["id"]] = str(previous)
    return values


def _array_bound(node: dict[str, Any]) -> str | None:
    """Recognize a cast of sizeof(array) / sizeof(*array) for a fixed array."""
    kind = _type(node)
    children = node.get("inner", [])
    if (
        node.get("kind") != "CStyleCastExpr"
        or kind not in ("int", "unsigned int")
        or len(children) != 1
    ):
        return None
    quotient = _operand(children[0])
    terms = quotient.get("inner", [])
    if quotient.get("kind") != "BinaryOperator" or quotient.get("opcode") != "/" or len(terms) != 2:
        return None
    numer, denom = terms
    for term in terms:
        if (
            term.get("kind") != "UnaryExprOrTypeTraitExpr"
            or term.get("name") != "sizeof"
            or len(term.get("inner", [])) != 1
        ):
            return None
    array = _operand(numer["inner"][0])
    base, bracket, dimensions = _type(array).partition("[")
    extents = dimensions.removesuffix("]").split("][")
    if (
        array.get("kind") != "DeclRefExpr"
        or not bracket
        or ("(" in base or ")" in base)
        or not dimensions.endswith("]")
        or not all(extent.isascii() and extent.isdecimal() for extent in extents)
    ):
        return None
    count = int(extents[0])
    if not 0 < count <= 0x7FFFFFFF:
        return None
    element = _operand(denom["inner"][0])
    children = element.get("inner", [])
    if element.get("kind") != "UnaryOperator" or element.get("opcode") != "*" or len(children) != 1:
        return None
    decay = children[0]
    children = decay.get("inner", [])
    if decay.get("castKind") != "ArrayToPointerDecay" or len(children) != 1:
        return None
    same = _operand(children[0])
    decl = array.get("referencedDecl", {})
    if (
        same.get("kind") != "DeclRefExpr"
        or not decl.get("id")
        or (same.get("referencedDecl", {}).get("id") != decl["id"])
    ):
        return None
    return str(count)


def _semantic(value: Any, enum_values: dict[str, str] | None = None) -> Any:
    """Keep typed AST operations while ignoring locations, declaration IDs and parentheses."""
    if isinstance(value, list):
        return [_semantic(item, enum_values) for item in value]
    if not isinstance(value, dict):
        return value
    kind = value.get("kind")
    children = value.get("inner", [])
    if enum_values is not None:
        if kind == "IntegerLiteral":
            return "integer", _type(value), value.get("valueCategory"), value["value"]
        if kind == "DeclRefExpr":
            declaration = value.get("referencedDecl", {})
            if (
                declaration.get("kind") == "EnumConstantDecl"
                and (number := enum_values.get(declaration.get("id"))) is not None
            ):
                return "integer", _type(value), value.get("valueCategory"), number
        if kind == "CStyleCastExpr" and (bound := _array_bound(value)) is not None:
            return "integer", _type(value), value.get("valueCategory"), bound
    if kind == "ParenExpr" and len(children) == 1:
        return _semantic(children[0], enum_values)
    if (operand := _inverse_operand(value)) is not None:
        return _semantic(operand, enum_values)
    if (comparison := _equality(value)) is not None:
        operator, operands = comparison
        return ("equality", operator, _type(value), [_semantic(op, enum_values) for op in operands])
    if (indexed := _indexed_operands(value)) is not None:
        return (
            "subscript",
            _type(value),
            value.get("valueCategory"),
            _semantic(indexed[0], enum_values),
            _semantic(indexed[1], enum_values),
        )
    if kind in {"ImplicitCastExpr", "CStyleCastExpr"} and len(children) == 1:
        child = children[0]
        if value.get("castKind") == "NoOp" and _type(value) == _type(child):
            return _semantic(child, enum_values)
        if kind == "ImplicitCastExpr" or _removable(value, child):
            return (
                "conversion",
                value.get("castKind"),
                _type(value),
                _semantic(child, enum_values),
            )
    return {
        key: _type(value) if key == "type" else _semantic(item, enum_values)
        for key, item in value.items()
        if key not in _AST_LOCATIONS
        and key != "isPartOfExplicitCast"
        and not (enum_values is not None and kind == "EnumConstantDecl" and key == "isReferenced")
    }


def _clang_ast(
    clang: str, root: Path, path: Path, flags: tuple[str, ...], overlay: Path | None = None
) -> dict[str, Any]:
    argv = [clang, "-fsyntax-only", "-Xclang", "-ast-dump=json", *flags]
    if overlay is not None:
        argv.extend(("-ivfsoverlay", str(overlay)))
    # run_process_group kills the whole session on timeout (and other exits);
    # plain subprocess.run kills only clang, orphaning any driver children.
    # argv_operand: a dash-led relative source name must reach clang as the
    # input file, not as an option (-o/-Xclang smuggling).
    result = run_process_group(
        [*argv, argv_operand(path)],
        cwd=root,
        capture_output=True,
        timeout=90,
    )
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace").strip().splitlines()
        raise ValueError(detail[0] if detail else f"Clang failed for {path}")
    try:
        ast = json.loads(result.stdout)
    except RecursionError as exc:
        raise ValueError(f"{path}: Clang AST exceeded the review depth") from exc
    if not isinstance(ast, dict):
        raise ValueError(f"Clang returned no AST for {path}")
    return ast


def _shared_edits(observations: list[dict[tuple[int, int], _Edit]]) -> list[_Edit]:
    spans = set().union(*observations)
    edits = []
    for span in sorted(spans):
        present = [rows[span] for rows in observations if span in rows]
        if all(cast.removable and cast == present[0] for cast in present):
            edits.append(present[0])
    return sorted(edits, key=lambda edit: edit.start)


def _rewrite(raw: bytes, edits: list[_Edit]) -> bytes:
    if not edits:
        return raw
    parts: list[bytes] = []
    cursor = len(raw)
    next_byte: int | None = None
    for cast in reversed(edits):
        end = cast.end if cast.replacement is not None else cast.operand
        if end > cursor:
            # Overlapping spans fall back to sequential slicing to preserve exact behavior.
            out = raw
            for item in reversed(edits):
                if item.replacement is not None:
                    prefix = out[: item.start]
                    if prefix and _word_byte(prefix[-1:]) and _word_byte(item.replacement[:1]):
                        prefix += b" "
                    suffix = out[item.end :]
                    if suffix and _word_byte(suffix[:1]) and _word_byte(item.replacement[-1:]):
                        suffix = b" " + suffix
                    out = prefix + item.replacement + suffix
                    continue
                prefix = out[item.start : item.operand]
                spacing = (
                    bytes(char for char in prefix if char in (10, 13))
                    if b"\n" in prefix or b"\r" in prefix
                    else b""
                )
                if not spacing and item.start and not out[item.start - 1 : item.start].isspace():
                    spacing = b" "
                out = out[: item.start] + spacing + out[item.operand :]
            return out
        if cursor > end:
            parts.append(raw[end:cursor])
            next_byte = raw[end]
        if cast.replacement is not None:
            repl = cast.replacement
            if repl:
                if (
                    next_byte is not None
                    and _word_byte(bytes((next_byte,)))
                    and _word_byte(repl[-1:])
                ):
                    parts.append(b" ")
                parts.append(repl)
                next_byte = repl[0]
                if (
                    cast.start
                    and _word_byte(raw[cast.start - 1 : cast.start])
                    and _word_byte(repl[:1])
                ):
                    parts.append(b" ")
                    next_byte = 32
        else:
            prefix = raw[cast.start : cast.operand]
            spacing = (
                bytes(char for char in prefix if char in (10, 13))
                if b"\n" in prefix or b"\r" in prefix
                else b""
            )
            if not spacing and cast.start and not raw[cast.start - 1 : cast.start].isspace():
                spacing = b" "
            if spacing:
                parts.append(spacing)
                next_byte = spacing[0]
        cursor = cast.start
    if cursor > 0:
        parts.append(raw[:cursor])
    return b"".join(reversed(parts))


def _word_byte(token: bytes) -> bool:
    return bool(token) and (token.isalnum() or token == b"_" or token[0] >= 128)


def _sdk_overlay(sdk: Path) -> Path:
    """Give Clang the case-insensitive header lookup of the original Windows SDK."""
    path = sdk.with_suffix(".vfs.json")
    if not path.exists():

        def directory(root: Path, name: str) -> dict[str, Any]:
            return {
                "type": "directory",
                "name": name,
                "contents": [
                    directory(child, child.name)
                    if child.is_dir()
                    else {
                        "type": "file",
                        "name": child.name,
                        "external-contents": str(child),
                    }
                    for child in sorted(root.iterdir())
                ],
            }

        # Atomic publish: the overlay lives beside the SDK, so parallel
        # drop-dead-casts workers (or a second process) share this path.
        # An in-place write leaves a truncated JSON a peer's clang reads
        # mid-write; atomic_write_bytes renames a complete file over it.
        atomic_write_bytes(
            path,
            json.dumps(
                {
                    "version": 0,
                    "case-sensitive": False,
                    "use-external-names": False,
                    "roots": [directory(sdk, str(sdk))],
                }
            ).encode("utf-8"),
        )
    return path


def _clang_flags(
    cfg: ProjectConfig, path: Path, cflags: str, sdk: Path | None, profile: str
) -> tuple[str, ...]:
    args = effective_compile_flags(cfg, None, cflags, path.parent)
    architectures = {"x86_32": "i686", "x86_64": "x86_64", "arm64": "aarch64"}
    arch = architectures.get(cfg.arch)
    if cfg.binary_format == "pe" and cfg.arch in {"x86_32", "x86_64"}:
        if profile.startswith("mingw-"):
            flags = [f"--target={arch}-w64-windows-gnu", "-std=gnu17"]
        else:
            flags = [
                f"--target={arch}-pc-windows-msvc",
                "-fms-extensions",
                "-fms-compatibility",
                "-std=c89",
            ]
    elif cfg.binary_format == "elf" and arch and profile.startswith(("gcc-", "clang-")):
        flags = [f"--target={arch}-unknown-linux-gnu", "-std=gnu17"]
    else:
        raise ValueError(
            f"{cfg.target_name}: no Clang comparison context for {format_name(cfg.binary_format)}/{cfg.arch}"
        )
    if cfg.compiler_includes != Path():
        flags.extend(("-I", str(cfg.compiler_includes)))
    tokens = iter(args)
    for token in tokens:
        if token in {
            "-fsigned-char",
            "-funsigned-char",
            "-fshort-enums",
            "-fshort-wchar",
        } or token.startswith("-std="):
            flags.append(token)
            continue
        if token in {"-isystem", "-include", "-iquote", "-imacros", "--sysroot"}:
            value = next(tokens, "")
            if not value:
                raise ValueError(f"{cfg.target_name}: missing value for {token}")
            flags.extend((token, value))
            continue
        for prefix in ("FI", "I", "D", "U"):
            if not token.startswith(("/" + prefix, "-" + prefix)):
                continue
            value = token[1 + len(prefix) :] or next(tokens, "")
            if not value:
                raise ValueError(f"{cfg.target_name}: missing value for {token}")
            flags.extend(("-include" if prefix == "FI" else "-" + prefix, value))
            break
        else:
            if token in {"/J", "-J"}:
                flags.append("-funsigned-char")
    flags.extend(("-I", str(cfg.reversed_dir)))
    if sdk is not None:
        flags.extend(("-ivfsoverlay", str(_sdk_overlay(sdk)), "-isystem", str(sdk)))
    return tuple(flags)


def _plan(
    clang: str,
    root: Path,
    source: Path,
    configs: list[ProjectConfig],
    sdk_headers: ImageHeaders | None,
    *,
    simplify: bool = False,
    constants: list[str] | None = None,
    array_bounds: list[str] | None = None,
    copies: bool = False,
) -> _Plan:
    raw = source.read_bytes()
    if constants and array_bounds:
        raise ValueError("--array-bound and --constant are separate review modes")
    sites = constants or array_bounds
    names = _constant_sites(raw, sites) if sites else None
    contexts: dict[tuple[str, ...], set[str]] = {}
    resolved_source = resolved_path(source)
    # One resolve per config root, not one per (config, root) inside the
    # generator re-evaluated per element; roots repeat across configs only
    # via shared_dir, so cache by path.
    _resolved_roots: dict[Path, Path] = {}

    def _resolve_root(path: Path) -> Path:
        hit = _resolved_roots.get(path)
        if hit is None:
            hit = resolved_path(path)
            _resolved_roots[path] = hit
        return hit

    metadata_by_dir: dict[Path, Any] = {}
    for cfg in configs:
        module = target_module(cfg)
        roots = [cfg.reversed_dir, *([cfg.shared_dir] if cfg.shared_dir is not None else [])]
        selected = (
            [source] if any(resolved_source.is_relative_to(_resolve_root(p)) for p in roots) else []
        )
        files, _ = collect_target_sources(cfg, module, sources=selected)
        # Membership against the returned list (usually 0/1 files here) via
        # any() avoids resolving every file to build a set discarded at once.
        if not any(resolved_source == resolved_path(file) for file in files):
            continue
        # File-indexed rows: scanning the whole store for one relative path
        # paid O(functions) per configured target on every cast review.
        metadata_dir = cfg.metadata_dir
        metadata = metadata_by_dir.get(metadata_dir)
        if metadata is None:
            metadata = load_metadata(metadata_dir, deepcopy=False, slim=True)
            metadata_by_dir[metadata_dir] = metadata
        rows = [
            row
            for owner, _va, row in function_rows_for_file(
                source,
                metadata_dir,
                metadata,
                project_root=getattr(cfg, "root", None),
            )
            if owner == module
        ]
        overrides = {
            resolve_compile_overrides_cached(
                cfg, source.parent, row.get("toolchain"), row.get("cflags"), module
            )
            for row in rows
        } or {resolve_compile_overrides_cached(cfg, source.parent, None, None, module)}
        for toolchain, cflags in overrides:
            profile = toolchain or cfg.compiler_profile
            if not profile.startswith(("msvc-", "mingw-", "clang-", "gcc-")):
                raise ValueError(f"{cfg.target_name}: unsupported Clang comparison for {toolchain}")
            sdk = sdk_headers.get(profile) if sdk_headers is not None else None
            flags = _clang_flags(cfg, source, cflags, sdk, profile)
            contexts.setdefault(flags, set()).add(cfg.target_name)
    if not contexts:
        raise ValueError(f"no configured target selects {source}")
    flags_by_context = sorted(contexts)
    original = {flags: _clang_ast(clang, root, source, flags) for flags in flags_by_context}
    observations = {
        flags: _find_edits(
            ast,
            source,
            raw,
            simplify=simplify,
            names=names,
            array_bounds=bool(array_bounds),
            copies=copies,
        )
        for flags, ast in original.items()
    }
    edits = _shared_edits([rows for rows, _, _ in observations.values()])
    if simplify:
        nonoverlapping: list[_Edit] = []
        for edit in sorted(edits, key=lambda item: (item.start, -item.end)):
            if not nonoverlapping or nonoverlapping[-1].end <= edit.start:
                nonoverlapping.append(edit)
        edits = nonoverlapping
    # The outer cast's prefix can reach into an inner cast through parentheses.
    if any(left.operand > right.start for left, right in itertools.pairwise(edits)):
        raise ValueError(f"{source}: overlapping cast prefixes need review")
    if edits:
        with tempfile.TemporaryDirectory(prefix="rebrew-casts-") as temp:
            staging = Path(temp)
            contents = staging / "candidate.c"
            overlay = staging / "overlay.json"
            overlay.write_text(
                json.dumps(
                    {
                        "version": 0,
                        "use-external-names": False,
                        "roots": [
                            {
                                "type": "file",
                                "name": str(source),
                                "external-contents": str(contents),
                            },
                        ],
                    }
                ),
                encoding="utf-8",
                newline="",
            )

            def fingerprint(ast: dict[str, Any]) -> Any:
                return _semantic(ast, _enum_values(ast) if names else None)

            baseline = {flags: fingerprint(ast) for flags, ast in original.items()}

            def unchanged(selected: list[_Edit]) -> bool:
                contents.write_bytes(_rewrite(raw, selected))
                try:
                    return all(
                        typed == fingerprint(_clang_ast(clang, root, source, flags, overlay))
                        for flags, typed in baseline.items()
                    )
                except ValueError:
                    return False

            if not unchanged(edits):
                accepted: list[_Edit] = []
                for edit in edits:
                    if unchanged([*accepted, edit]):
                        accepted.append(edit)
                edits = accepted
    if names and (missing := names.keys() - {edit.start for edit in edits}):
        line = raw.count(b"\n", 0, min(missing)) + 1
        raise ValueError(
            f"constant replacement on line {line} lacks a matching typed integer in every context"
        )
    edited_functions = {edit.function for edit in edits if edit.function}
    required = {
        (source, target, function)
        for flags, (_, functions, _) in observations.items()
        for function in edited_functions & functions
        for target in contexts[flags]
    }
    copy_reports = set.intersection(*(rows for _, _, rows in observations.values()))
    return _Plan(raw, _rewrite(raw, edits), edits, flags_by_context, required, copy_reports)


def _constant_sites(raw: bytes, specs: list[str]) -> dict[int, bytes]:
    lines = raw.split(b"\n")
    starts = list(itertools.accumulate((len(line) + 1 for line in lines), initial=0))
    sites = {}
    for spec in specs:
        position, _, name = spec.partition("=")
        line_text, _, column_text = position.partition(":")
        if (
            not line_text.isascii()
            or not column_text.isascii()
            or (
                not line_text.isdecimal()
                or not column_text.isdecimal()
                or not is_safe_c_ident(name)
            )
        ):
            raise ValueError(f"expected LINE:COLUMN=NAME, got {spec!r}")
        # Bound significant digits before int(): a digit string past the
        # conversion limit raises its own message instead of the outside
        # error below, and no line/column past the file size can be inside.
        line_digits = line_text.lstrip("0")
        column_digits = column_text.lstrip("0")
        if len(line_digits) > len(str(len(lines))) or len(column_digits) > len(
            str(max(len(line) for line in lines))
        ):
            raise ValueError(f"constant position outside the source: {position}")
        line = int(line_digits or "0")
        column = int(column_digits or "0")
        # A CRLF line's trailing ``\r`` is part of the terminator, not a
        # column a user can name: bound by the line without it, so the same
        # LINE:COLUMN spec means the same position on LF and CRLF checkouts.
        line_len = (
            len(lines[line - 1]) - (1 if lines[line - 1].endswith(b"\r") else 0)
            if 1 <= line <= len(lines)
            else 0
        )
        if not (1 <= line <= len(lines) and 1 <= column <= line_len):
            raise ValueError(f"constant position outside the source: {position}")
        offset = starts[line - 1] + column - 1
        if offset in sites:
            raise ValueError(f"duplicate constant position: {position}")
        sites[offset] = name.encode("ascii")
    return sites


@app.callback(invoke_without_command=True)
def main(
    source: Path = typer.Argument(..., help="Project-local C translation unit"),
    check: bool = typer.Option(False, "--check", help="Exit 1 when redundant casts are found"),
    verify: bool = typer.Option(
        False, "--verify", help="Require unchanged native measurements when applying"
    ),
    link_check: Path | None = typer.Option(
        None,
        "--link-check",
        help="Run an existing project linked-image check during verified apply",
    ),
    image_headers: bool = typer.Option(
        False, "--image-headers", help="Read SDK headers from the local compiler images"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Remove casts whose conversions are unchanged in every selected C context."""
    _review(source, check, verify, link_check, image_headers, dry_run, expected_digest, json_output)


def simplify(
    source: Path = typer.Argument(..., help="Project-local C translation unit"),
    check: bool = typer.Option(False, "--check", help="Exit 1 when simplifications are found"),
    link_check: Path | None = typer.Option(
        None,
        "--link-check",
        help="Run an existing project linked-image check during verified apply",
    ),
    image_headers: bool = typer.Option(
        False, "--image-headers", help="Read SDK headers from the local compiler images"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    constants: list[str] | None = typer.Option(
        None,
        "--constant",
        help="Review only these integer replacements (repeatable LINE:COLUMN=NAME)",
    ),
    array_bounds: list[str] | None = typer.Option(
        None, "--array-bound", help="Review fixed-array bounds (repeatable LINE:COLUMN=ARRAY)"
    ),
    copies: bool = typer.Option(
        False, "--copies", help="Report single-read local copies without editing"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Simplify typed C expressions with native verification on apply."""
    _review(
        source,
        check,
        True,
        link_check,
        image_headers,
        dry_run,
        expected_digest,
        json_output,
        simplify=True,
        constants=constants,
        array_bounds=array_bounds,
        copies=copies,
    )


def _review(
    source: Path,
    check: bool,
    verify: bool,
    link_check: Path | None,
    image_headers: bool,
    dry_run: bool,
    expected_digest: str | None,
    json_output: bool,
    *,
    simplify: bool = False,
    constants: list[str] | None = None,
    array_bounds: list[str] | None = None,
    copies: bool = False,
) -> None:
    project = require_config(json_mode=json_output)
    applied = False
    try:
        source = resolved_path(source)
        resolved_root = resolved_path(project.root)
        if not source.is_relative_to(resolved_root) or not is_folded_suffix(source, ".c"):
            raise ValueError("select a project-local .c file")
        if copies and (expected_digest is not None or constants or array_bounds or link_check):
            raise ValueError("--copies is a standalone report and cannot be applied")
        linked = reviewed_link_check(project.root, link_check, verify)
        clang = shutil.which("clang")
        if not clang:
            raise ValueError("Clang is required to review redundant casts")
        configs = [
            load_config(project.root, target=name)
            for name in targets_table(read_config(project.root))
        ]
        if not configs:
            configs = [project]
        with ImageHeaders() if image_headers else nullcontext() as headers:
            plan = _plan(
                clang,
                project.root,
                source,
                configs,
                headers,
                simplify=simplify,
                constants=constants,
                array_bounds=array_bounds,
                copies=copies,
            )
            raw, candidate, edits = plan.original, plan.candidate, plan.edits
            ids = (
                json.dumps(headers.image_ids(), sort_keys=True).encode("utf-8") if headers else b""
            )
            policy = b"\0verify" if verify else b""
            if simplify:
                inputs = {
                    "source": source.relative_to(resolved_root).as_posix(),
                    "compiler_contexts": [list(flags) for flags in plan.contexts],
                    "functions": sorted((target, symbol) for _, target, symbol in plan.required),
                }
                if headers is not None:
                    inputs = headers.normalize(inputs)
                policy += b"\0simplify" + json.dumps(inputs, sort_keys=True).encode("utf-8")
            if linked:
                policy += json.dumps((str(linked[0]), linked[1])).encode("utf-8")
            digest = hashlib.sha256(raw + b"\0" + candidate + b"\0" + ids + policy).hexdigest()
            if expected_digest is not None and not (dry_run or check):
                if expected_digest != digest or not file_bytes_equal(source, raw):
                    raise ValueError("review input or candidate changed")
                if headers is not None:
                    headers.verify()
                if edits and verify:
                    apply_verified_rewrite(
                        project.root,
                        project.metadata_dir,
                        {source: (raw, candidate)},
                        [source],
                        link_check=linked,
                        required_functions=plan.required,
                    )
                elif edits:
                    # Same project lock as skeleton/inline-strings/split: the
                    # digest guard above is unlocked, so a concurrent
                    # coordinated writer can land between that check and this
                    # publish; without the lock the rename would silently
                    # drop their edit.  Re-check the bytes under the lock.
                    from rebrew.metadata.locking import file_transaction

                    with file_transaction(Path(project.root).resolve(), "rebrew-project.toml"):
                        if not file_bytes_equal(source, raw):
                            raise ValueError("review input or candidate changed")
                        atomic_write_bytes(source, candidate, mode=source.stat().st_mode & 0o777)
                applied = bool(edits)
        # Line numbers: one C-level newline scan answers every cast/copy
        # instead of a Python per-byte loop or rescanning ``raw`` per item.
        newline_offsets: list[int] = []
        nl_pos = raw.find(b"\n")
        while nl_pos != -1:
            newline_offsets.append(nl_pos)
            nl_pos = raw.find(b"\n", nl_pos + 1)

        def _line_at(offset: int) -> int:
            return bisect_left(newline_offsets, offset) + 1

        items = [
            {
                "line": _line_at(cast.start),
                "offset": cast.start,
                "reason": cast.reason,
                **({"function": cast.function} if cast.function else {}),
            }
            for cast in edits
        ]
        encoding = detect_source_encoding(raw)
        if copies:
            items = [
                {
                    "line": _line_at(copy.declaration),
                    "use_line": _line_at(copy.use),
                    "name": copy.name,
                    "source_name": copy.original,
                    "reason": "single-read local copy",
                }
                for copy in sorted(plan.copies)
            ]
        diff = rewrite_diff(
            source,
            resolved_root,
            raw.decode(encoding, errors="backslashreplace"),
            candidate.decode(encoding, errors="backslashreplace"),
        )
    except RecursionError:
        error_exit(f"{source}: typed expression exceeded the review depth", json_mode=json_output)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        error_exit(str(exc), json_mode=json_output)
    if copies:
        if json_output:
            json_print({"items": items, "total": len(items)})
        else:
            for item in items:
                console.print(
                    f"{item['line']}: {item['name']} copies {item['source_name']}", markup=False
                )
    elif json_output:
        json_print(
            {
                "items": items,
                "total": len(items),
                "input_digest": digest,
                "diff": diff,
                "applied": applied,
                "native_verified": applied and verify,
                "linked_verified": applied and linked is not None,
            }
        )
    else:
        label = "expression simplification" if simplify else "redundant cast"
        shown = rel_display_path(source, resolved_root)
        console.print(f"{untrusted_ident(shown)}: {counted(len(items), label)}")
        console.print(f"Input digest: {digest}")
        if diff:
            console.print(diff, markup=False, highlight=False)
    if check and items:
        raise typer.Exit(EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
