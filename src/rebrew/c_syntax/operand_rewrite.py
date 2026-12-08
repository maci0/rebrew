"""Plan C operand rewrites from parser spans and native addresses."""

from __future__ import annotations

from typing import Any
lazy from collections import Counter

lazy from rebrew.c_syntax.parser import (
    find_declarator_identifier,
    find_function_name_in_node,
    iter_c_nodes,
    mask_msvc_syntax,
    node_text,
    parse_c_source,
)
lazy from rebrew.utils import parse_c_integer_literal


def _number(node: Any, raw: bytes) -> int | None:
    if node is None or node.type != "number_literal":
        return None
    try:
        return parse_c_integer_literal(node_text(node, raw))
    except ValueError:
        return None


def _import_slot(node: Any, raw: bytes) -> int | None:
    """A function designator made only of casts and one dereference of an IAT VA."""
    dereferences = 0
    while node is not None:
        if node.type == "parenthesized_expression" and len(node.named_children) == 1:
            node = node.named_children[0]
        elif node.type == "cast_expression":
            node = node.child_by_field_name("value")
        elif node.type == "pointer_expression" and node.children[0].type == "*":
            dereferences += 1
            node = node.child_by_field_name("argument")
        else:
            break
    return _number(node, raw) if dereferences == 1 else None


def rewrite_code_operands(
    text: str,
    targets: dict[str, dict[int, str]],
    *,
    imports: bool,
    skipped: set[str],
) -> tuple[str, list[dict[str, Any]]]:
    """Rewrite only eligible AST sites in uniquely identified function bodies."""
    tree, masked = parse_c_source(mask_msvc_syntax(text))
    definitions = [
        (find_function_name_in_node(declarator, masked), node)
        for node in iter_c_nodes(tree.root_node)
        if node.type == "function_definition"
        and (declarator := node.child_by_field_name("declarator"))
    ]
    counts = Counter(name for name, _ in definitions)
    edits: list[tuple[int, int, str]] = []
    report = []
    for name, definition in definitions:
        if not name or name in skipped or counts[name] != 1 or name not in targets:
            continue
        body = definition.child_by_field_name("body")
        if body is None or body.has_error:
            continue
        declared_locally = {
            find_declarator_identifier(declarator, masked)
            for node in iter_c_nodes(definition)
            if node.type in {"parameter_declaration", "declaration"}
            for declarator in node.children_by_field_name("declarator")
        }
        for node in iter_c_nodes(body):
            if imports and node.type == "call_expression":
                designator = node.child_by_field_name("function")
                address = _import_slot(designator, masked)
                region = designator
                cast = ""
            elif not imports and node.type == "number_literal":
                parent = node.parent
                if parent is None or parent.type not in {"argument_list", "cast_expression"}:
                    continue
                if parent.type == "cast_expression" and parent.child_by_field_name("value") != node:
                    continue
                address = _number(node, masked)
                region = node
                cast = "(int) " if parent.type == "argument_list" else ""
            else:
                continue
            symbol = targets[name].get(address) if address is not None else None
            if symbol is None or symbol in declared_locally:
                continue
            expression = f"{cast}{symbol}"
            edits.append((region.start_byte, region.end_byte, expression))
            report.append(
                {
                    "function": name,
                    "value": f"0x{address:x}",
                    "expression": expression,
                    "count": 1,
                    "skipped": False,
                }
            )
    return _apply(text, edits), report


def _apply(text: str, edits: list[tuple[int, int, str]]) -> str:
    if not edits:
        return text
    raw = text.encode("utf-8", errors="surrogateescape")
    parts: list[bytes] = []
    pos = 0
    for start, end, expression in sorted(edits):
        if start < pos:
            continue
        parts.append(raw[pos:start])
        parts.append(expression.encode("ascii"))
        pos = end
    parts.append(raw[pos:])
    return b"".join(parts).decode("utf-8", errors="surrogateescape")


def raw_string_sites(text: str) -> list[tuple[int, int, int]]:
    """Find character/void pointer casts of integer addresses inside function bodies."""
    tree, raw = parse_c_source(mask_msvc_syntax(text))
    sites = []
    for definition in iter_c_nodes(tree.root_node):
        if definition.type != "function_definition" or definition.has_error:
            continue
        body = definition.child_by_field_name("body")
        if body is None:
            continue
        for node in iter_c_nodes(body):
            if node.type != "cast_expression":
                continue
            kind = node.child_by_field_name("type")
            value = _number(node.child_by_field_name("value"), raw)
            if kind is None or value is None:
                continue
            pointee = kind.child_by_field_name("type")
            pointer = kind.child_by_field_name("declarator")
            if (
                pointee is not None
                and node_text(pointee, raw) in {"char", "void"}
                and pointer is not None
                and pointer.type == "abstract_pointer_declarator"
                and not pointer.named_children
                and all(
                    child.type != "type_qualifier" or node_text(child, raw) == "const"
                    for child in kind.named_children
                )
            ):
                sites.append((node.start_byte, node.end_byte, value))
    return sites


def rewrite_raw_strings(
    text: str, sites: list[tuple[int, int, int]], literals: dict[int, str]
) -> str:
    """Replace reviewed cast spans with C-escaped literal expressions."""
    return _apply(text, [(start, end, literals[va]) for start, end, va in sites if va in literals])
