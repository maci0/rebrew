"""Plan C operand rewrites from parser spans and native addresses."""

from __future__ import annotations

from functools import lru_cache
lazy from collections import Counter
lazy from typing import Any

lazy from tree_sitter import QueryCursor

lazy from rebrew.c_syntax.parser import (
    find_declarator_identifier,
    find_function_name_in_node,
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


@lru_cache(maxsize=16)
def _operand_queries(language: Any) -> tuple[Any, Any, Any, Any, Any]:
    """Return cached tree-sitter queries for operand and raw-string site scans."""
    from tree_sitter import Query

    return (
        Query(language, "(function_definition) @f"),
        Query(language, "[(parameter_declaration) (declaration)] @d"),
        Query(language, "(call_expression) @c"),
        Query(language, "(number_literal) @n"),
        Query(
            language,
            "(cast_expression type: (_ declarator: (abstract_pointer_declarator)) value: (number_literal)) @c",
        ),
    )


def _sorted_captures(query_or_cursor: Any, root: Any, key: str, *, by_span: bool = True) -> Any:
    cursor = (
        query_or_cursor
        if isinstance(query_or_cursor, QueryCursor)
        else QueryCursor(query_or_cursor)
    )
    nodes = cursor.captures(root).get(key, ())
    if len(nodes) > 1:
        return sorted(
            nodes,
            key=(lambda n: (n.start_byte, -n.end_byte)) if by_span else (lambda n: n.start_byte),
        )
    return nodes


def rewrite_code_operands(
    text: str,
    targets: dict[str, dict[int, str]],
    *,
    imports: bool,
    skipped: set[str],
) -> tuple[str, list[dict[str, Any]]]:
    """Rewrite only eligible AST sites in uniquely identified function bodies."""
    if not targets or not any(targets.values()):
        return text, []

    tree, masked = parse_c_source(mask_msvc_syntax(text))
    fn_q, decl_q, call_q, num_q, _ = _operand_queries(tree.language)
    definitions = [
        (find_function_name_in_node(declarator, masked), node)
        for node in _sorted_captures(fn_q, tree.root_node, "f")
        if (declarator := node.child_by_field_name("declarator"))
    ]
    counts = Counter(name for name, _ in definitions)
    edits: list[tuple[int, int, str]] = []
    report = []
    decl_cursor = QueryCursor(decl_q)
    site_cursor = QueryCursor(call_q if imports else num_q)
    site_key = "c" if imports else "n"
    for name, definition in definitions:
        if not name or name in skipped or counts[name] != 1:
            continue
        fn_targets = targets.get(name)
        if not fn_targets:
            continue
        body = definition.child_by_field_name("body")
        if body is None or body.has_error:
            continue
        declared_locally = {
            find_declarator_identifier(declarator, masked)
            for node in decl_cursor.captures(definition).get("d", ())
            for declarator in node.children_by_field_name("declarator")
        }
        for node in _sorted_captures(site_cursor, body, site_key):
            if imports:
                designator = node.child_by_field_name("function")
                address = _import_slot(designator, masked)
                region = designator
                cast = ""
            else:
                parent = node.parent
                if parent is None or parent.type not in {"argument_list", "cast_expression"}:
                    continue
                if parent.type == "cast_expression" and parent.child_by_field_name("value") != node:
                    continue
                address = _number(node, masked)
                region = node
                cast = "(int) " if parent.type == "argument_list" else ""
            symbol = fn_targets.get(address) if address is not None else None
            if symbol is None or region is None or symbol in declared_locally:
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
        parts.append(expression.encode("utf-8", errors="surrogateescape"))
        pos = end
    parts.append(raw[pos:])
    return b"".join(parts).decode("utf-8", errors="surrogateescape")


def raw_string_sites(text: str) -> list[tuple[int, int, int]]:
    """Find character/void pointer casts of integer addresses inside function bodies."""
    if "*" not in text or "(" not in text or ("char" not in text and "void" not in text):
        return []

    tree, raw = parse_c_source(mask_msvc_syntax(text))
    fn_q, _decl_q, _call_q, _num_q, cast_q = _operand_queries(tree.language)
    cast_cursor = QueryCursor(cast_q)
    sites = []
    for definition in _sorted_captures(fn_q, tree.root_node, "f"):
        if definition.has_error:
            continue
        body = definition.child_by_field_name("body")
        if body is None or raw.find(b"*", body.start_byte, body.end_byte) < 0:
            continue
        for node in _sorted_captures(cast_cursor, body, "c", by_span=False):
            kind = node.child_by_field_name("type")
            value = _number(node.child_by_field_name("value"), raw)
            if kind is None or value is None:
                continue
            pointee = kind.child_by_field_name("type")
            pointer = kind.child_by_field_name("declarator")
            if (
                pointee is not None
                and raw[pointee.start_byte : pointee.end_byte] in (b"char", b"void")
                and pointer is not None
                and pointer.type == "abstract_pointer_declarator"
                and not pointer.named_children
                and all(
                    child.type != "type_qualifier"
                    or raw[child.start_byte : child.end_byte] == b"const"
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
