"""Parser-backed top-level C source spans and attached comments."""

from dataclasses import dataclass, field
lazy import bisect
lazy from typing import Any

lazy from rebrew.c_syntax.parser import (
    PREPROC_BRANCH_TYPES,
    declares_function,
    find_function_name_in_node,
    mask_msvc_syntax,
    node_text,
    parse_c_structure,
)
lazy from rebrew.c_syntax.parser import (
    walk_tree as walk_tree,
)

__all__ = [
    "SourceSpan",
    "decode_span",
    "gap_is_blank",
    "mask_for_parse",
    "source_layout",
    "span_extent",
]

_PREAMBLE_TYPES = frozenset(
    {
        "preproc_include",
        "preproc_def",
        "preproc_function_def",
        "preproc_call",
        "type_definition",
        "struct_specifier",
        "enum_specifier",
        "union_specifier",
    }
)


@dataclass(slots=True)
class SourceSpan:
    """One top-level slice of the source, in file order."""

    kind: str
    start: int
    end: int
    name: str = ""
    static: bool = False
    inside_pp: bool = False
    proto: str = ""
    extern_line: str | None = None
    names: tuple[str, ...] = ()
    attached: list[int] = field(default_factory=list)


def decode_span(raw: bytes, start: int, end: int) -> str:
    """Decode ``raw[start:end]`` preserving non-UTF-8 bytes as surrogates."""
    return raw[start:end].decode("utf-8", errors="surrogateescape")


def gap_is_blank(raw: bytes, start: int, end: int) -> bool:
    """True when the span holds only ASCII whitespace."""
    return raw[start:end].strip(b" \t\r\n") == b""


def _declarator_name(declarator: Any, raw: bytes) -> str | None:
    node = declarator
    if node is not None and node.type == "init_declarator":
        node = node.child_by_field_name("declarator")
    while node is not None:
        if node.type == "identifier":
            return node_text(node, raw)
        nxt = node.child_by_field_name("declarator")
        if nxt is None and node.type == "parenthesized_declarator":
            nxt = next((child for child in node.named_children), None)
        if nxt is None and node.type == "ERROR":
            nxt = next(
                (child for child in node.named_children if child.type != "identifier"),
                None,
            )
        node = nxt
    return None


def _extern_line(node: Any, raw: bytes) -> str | None:
    """``extern`` declaration text for one object definition, without its initializer."""
    declarators = node.children_by_field_name("declarator")
    objects = [item for item in declarators if not declares_function(item)]
    if len(objects) != 1 or _declarator_name(objects[0], raw) is None:
        return None
    cuts: list[tuple[int, int]] = []
    for item in objects:
        if item.type != "init_declarator":
            continue
        value = item.child_by_field_name("value")
        if value is None:
            continue
        equals = next((child for child in item.children if child.type == "="), None)
        cuts.append(((equals or value).start_byte, value.end_byte))
    text = raw[node.start_byte : node.end_byte]
    if cuts:
        base = node.start_byte
        parts: list[bytes] = []
        pos = 0
        for start, end in sorted(cuts):
            rel_s = start - base
            rel_e = end - base
            if rel_s < pos:
                continue
            parts.append(text[pos:rel_s])
            pos = rel_e
        parts.append(text[pos:])
        text = b"".join(parts)
    body = text.decode("utf-8", errors="surrogateescape").strip()
    if body.endswith(";"):
        body = body[:-1].rstrip()
    collapsed = " ".join(body.split())
    if not collapsed or collapsed.startswith("extern"):
        return (collapsed + ";") if collapsed else None
    return f"extern {collapsed};"


def _declaration_span(node: Any, raw: bytes, *, inside_pp: bool) -> SourceSpan:
    is_typedef = False
    is_extern = False
    is_static = False
    for child in node.children:
        if child.type == "storage_class_specifier":
            word = raw[child.start_byte : child.end_byte]
            if word == b"typedef":
                is_typedef = True
                break
            if word == b"extern":
                is_extern = True
            elif word == b"static":
                is_static = True
    if is_typedef:
        return SourceSpan("preamble", node.start_byte, node.end_byte)
    declarators = node.children_by_field_name("declarator")
    if not declarators:
        return SourceSpan("preamble", node.start_byte, node.end_byte)
    non_funcs = [item for item in declarators if not declares_function(item)]
    if not non_funcs:
        return SourceSpan("preamble", node.start_byte, node.end_byte)
    if is_extern and not any(
        item.type == "init_declarator" and item.child_by_field_name("value") is not None
        for item in declarators
    ):
        return SourceSpan("preamble", node.start_byte, node.end_byte)
    names = tuple(name for item in non_funcs if (name := _declarator_name(item, raw)))
    uncertain = len(declarators) != 1 or len(names) != 1
    return SourceSpan(
        "storage",
        node.start_byte,
        node.end_byte,
        name=names[0] if len(names) == 1 else "",
        static=is_static,
        inside_pp=inside_pp,
        extern_line=None if uncertain or is_static else _extern_line(node, raw),
        names=names,
    )


def _first_code_start(node: Any, raw: bytes) -> int:
    """Start byte of the first function or storage declaration in *node*, or -1."""
    # Nested ``#if`` blocks are as deep as the file makes them, so no frame per level.
    stack = [node]
    while stack:
        cur = stack.pop()
        ctype = cur.type
        if ctype == "function_definition":
            return int(cur.start_byte)
        if ctype == "declaration":
            if _declaration_span(cur, raw, inside_pp=False).kind == "storage":
                return int(cur.start_byte)
            continue
        named = cur.named_children
        if named:
            stack.extend(reversed(named))
    return -1


def _function_span(node: Any, raw: bytes, *, inside_pp: bool) -> SourceSpan | None:
    declarator = node.child_by_field_name("declarator")
    name = find_function_name_in_node(declarator, raw) if declarator is not None else None
    if not name:
        return None
    compound = None
    static = False
    for child in node.children:
        ctype = child.type
        if ctype == "compound_statement":
            compound = child
        elif ctype == "storage_class_specifier" and (
            raw[child.start_byte : child.end_byte] == b"static"
        ):
            static = True
    proto = ""
    if compound is not None:
        proto = " ".join(decode_span(raw, node.start_byte, compound.start_byte).split())
    return SourceSpan(
        "function",
        node.start_byte,
        node.end_byte,
        name=name,
        static=static,
        inside_pp=inside_pp,
        proto=proto,
    )


def _collect_spans(root_children: list[Any], raw: bytes, acc: list[SourceSpan]) -> None:
    # Nested ``#if`` blocks are as deep as the file makes them, so no frame per level.
    # Top-level children start outside any conditional region.
    preamble_types = _PREAMBLE_TYPES
    pp_branch_types = PREPROC_BRANCH_TYPES
    append = acc.append
    stack: list[tuple[Any, bool]] = [(child, False) for child in reversed(root_children)]
    # The last code found inside a conditional.  A nested conditional around it needs no
    # search of its own, which made a chain of ``#if`` blocks quadratic in its depth.
    code_start = -1
    while stack:
        node, inside_pp = stack.pop()
        ntype = node.type
        if ntype == "comment":
            append(SourceSpan("comment", node.start_byte, node.end_byte))
            continue
        if ntype == "function_definition":
            span = _function_span(node, raw, inside_pp=inside_pp)
            append(
                span
                if span is not None
                else SourceSpan("function", node.start_byte, node.end_byte, inside_pp=inside_pp)
            )
            continue
        if ntype == "declaration":
            append(_declaration_span(node, raw, inside_pp=inside_pp))
            continue
        if ntype in preamble_types:
            end = node.end_byte
            # `struct t {...};` parses as a bare specifier followed by an anonymous
            # `;`.  The named-children walk never sees the `;`, so the span ended
            # at `}` and every merged preamble lost it.
            follower = node.next_sibling
            if follower is not None and follower.type == ";":
                end = follower.end_byte
            append(SourceSpan("preamble", node.start_byte, end))
            continue
        if ntype in pp_branch_types:
            if not node.start_byte <= code_start < node.end_byte:
                code_start = _first_code_start(node, raw)
            if code_start >= 0:
                # The directive's condition (``#if A > 1``) or macro name (``#ifdef A``) is no
                # top-level construct of its own.
                heading = {
                    (child.start_byte, child.end_byte)
                    for field in ("condition", "name")
                    if (child := node.child_by_field_name(field)) is not None
                }
                for child in reversed(node.named_children):
                    if (child.start_byte, child.end_byte) not in heading:
                        stack.append((child, True))
            else:
                append(SourceSpan("preamble", node.start_byte, node.end_byte))
            continue
        # Any other top-level construct (``DEFINE_GUID(...);``, ``extern "C" { ... }``, a parse
        # error) is no definition, declaration or preamble; an empty statement (``;``) is nothing.
        if raw[node.start_byte : node.end_byte].strip() != b";":
            append(SourceSpan("unclassified", node.start_byte, node.end_byte, inside_pp=inside_pp))


def mask_for_parse(raw: bytes) -> bytes:
    """*raw* with MSVC extensions blanked at unchanged byte offsets via ``c_syntax.parser``."""
    text = raw.decode("utf-8", errors="surrogateescape")
    return mask_msvc_syntax(text).encode("utf-8", errors="surrogateescape")


def source_layout(text: str) -> tuple[bytes, list[SourceSpan]]:
    """Top-level spans of *text* with conditional-region and comment ownership.

    Returns the UTF-8 bytes actually parsed and every top-level span in file
    order: function definitions, storage declarations, preprocessor/preamble
    nodes, comments, and ``unclassified`` spans for any other top-level
    construct (a macro statement, ``extern "C" { ... }``, a parse error), which a
    caller that rebuilds a file from spans must refuse rather than drop.
    Offsets are byte offsets into the returned bytes, so
    callers slice that value rather than ``text``.  A function or storage span
    that starts inside an ``#if``/``#ifdef`` region carries ``inside_pp``, and
    lists the comments directly above it (blank lines allowed) in ``attached``,
    by index into the returned list.
    """
    raw = text.encode("utf-8", errors="surrogateescape")
    masked = mask_msvc_syntax(text).encode("utf-8", errors="surrogateescape")
    tree, _, conditional_regions = parse_c_structure(masked)
    spans: list[SourceSpan] = []
    _collect_spans(tree.root_node.named_children, raw, spans)
    # Furthest end over regions sorted by start: a span lies in some region
    # when the prefix maximum of regions starting at or before it reaches past
    # its start. The per-span ``any`` over every region was quadratic on a
    # file with many ``#if`` regions.
    if conditional_regions:
        region_starts: list[int] = []
        region_max_end: list[int] = []
        max_end = 0
        for start, end in sorted(conditional_regions):
            region_starts.append(start)
            max_end = max(max_end, end)
            region_max_end.append(max_end)
        bisect_right = bisect.bisect_right
        for span in spans:
            if span.kind not in {"function", "storage"}:
                continue
            index = bisect_right(region_starts, span.start) - 1
            if index >= 0 and region_max_end[index] > span.start:
                span.inside_pp = True
    spans.sort(key=lambda span: span.start)
    pending_comments: list[int] = []
    last_comment_end = 0
    for index, span in enumerate(spans):
        if span.kind == "comment":
            if pending_comments and not gap_is_blank(raw, last_comment_end, span.start):
                pending_comments.clear()
            pending_comments.append(index)
            last_comment_end = span.end
        elif pending_comments:
            if span.kind in {"function", "storage"} and gap_is_blank(
                raw, last_comment_end, span.start
            ):
                span.attached.extend(pending_comments)
            pending_comments.clear()
    return raw, spans


def span_extent(raw: bytes, span: SourceSpan, spans: list[SourceSpan]) -> tuple[int, int]:
    """Byte range of *span* including attached leading comments and a trailing newline."""
    start = span.start
    for index in span.attached:
        start = min(start, spans[index].start)
    end = span.end
    if raw.startswith(b"\r\n", end):
        end += 2
    elif raw.startswith(b"\n", end):
        end += 1
    return start, end
