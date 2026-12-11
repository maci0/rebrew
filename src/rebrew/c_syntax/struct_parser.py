"""struct_parser.py – Extract struct/typedef definitions from C source via tree-sitter.

Walks the AST of a C file and yields raw text of any ``typedef struct { ... }``
or standalone ``struct { ... };`` definitions.
"""

import logging
import re
from functools import lru_cache
lazy from collections.abc import Iterator
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.c_syntax.parser import get_ts_parser, parse_c_source
lazy from rebrew.utils import detect_source_encoding

logger = logging.getLogger(__name__)


@lru_cache(maxsize=16)
def _type_def_query_for_lang(lang: Any) -> Any:
    from tree_sitter import Query

    return Query(lang, "(type_definition) @d (struct_specifier) @d (enum_specifier) @d")


def _sorted_type_def_nodes(root: Any) -> Any:
    """Return type/struct/enum definition captures in document order (outermost first)."""
    from tree_sitter import QueryCursor

    pair = get_ts_parser()
    assert pair is not None
    nodes = QueryCursor(_type_def_query_for_lang(pair[1])).captures(root).get("d", ())
    return sorted(nodes, key=lambda n: (n.start_byte, -n.end_byte)) if len(nodes) > 1 else nodes


_STRUCT_BODY_SCAN_RE = re.compile(
    rb'(?://[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')'
    rb"|^[ \t]*#[ \t]*(?:(if|ifdef|ifndef|elif|else|endif)\b)?(?:\\\r?\n|[^\n])*"
    rb"|([{}])",
    re.MULTILINE | re.DOTALL,
)


def _blank_bodies_bytes_inplace(code_bytes: bytes) -> bytes | None:
    """Blank top-level function bodies and large initializers in-place with spaces.

    Preserves exact byte offsets so ``code_bytes[node.start_byte:node.end_byte]``
    slices the original bytes identically. Preserves any block containing
    ``struct``, ``enum``, ``typedef``, or ``#``.
    """
    if b"{" not in code_bytes:
        return None
    depth = 0
    body_start = -1
    body_pp_depth = 0
    body_pp_ok = True
    is_init = False
    spans: list[tuple[int, int, bool]] = []
    pp_stack: list[tuple[int, list[int], bool]] = []
    for match in _STRUCT_BODY_SCAN_RE.finditer(code_bytes):
        li = match.lastindex
        if li is None:
            continue
        if li == 1:
            kw = match.group(1)
            if kw in (b"if", b"ifdef", b"ifndef"):
                pp_stack.append((depth, [], False))
            elif kw in (b"elif", b"else") and pp_stack:
                entry_d, ends, _has_else = pp_stack[-1]
                ends.append(depth)
                if kw == b"else":
                    pp_stack[-1] = (entry_d, ends, True)
                depth = entry_d
                if len(pp_stack) <= body_pp_depth:
                    body_pp_ok = False
            elif kw == b"endif" and pp_stack:
                entry_d, ends, has_else = pp_stack.pop()
                ends.append(depth)
                if not has_else:
                    ends.append(entry_d)
                if len(set(ends)) != 1 or len(pp_stack) < body_pp_depth:
                    body_pp_ok = False
                depth = ends[0]
            continue
        if match.group(2) == b"{":
            if depth == 0:
                idx = match.start() - 1
                while idx >= 0 and code_bytes[idx] in b" \t\r\n":
                    idx -= 1
                if idx >= 0 and code_bytes[idx] == ord(")"):
                    body_start = match.end()
                    body_pp_depth = len(pp_stack)
                    body_pp_ok = True
                    is_init = False
                elif idx >= 0 and code_bytes[idx] == ord("="):
                    body_start = match.end()
                    body_pp_depth = len(pp_stack)
                    body_pp_ok = True
                    is_init = True
                else:
                    body_start = -1
            depth += 1
        else:
            if depth <= 0:
                return None
            depth -= 1
            if depth == 0 and body_start >= 0:
                end = match.start()
                if not body_pp_ok or len(pp_stack) != body_pp_depth:
                    body_start = -1
                    continue
                length = end - body_start
                if is_init:
                    if (
                        length > 32
                        and code_bytes.find(b",", body_start, end) >= 0
                        and code_bytes.find(b"struct", body_start, end) < 0
                        and code_bytes.find(b"enum", body_start, end) < 0
                        and code_bytes.find(b"typedef", body_start, end) < 0
                    ):
                        spans.append((body_start, end, True))
                elif (
                    length > 8
                    and code_bytes.find(b"#", body_start, end) < 0
                    and code_bytes.find(b"struct", body_start, end) < 0
                    and code_bytes.find(b"enum", body_start, end) < 0
                    and code_bytes.find(b"typedef", body_start, end) < 0
                ):
                    spans.append((body_start, end, False))
                body_start = -1
    if depth != 0 or not spans:
        return None
    buf = bytearray(code_bytes)
    for start, end, is_i in spans:
        if is_i:
            buf[start] = ord("1")
            buf[start + 1 : end] = b" " * (end - start - 1)
        else:
            buf[start:end] = b" " * (end - start)
    return bytes(buf)


def _iter_definition_nodes(
    filepath: Path, *, strict: bool = False
) -> Iterator[tuple[frozenset[str], str, Any, bytes]]:
    """Yield ``(kinds, text, node, code_bytes)`` for every type block in *filepath* in AST order."""
    if get_ts_parser() is None:
        return

    try:
        code_bytes = filepath.read_bytes()
    except OSError as exc:
        if strict:
            raise
        logger.warning("cannot read %s for type definitions: %s", filepath, exc)
        return

    if b"typedef" not in code_bytes and b"struct" not in code_bytes and b"enum" not in code_bytes:
        return

    encoding = "utf-8" if code_bytes.isascii() else detect_source_encoding(code_bytes)
    blanked = _blank_bodies_bytes_inplace(code_bytes) if len(code_bytes) > 512 else None
    tree, _ = parse_c_source(blanked if blanked is not None else code_bytes)
    if blanked is not None and tree.root_node.has_error:
        tree, _ = parse_c_source(code_bytes)
    nodes = _sorted_type_def_nodes(tree.root_node)

    prev_end = -1
    for node in nodes:
        if node.start_byte < prev_end:
            continue
        prev_end = node.end_byte
        if node.has_error:
            continue
        ntype = node.type
        if ntype == "type_definition":
            span = code_bytes[node.start_byte : node.end_byte]
            has_body = b"{" in span
            if b"\x00" in span or (has_body and span.count(b"{") != span.count(b"}")):
                continue
            kinds = {"typedef"}
            if has_body and b"struct" in span:
                kinds.add("struct")
            if has_body and b"enum" in span:
                kinds.add("enum")
        else:
            if not (node.parent and node.parent.type != "type_definition"):
                continue
            if b"{" not in code_bytes[node.start_byte : node.end_byte]:
                continue
            end_byte = node.end_byte
            next_sibling = node.next_sibling
            if next_sibling and next_sibling.type == ";":
                end_byte = next_sibling.end_byte
            span = code_bytes[node.start_byte : end_byte]
            if b"\x00" in span or span.count(b"{") != span.count(b"}"):
                continue
            kinds = {"struct", "typedef"} if ntype == "struct_specifier" else {"enum"}
        # Like read_source_text: undefined CP1252 bytes → U+FFFD, not a
        # UnicodeDecodeError skipping the rest of the file.
        yield frozenset(kinds), span.decode(encoding, errors="replace"), node, code_bytes


def _definition_blocks(
    filepath: Path, *, strict: bool = False
) -> Iterator[tuple[frozenset[str], str]]:
    """Yield ``(kinds, text)`` for every type block in *filepath* in AST order.

    *kinds* names the extractors a block belongs to: ``struct`` for
    :func:`extract_structs_from_file`, ``typedef`` for
    :func:`extract_type_definitions`, and ``enum`` for
    :func:`extract_enums_from_file`.  One walk classifies every block, so a
    caller that needs all three views does not traverse the tree three times.
    """
    for kinds, text, _node, _code_bytes in _iter_definition_nodes(filepath, strict=strict):
        yield kinds, text


def definition_blocks_from_bytes(
    code_bytes: bytes, encoding: str
) -> Iterator[tuple[frozenset[str], str]]:
    """Type blocks from already-read *code_bytes* (``collect_context`` path).

    Same blanking/fallback and per-block filters as
    :func:`_iter_definition_nodes`, minus the second read.
    """
    if b"typedef" not in code_bytes and b"struct" not in code_bytes and b"enum" not in code_bytes:
        return
    blanked = _blank_bodies_bytes_inplace(code_bytes) if len(code_bytes) > 512 else None
    tree, _ = parse_c_source(blanked if blanked is not None else code_bytes)
    if blanked is not None and tree.root_node.has_error:
        tree, _ = parse_c_source(code_bytes)
    nodes = _sorted_type_def_nodes(tree.root_node)
    prev_end = -1
    for node in nodes:
        if node.start_byte < prev_end:
            continue
        prev_end = node.end_byte
        if node.has_error:
            continue
        ntype = node.type
        if ntype == "type_definition":
            span = code_bytes[node.start_byte : node.end_byte]
            has_body = b"{" in span
            if b"\x00" in span or (has_body and span.count(b"{") != span.count(b"}")):
                continue
            kinds = {"typedef"}
            if has_body and b"struct" in span:
                kinds.add("struct")
            if has_body and b"enum" in span:
                kinds.add("enum")
        else:
            if not (node.parent and node.parent.type != "type_definition"):
                continue
            if b"{" not in code_bytes[node.start_byte : node.end_byte]:
                continue
            end_byte = node.end_byte
            next_sibling = node.next_sibling
            if next_sibling and next_sibling.type == ";":
                end_byte = next_sibling.end_byte
            span = code_bytes[node.start_byte : end_byte]
            if b"\x00" in span or span.count(b"{") != span.count(b"}"):
                continue
            kinds = {"struct", "typedef"} if ntype == "struct_specifier" else {"enum"}
        yield frozenset(kinds), span.decode(encoding, errors="replace")


def extract_named_structs_from_file(filepath: Path, *, strict: bool = False) -> dict[str, str]:
    """Map typedef-struct names in *filepath* to their raw definition text in one parse."""
    from rebrew.c_syntax.parser import node_text

    out: dict[str, str] = {}
    for kinds, definition, node, code_bytes in _iter_definition_nodes(filepath, strict=strict):
        if "struct" not in kinds or node.type != "type_definition":
            continue
        specifier = node.child_by_field_name("type")
        if specifier is None or specifier.type != "struct_specifier":
            continue
        for declarator in node.children_by_field_name("declarator"):
            if declarator.type == "type_identifier":
                out[node_text(declarator, code_bytes)] = definition
    return out


def _iter_definitions(
    filepath: Path,
    *,
    keyword: bytes = b"struct",
    all_type_defs: bool = False,
    strict: bool = False,
) -> Iterator[str]:
    """Yield definitions of one specifier kind (``struct``/``enum``) from *filepath*.

    Yields ``type_definition`` nodes whose body contains *keyword* (or every
    typedef when ``all_type_defs``), plus bare specifier nodes with a body,
    each extended through a following ``;``.
    """
    wanted = "typedef" if all_type_defs else keyword.decode("ascii")
    for kinds, text in _definition_blocks(filepath, strict=strict):
        if wanted in kinds:
            yield text


def extract_type_blocks(
    filepath: Path, *, strict: bool = False
) -> tuple[list[str], list[str], list[str]]:
    """Struct, typedef and enum blocks from one walk over *filepath*.

    Returns ``(structs, typedefs, enums)``.  Each list matches what
    :func:`extract_structs_from_file`, :func:`extract_type_definitions` and
    :func:`extract_enums_from_file` yield individually, so concatenating them
    in that order gives the same blocks as three separate passes.
    """
    structs: list[str] = []
    typedefs: list[str] = []
    enums: list[str] = []
    for kinds, text in _definition_blocks(filepath, strict=strict):
        if "struct" in kinds:
            structs.append(text)
        if "typedef" in kinds:
            typedefs.append(text)
        if "enum" in kinds:
            enums.append(text)
    return structs, typedefs, enums


def extract_structs_from_file(filepath: Path, *, strict: bool = False) -> Iterator[str]:
    """Parse a C file and yield struct/typedef-struct definitions with bodies.

    Does not include standalone typedefs (use ``extract_type_definitions`` for those).
    Returns empty if tree-sitter is unavailable or the file is unreadable
    (logged as a warning). With *strict*, read errors propagate.
    """
    yield from _iter_definitions(filepath, keyword=b"struct", strict=strict)


def extract_type_definitions(filepath: Path) -> Iterator[str]:
    """Parse a C file and yield all type definitions (typedefs AND structs).

    Unlike :func:`extract_structs_from_file`, also captures standalone typedefs
    like ``typedef unsigned int uint32_t;`` that don't contain struct bodies.
    """
    yield from _iter_definitions(filepath, keyword=b"struct", all_type_defs=True)


def extract_enums_from_file(filepath: Path) -> Iterator[str]:
    """Parse a C file and yield enum definitions with bodies.

    Yields both forms, ready for Ghidra's ``parse-c-structure`` CParser::

        enum Color { RED, GREEN, BLUE };
        typedef enum { UP, DOWN } Direction;

    Returns empty if tree-sitter is unavailable or the file is unreadable
    (logged as a warning).
    """
    yield from _iter_definitions(filepath, keyword=b"enum")


def replace_type_definition(source: str, name: str, definition: str) -> str:
    """Replace a single named typedef or struct/enum definition through the C AST.

    Both the replacement and the selected definition must be unambiguous.
    Multiple declarations or malformed replacement text raise ValueError.
    """

    from rebrew.c_syntax.parser import node_text

    def named(node: Any, raw: bytes) -> bool:
        declarator = node.child_by_field_name("declarator")
        if node.type == "type_definition" and declarator is not None:
            return node_text(declarator, raw) == name
        if node.type in {"struct_specifier", "enum_specifier"}:
            identifier = node.child_by_field_name("name")
            return identifier is not None and node_text(identifier, raw) == name
        return False

    new_tree, new_raw = parse_c_source(definition)
    declarations = [n for n in new_tree.root_node.named_children if n.type != "comment"]
    if new_tree.root_node.has_error or len(declarations) != 1:
        raise ValueError("replacement must be one complete type declaration")
    declaration = declarations[0]
    candidate = declaration
    if candidate.type == "declaration":
        candidate = candidate.child_by_field_name("type")
    if candidate is None or not named(candidate, new_raw):
        raise ValueError(f"replacement does not define {name!r}")
    tree, raw = parse_c_source(source)

    matches: list[tuple[int, int]] = []
    nodes = _sorted_type_def_nodes(tree.root_node)
    prev_end = -1
    for node in nodes:
        if node.start_byte < prev_end:
            continue
        if named(node, raw):
            prev_end = node.end_byte
            end = node.end_byte
            if (
                node.type != "type_definition"
                and node.next_sibling
                and node.next_sibling.type == ";"
            ):
                end = node.next_sibling.end_byte
            matches.append((int(node.start_byte), int(end)))
    if len(matches) != 1:
        raise ValueError(f"expected one definition of {name!r}, found {len(matches)}")
    start, end = matches[0]
    return (raw[:start] + definition.encode("utf-8", errors="surrogateescape") + raw[end:]).decode(
        "utf-8", errors="surrogateescape"
    )
