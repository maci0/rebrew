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


#: Bounds the blanked-bytes memo: the separate extractors each re-walk a file,
#: so the same bytes blank identically per call. Small because keys and values
#: both retain a full source copy; a miss only re-runs the scan.
_BLANK_BODIES_CACHE_MAX = 16


_K_TYPEDEF = frozenset({"typedef"})
_K_TYPEDEF_STRUCT = frozenset({"typedef", "struct"})
_K_TYPEDEF_ENUM = frozenset({"typedef", "enum"})
_K_TYPEDEF_BOTH = frozenset({"typedef", "struct", "enum"})
_K_ENUM = frozenset({"enum"})


@lru_cache(maxsize=_BLANK_BODIES_CACHE_MAX)
def _blank_bodies_bytes_inplace(code_bytes: bytes) -> bytes | None:
    """Blank top-level function bodies and large initializers in-place with spaces.

    Preserves exact byte offsets so ``code_bytes[node.start_byte:node.end_byte]``
    slices the original bytes identically. Preserves any block containing
    ``struct``, ``enum``, ``typedef``, or ``#``.
    """
    if b"{" not in code_bytes or (b")" not in code_bytes and b"=" not in code_bytes):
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


def _top_level_type_def_nodes(root: Any, code_bytes: bytes) -> list[Any]:
    """Collect outermost type/struct/enum nodes in document order without a full-AST query.

    Direct top-level ``type_definition`` and ``declaration`` nodes are already
    in ``start_byte`` order; only non-trivial containers (e.g. ``preproc_if``,
    ``linkage_specification``, ``function_definition`` containing a type
    keyword) fall back to :func:`_sorted_type_def_nodes` on that subtree.
    """
    out: list[Any] = []
    append = out.append
    extend = out.extend
    for child in root.named_children:
        ctype = child.type
        if ctype == "type_definition":
            append(child)
        elif ctype == "declaration":
            type_node = child.child_by_field_name("type")
            if type_node is not None and type_node.type in ("struct_specifier", "enum_specifier"):
                append(type_node)
            else:
                sb = child.start_byte
                eb = child.end_byte
                if (
                    code_bytes.find(b"struct", sb, eb) >= 0
                    or code_bytes.find(b"enum", sb, eb) >= 0
                    or code_bytes.find(b"typedef", sb, eb) >= 0
                ):
                    extend(_sorted_type_def_nodes(child))
        elif ctype == "comment":
            continue
        elif ctype in ("struct_specifier", "enum_specifier"):
            append(child)
        else:
            sb = child.start_byte
            eb = child.end_byte
            if (
                code_bytes.find(b"struct", sb, eb) >= 0
                or code_bytes.find(b"enum", sb, eb) >= 0
                or code_bytes.find(b"typedef", sb, eb) >= 0
            ):
                extend(_sorted_type_def_nodes(child))
    return out


def _iter_definition_nodes(
    code_bytes: bytes,
    encoding: str | None,
    *,
    wanted: bytes | None = None,
) -> Iterator[tuple[frozenset[str], str, Any, bytes]]:
    """Yield ``(kinds, text, node, code_bytes)`` for type blocks in *code_bytes*.

    *encoding* is the decode for block text; ``None`` detects it (UTF-8
    fast path, else :func:`detect_source_encoding`). Caller supplies its
    encoding when it already read the bytes (``collect_context`` path).
    """
    if get_ts_parser() is None:
        return
    if wanted is not None:
        if wanted not in code_bytes:
            return
    elif b"typedef" not in code_bytes and b"struct" not in code_bytes and b"enum" not in code_bytes:
        return
    if encoding is None:
        encoding = "utf-8" if code_bytes.isascii() else detect_source_encoding(code_bytes)
    blanked = _blank_bodies_bytes_inplace(code_bytes) if len(code_bytes) > 512 else None
    tree, _ = parse_c_source(blanked if blanked is not None else code_bytes)
    if blanked is not None and tree.root_node.has_error:
        tree, _ = parse_c_source(code_bytes)
    nodes = _top_level_type_def_nodes(tree.root_node, code_bytes)

    wanted_str = wanted.decode("ascii") if wanted is not None else None
    prev_end = -1
    for node in nodes:
        start_b = node.start_byte
        if start_b < prev_end:
            continue
        end_b = node.end_byte
        prev_end = end_b
        if node.has_error:
            continue
        ntype = node.type
        if ntype == "type_definition":
            if (
                wanted_str is not None
                and wanted is not None
                and code_bytes.find(wanted, start_b, end_b) < 0
            ):
                continue
            span = code_bytes[start_b:end_b]
            has_body = b"{" in span
            if b"\x00" in span or (has_body and span.count(b"{") != span.count(b"}")):
                continue
            if has_body:
                has_struct = b"struct" in span
                has_enum = b"enum" in span
                if has_struct and has_enum:
                    kinds = _K_TYPEDEF_BOTH
                elif has_struct:
                    kinds = _K_TYPEDEF_STRUCT
                elif has_enum:
                    kinds = _K_TYPEDEF_ENUM
                else:
                    kinds = _K_TYPEDEF
            else:
                kinds = _K_TYPEDEF
            if wanted_str is not None and wanted_str not in kinds:
                continue
        else:
            kinds = _K_TYPEDEF_STRUCT if ntype == "struct_specifier" else _K_ENUM
            if wanted_str is not None and wanted_str not in kinds:
                continue
            parent = node.parent
            if parent is None or parent.type == "type_definition":
                continue
            if code_bytes.find(b"{", start_b, end_b) < 0:
                continue
            end_byte = end_b
            next_sibling = node.next_sibling
            if next_sibling is not None and next_sibling.type == ";":
                end_byte = next_sibling.end_byte
            span = code_bytes[start_b:end_byte]
            if b"\x00" in span or span.count(b"{") != span.count(b"}"):
                continue
        # Like read_source_text: undefined CP1252 bytes → U+FFFD, not a
        # UnicodeDecodeError skipping the rest of the file.
        yield kinds, span.decode(encoding, errors="replace"), node, code_bytes


def _read_definition_nodes(
    filepath: Path, *, strict: bool = False, wanted: bytes | None = None
) -> Iterator[tuple[frozenset[str], str, Any, bytes]]:
    """Yield :func:`_iter_definition_nodes` over *filepath*'s bytes."""
    try:
        code_bytes = filepath.read_bytes()
    except OSError as exc:
        if strict:
            raise
        logger.warning("cannot read %s for type definitions: %s", filepath, exc)
        return
    yield from _iter_definition_nodes(code_bytes, None, wanted=wanted)


def _definition_blocks(
    filepath: Path, *, strict: bool = False, wanted: bytes | None = None
) -> Iterator[tuple[frozenset[str], str]]:
    """Yield ``(kinds, text)`` for every type block in *filepath* in AST order.

    *kinds* names the extractors a block belongs to: ``struct`` for
    :func:`extract_structs_from_file`, ``typedef`` for
    :func:`extract_type_definitions`, and ``enum`` for
    :func:`extract_enums_from_file`.  One walk classifies every block, so a
    caller that needs all three views does not traverse the tree three times.
    """
    for kinds, text, _node, _code_bytes in _read_definition_nodes(
        filepath, strict=strict, wanted=wanted
    ):
        yield kinds, text


def definition_blocks_from_bytes(
    code_bytes: bytes, encoding: str
) -> Iterator[tuple[frozenset[str], str]]:
    """Type blocks from already-read *code_bytes* (``collect_context`` path)."""
    for kinds, text, _node, _code_bytes in _iter_definition_nodes(code_bytes, encoding):
        yield kinds, text


def extract_named_structs_from_file(filepath: Path, *, strict: bool = False) -> dict[str, str]:
    """Map typedef-struct names in *filepath* to their raw definition text in one parse."""
    from rebrew.c_syntax.parser import node_text

    out: dict[str, str] = {}
    for kinds, definition, node, code_bytes in _read_definition_nodes(
        filepath, strict=strict, wanted=b"struct"
    ):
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
    wanted_bytes = None if all_type_defs else keyword
    for kinds, text in _definition_blocks(filepath, strict=strict, wanted=wanted_bytes):
        if wanted in kinds:
            yield text


def extract_type_blocks(
    filepath: Path, *, strict: bool = False, code_bytes: bytes | None = None
) -> tuple[list[str], list[str], list[str]]:
    """Struct, typedef and enum blocks from one walk over *filepath*.

    Returns ``(structs, typedefs, enums)``.  Each list matches what
    :func:`extract_structs_from_file`, :func:`extract_type_definitions` and
    :func:`extract_enums_from_file` yield individually, so concatenating them
    in that order gives the same blocks as three separate passes.

    *code_bytes*, when given, is used instead of reading *filepath* again;
    bulk callers that already read the file pass it so the file is read once.
    """
    structs: list[str] = []
    typedefs: list[str] = []
    enums: list[str] = []
    blocks = (
        definition_blocks_from_bytes(
            code_bytes, "utf-8" if code_bytes.isascii() else detect_source_encoding(code_bytes)
        )
        if code_bytes is not None
        else _definition_blocks(filepath, strict=strict)
    )
    for kinds, text in blocks:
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


def _type_definition_name(node: Any, raw: bytes) -> str | None:
    """Return the typedef declarator name or struct/enum tag name for *node*."""
    from rebrew.c_syntax.parser import node_text

    if node.type == "type_definition":
        declarator = node.child_by_field_name("declarator")
        if declarator is not None:
            return node_text(declarator, raw)
        return None
    if node.type in {"struct_specifier", "enum_specifier"}:
        identifier = node.child_by_field_name("name")
        if identifier is not None:
            return node_text(identifier, raw)
        return None
    return None


def validate_type_replacement(name: str, definition: str) -> None:
    """Validate that *definition* is a single complete type declaration for *name*.

    Raises ValueError when *definition* fails to parse, contains multiple
    declarations, or does not define *name*.
    """
    new_tree, new_raw = parse_c_source(definition)
    declarations = [n for n in new_tree.root_node.named_children if n.type != "comment"]
    if new_tree.root_node.has_error or len(declarations) != 1:
        raise ValueError("replacement must be one complete type declaration")
    candidate = declarations[0]
    if candidate.type == "declaration":
        candidate = candidate.child_by_field_name("type")
    if candidate is None or _type_definition_name(candidate, new_raw) != name:
        raise ValueError(f"replacement does not define {name!r}")


def type_definition_spans(source: str) -> dict[str, list[tuple[int, int]]]:
    """Map every named typedef/struct/enum definition in *source* to its byte spans.

    Matches the outermost-first selection of :func:`replace_type_definition`
    for each name independently, so a ``typedef struct Foo { ... } Bar;``
    records both ``"Bar"`` (the full typedef span) and ``"Foo"`` (the inner
    specifier span).
    """
    tree, raw = parse_c_source(source)
    nodes = _sorted_type_def_nodes(tree.root_node)
    spans: dict[str, list[tuple[int, int]]] = {}
    prev_end_by_name: dict[str, int] = {}
    for node in nodes:
        name = _type_definition_name(node, raw)
        if name is None:
            continue
        start = int(node.start_byte)
        if start < prev_end_by_name.get(name, -1):
            continue
        end = int(node.end_byte)
        prev_end_by_name[name] = end
        if node.type != "type_definition" and node.next_sibling and node.next_sibling.type == ";":
            end = int(node.next_sibling.end_byte)
        spans.setdefault(name, []).append((start, end))
    return spans


def replace_type_definition(source: str, name: str, definition: str) -> str:
    """Replace a single named typedef or struct/enum definition through the C AST.

    Both the replacement and the selected definition must be unambiguous.
    Multiple declarations or malformed replacement text raise ValueError.
    """
    validate_type_replacement(name, definition)
    raw = source.encode("utf-8", errors="surrogateescape")
    matches = type_definition_spans(source).get(name, ())
    if len(matches) != 1:
        raise ValueError(f"expected one definition of {name!r}, found {len(matches)}")
    start, end = matches[0]
    return (raw[:start] + definition.encode("utf-8", errors="surrogateescape") + raw[end:]).decode(
        "utf-8", errors="surrogateescape"
    )
