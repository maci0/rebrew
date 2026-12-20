"""signature_parser.py – Extract function signatures from C source via tree-sitter.

Walks the AST of a C file and yields ``(function_name, signature_string)``
tuples for each function definition found.  The signature includes the return
type, name, and parameter list, without a trailing semicolon.

Signatures are normalised for Ghidra's CParser: MSVC calling conventions
(``__cdecl``, ``__stdcall``, etc.), ``__declspec``, ``const``/``volatile``
qualifiers, and function-pointer parameters are stripped or simplified.
"""

import logging
import re
from functools import lru_cache
lazy import unicodedata
lazy from collections.abc import Iterator
lazy from pathlib import Path
lazy from typing import Any

lazy from tree_sitter import QueryCursor

lazy from rebrew.c_syntax.parser import (
    get_ts_parser,
    mask_msvc_syntax,
    parse_c_source,
    top_level_body_ranges,
)
lazy from rebrew.c_syntax.parser import (
    walk_tree as walk_tree,
)
lazy from rebrew.utils import detect_source_encoding

log = logging.getLogger(__name__)

_PTR_NOSPACE_RE = re.compile(r"([a-zA-Z0-9_])\*")
_MULTI_SPACE_RE = re.compile(r"  +")
_RBW_RE = re.compile(r"\bRBW_\w+\b")
_NON_NEWLINE_RE = re.compile(r"[^\r\n]")
_BANNED_QUALS = frozenset({"const", "volatile"})
_BANNED_QUALS_BYTES = frozenset({b"const", b"volatile"})
_PROTO_DECL_TYPES = frozenset(
    {"pointer_declarator", "function_declarator", "parenthesized_declarator", "declarator"}
)
_FUNCPTR_WRAPPER_TYPES = frozenset(
    {
        "pointer_declarator",
        "abstract_pointer_declarator",
        "array_declarator",
        "abstract_array_declarator",
    }
)


def _funcptr_param_replacement(param_node: Any, data: bytes) -> str | None:
    """Return ``void * name[dims]`` when *param_node* declares a function pointer, else None."""
    decl = param_node.child_by_field_name("declarator")
    if decl is None:
        return None

    fn_decl: Any = None
    cur: Any = decl
    while cur is not None:
        ctype = cur.type
        if ctype in {"function_declarator", "abstract_function_declarator"}:
            fn_decl = cur
            break
        if ctype in _FUNCPTR_WRAPPER_TYPES:
            cur = cur.child_by_field_name("declarator")
        elif ctype in {"parenthesized_declarator", "abstract_parenthesized_declarator"}:
            next_cur = None
            for c in cur.named_children:
                if c.type != "comment":
                    next_cur = c
                    break
            cur = next_cur
        else:
            break

    if fn_decl is None:
        return None

    inner_decl = fn_decl.child_by_field_name("declarator")
    name: str | None = None
    brackets: list[str] = []

    if inner_decl is not None:
        stack: list[Any] = [inner_decl]
        while stack:
            item = stack.pop()
            if type(item) is str:
                brackets.append(item)
                continue
            itype = item.type
            if itype == "identifier":
                if name is None:
                    name = data[item.start_byte : item.end_byte].decode(
                        "utf-8", errors="surrogateescape"
                    )
                continue
            if itype in {"array_declarator", "abstract_array_declarator"}:
                start: int | None = None
                end: int | None = None
                for child in item.children:
                    ch_type = child.type
                    if ch_type == "[" and start is None:
                        start = int(child.start_byte)
                    elif ch_type == "]" and start is not None:
                        end = int(child.end_byte)
                if start is not None and end is not None:
                    stack.append(data[start:end].decode("utf-8", errors="surrogateescape"))
                sub = item.child_by_field_name("declarator")
                if sub is not None:
                    stack.append(sub)
                continue
            if itype in {"function_declarator", "abstract_function_declarator"}:
                sub = item.child_by_field_name("declarator")
                if sub is not None:
                    stack.append(sub)
                continue
            for child in reversed(item.named_children):
                if child.type != "comment":
                    stack.append(child)

    if name:
        return f"void * {name}{''.join(brackets)}"
    return "void *"


def _normalize_signature(sig: str) -> str:
    """Strip syntax that Ghidra's CParser does not accept (MSVC extensions, const/volatile, function pointers)."""
    if not sig.isascii():
        sig = unicodedata.normalize("NFC", sig)
    if "\r" in sig:
        sig = sig.replace("\r", "")
    # Mask MSVC calling conventions, __declspec, and RBW_* macros with
    # same-length spaces: byte offsets stay aligned, and kept newlines stop
    # ``//`` comments swallowing later code.
    masked = mask_msvc_syntax(sig)
    if "RBW_" in masked:
        masked = _RBW_RE.sub(lambda m: _NON_NEWLINE_RE.sub(" ", m.group(0)), masked)

    probe = masked.rstrip("; \n\t") + ";"
    has_funcptr = masked.count("(") > 1
    needs_ast = has_funcptr or "//" in masked or "const" in masked or "volatile" in masked
    if needs_ast and get_ts_parser() is not None:
        tree, data = parse_c_source(probe)
        edits: list[tuple[int, int, str]] = []
        banned = _BANNED_QUALS_BYTES
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            ntype = node.type
            if ntype == "comment":
                # Drop ``//`` comments (flattened newlines would let them swallow
                # later tokens); keep ``/* ... */``.
                sb = node.start_byte
                if data[sb : sb + 2] == b"//":
                    edits.append((sb, node.end_byte, ""))
                continue
            if ntype in {"string_literal", "char_literal"}:
                continue
            if has_funcptr and ntype == "parameter_declaration":
                replacement = _funcptr_param_replacement(node, data)
                if replacement is not None:
                    edits.append((node.start_byte, node.end_byte, replacement))
                    continue
            if ntype == "type_qualifier":
                sb = node.start_byte
                eb = node.end_byte
                if data[sb:eb] in banned:
                    edits.append((sb, eb, ""))
                    continue
            elif node.child_count == 0:
                sb = node.start_byte
                eb = node.end_byte
                if (eb - sb) in (5, 8) and data[sb:eb] in banned:
                    edits.append((sb, eb, ""))
                continue
            if node.child_count:
                stack.extend(node.children)

        if edits:
            parts: list[bytes] = []
            pos = 0
            for start, end, repl in sorted(edits, key=lambda item: item[0]):
                if start < pos:
                    continue
                parts.append(data[pos:start])
                parts.append(repl.encode("utf-8", errors="surrogateescape"))
                pos = end
            parts.append(data[pos:])
            masked = b"".join(parts).decode("utf-8", errors="surrogateescape")
        else:
            masked = probe
    else:
        masked = probe

    masked = masked.replace("\n", " ")
    sig = _PTR_NOSPACE_RE.sub(r"\1 *", masked) if "*" in masked else masked
    sig = sig.rstrip("; ")
    if "  " in sig:
        sig = _MULTI_SPACE_RE.sub(" ", sig)
    return sig.strip()


@lru_cache(maxsize=16)
def _sig_queries_for_lang(lang: Any) -> tuple[Any, Any]:
    from tree_sitter import Query

    return Query(lang, "(function_definition) @f"), Query(lang, "(declaration) @d")


def _sig_queries() -> tuple[Any, Any]:
    """Return cached tree-sitter queries for function definitions and declarations."""
    pair = get_ts_parser()
    assert pair is not None
    return _sig_queries_for_lang(pair[1])


#: Bounds the blanked-skeleton memo: the signature and prototype extractors
#: each re-parse a file, so the same source blanks identically per pass.
#: Small because keys and values both retain a full source copy; a miss
#: only re-runs the scan.
_BLANK_SIGNATURES_CACHE_MAX = 16


@lru_cache(maxsize=_BLANK_SIGNATURES_CACHE_MAX)
def _blank_bodies_for_signatures(source: str) -> str | None:
    """Blank top-level function bodies and large initializers while keeping headers/prototypes intact."""
    ranges = top_level_body_ranges(source)
    if ranges is None:
        return None
    if not ranges:
        return source
    out: list[str] = []
    last = 0
    for body_start, end, is_init in ranges:
        body = source[body_start:end]
        if is_init:
            if len(body) <= 32 or "," not in body:
                continue
            out.append(source[last:body_start])
            out.append("1")
        else:
            if "#" in body or "extern" in body:
                continue
            out.append(source[last:body_start])
            out.append(" ")
        last = end
    if not out:
        return source
    out.append(source[last:])
    return "".join(out)


def parse_source_from_bytes(
    code_bytes: bytes,
) -> tuple[bytes, str, Any] | None:
    """Parse already-read *code_bytes* into ``(code_bytes, encoding, root)``."""
    if get_ts_parser() is None:
        return None
    encoding = "utf-8" if code_bytes.isascii() else detect_source_encoding(code_bytes)
    raw_str = code_bytes.decode("utf-8", errors="surrogateescape")
    skeleton = _blank_bodies_for_signatures(raw_str) if len(raw_str) > 512 else None
    parse_str = skeleton if skeleton is not None else raw_str
    masked_str = mask_msvc_syntax(parse_str)
    if "RBW_" in masked_str:
        masked_str = _RBW_RE.sub(lambda m: _NON_NEWLINE_RE.sub(" ", m.group(0)), masked_str)
    tree, _ = parse_c_source(masked_str)
    if skeleton is not None and skeleton is not raw_str:
        if tree.root_node.has_error:
            masked_full = mask_msvc_syntax(raw_str)
            if "RBW_" in masked_full:
                masked_full = _RBW_RE.sub(
                    lambda m: _NON_NEWLINE_RE.sub(" ", m.group(0)), masked_full
                )
            tree, _ = parse_c_source(masked_full)
            return code_bytes, encoding, tree.root_node
        return parse_str.encode("utf-8", errors="surrogateescape"), encoding, tree.root_node
    return code_bytes, encoding, tree.root_node


def _parse_source(filepath: Path) -> tuple[bytes, str, Any] | None:
    """Read and parse *filepath* into ``(code_bytes, encoding, root_node)``.

    Returns None when tree-sitter is unavailable or the file cannot be read,
    so every extractor fails the same way instead of one silently yielding.
    """
    if get_ts_parser() is None:
        return None
    try:
        code_bytes = filepath.read_bytes()
    except OSError as exc:
        # Callers read None as "no signatures"; warn so an unreadable file
        # does not vanish silently.
        log.warning("could not read %s for signature extraction: %s", filepath, exc)
        return None
    return parse_source_from_bytes(code_bytes)


def _find_function_name(decl_node: Any, code_bytes: bytes, encoding: str) -> str | None:
    """Iteratively find the first identifier directly inside a function_declarator."""
    stack: list[tuple[Any, bool]] = [(decl_node, False)]
    while stack:
        cur, in_fn_decl = stack.pop()
        ctype = cur.type
        if in_fn_decl and ctype == "identifier":
            raw_name = code_bytes[cur.start_byte : cur.end_byte].decode(encoding, errors="replace")
            return raw_name if raw_name.isascii() else unicodedata.normalize("NFC", raw_name)
        if cur.child_count:
            child_in_fn = ctype == "function_declarator"
            for child in reversed(cur.children):
                stack.append((child, child_in_fn))
    return None


def signatures_from_parsed(parsed: tuple[bytes, str, Any]) -> Iterator[tuple[str, str]]:
    """Yield function-definition signatures from one ``_parse_source`` result."""

    code_bytes, encoding, root = parsed
    fn_query, _ = _sig_queries()

    nodes = QueryCursor(fn_query).captures(root).get("f", ())
    if len(nodes) > 1:
        nodes = sorted(nodes, key=lambda n: (n.start_byte, -n.end_byte))
    prev_end = -1
    for node in nodes:
        if node.start_byte < prev_end:
            continue
        prev_end = node.end_byte
        compound_stmt = None
        decl_node = None

        for child in node.children:
            ch_type = child.type
            if ch_type == "compound_statement":
                compound_stmt = child
            elif ch_type in ("function_declarator", "pointer_declarator", "declaration"):
                decl_node = child

        if not decl_node:
            decl_node = node

        if compound_stmt:
            sig_bytes = code_bytes[node.start_byte : compound_stmt.start_byte].strip()
            # Like read_source_text: CP1252 holes (0x81/…) become U+FFFD
            # rather than raising and dropping the file's signatures.
            sig_str = sig_bytes.decode(encoding, errors="replace")

            name = _find_function_name(decl_node, code_bytes, encoding)
            if name:
                yield name, _normalize_signature(sig_str)


def extract_function_signatures(filepath: Path) -> Iterator[tuple[str, str]]:
    """Parse a C file using tree-sitter and yield (function_name, signature_string).

    Signatures are normalized (MSVC extensions stripped) for Ghidra CParser
    compatibility.  Returns empty if tree-sitter is unavailable or file unreadable.
    """
    parsed = _parse_source(filepath)
    if parsed is None:
        return
    yield from signatures_from_parsed(parsed)


def _is_plain_prototype(node: Any) -> bool:
    """True when *node* is a declaration with a plain function prototype.

    Walk the declarator chain: a function_declarator reached without a
    parenthesized_declarator is a prototype (``int *f(void);`` returns a
    pointer — keep it), while a function-pointer variable or typedef
    (``int (*cb)(void);``) passes through a parenthesized_declarator and is
    skipped — the Ghidra normalization mangles those into plain ``void *``,
    poisoning the context.
    """
    cur = node
    proto_decl_types = _PROTO_DECL_TYPES
    while cur is not None:
        t = cur.type
        if t == "parenthesized_declarator":
            return False
        if t == "function_declarator":
            # Plain unless a parenthesized_declarator (function pointer)
            # nests in the declarator chain outside parameter_list
            # (pointer params inside it are fine).
            next_node = None
            for child in cur.children:
                cty = child.type
                if cty == "parameter_list":
                    continue
                if cty == "parenthesized_declarator":
                    return False
                if cty in {"pointer_declarator", "declarator"}:
                    next_node = child
                    break
            if next_node is None:
                return True
            cur = next_node
            continue
        next_node = None
        for child in cur.children:
            if child.type in proto_decl_types:
                next_node = child
                break
        if next_node is None:
            return False
        cur = next_node
    return False


def prototypes_from_parsed(parsed: tuple[bytes, str, Any]) -> Iterator[str]:
    """Yield prototype signatures from one ``_parse_source`` result."""

    code_bytes, encoding, root = parsed
    _, decl_query = _sig_queries()

    nodes = QueryCursor(decl_query).captures(root).get("d", ())
    if len(nodes) > 1:
        nodes = sorted(nodes, key=lambda n: (n.start_byte, -n.end_byte))
    for node in nodes:
        if _is_plain_prototype(node):
            text = (
                code_bytes[node.start_byte : node.end_byte]
                .decode(encoding, errors="replace")
                .strip()
            )
            yield _normalize_signature(text)


def extract_function_prototypes(filepath: Path) -> Iterator[str]:
    """Parse a C file and yield function prototype signatures.

    Prototypes are declarations without bodies. Normalized identically
    to definitions, so a prototype and a definition deduplicate by text.
    """
    parsed = _parse_source(filepath)
    if parsed is None:
        return
    yield from prototypes_from_parsed(parsed)
