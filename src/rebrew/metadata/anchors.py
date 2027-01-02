"""Address-only source anchors bound to the next declaration by syntax."""

from __future__ import annotations

import functools
import re
import threading
from collections import Counter, OrderedDict
from dataclasses import dataclass
lazy from string import Template
lazy from typing import Any

lazy from rebrew.c_syntax.parser import (
    blank_top_level_bodies,
    comment_nodes,
    find_c_function_definitions,
    find_extern_variables,
    function_signatures,
    mask_msvc_syntax,
    parse_c_source,
    recall_source_value,
    store_source_value,
)
lazy from rebrew.c_syntax.parser import (
    find_function_name_in_node as _find_function_name_in_node,
)
lazy from rebrew.config import (
    ADDRESS_COMMENT_BODY_MAX_CHARS,
    DEFAULT_ADDRESS_COMMENT_REGEX,
    DEFAULT_ADDRESS_COMMENTS,
    AddressCommentFormat,
    check_address_comment_pattern,
)
lazy from rebrew.fact_cache import command_facts
lazy from rebrew.metadata import pascal
lazy from rebrew.metadata.document import nfc_module
lazy from rebrew.metadata.pascal import pascal_syntax
lazy from rebrew.utils import split_source_lines, within_char_limit

_VA_RE = re.compile(r"0x[0-9a-fA-F]+")
_VA_FAST_MATCH = re.compile(r"0x0*([0-9a-fA-F]{1,16})\Z").match


def _anchor_va(address: str) -> int | None:
    """Anchor *address* as an int, or ``None`` when no consumer can hold it.

    VAs past the signed-64-bit bound (16 significant hex digits, the
    ``cli.parse_va`` limit) would mint a TOML key ``parse_metadata_key``
    refuses on reload.  Zero padding of any length stays valid.
    """
    match = _VA_FAST_MATCH(address)
    if match is None:
        return None
    return int(match.group(1), 16)


#: Default ``ADDRESS: MODULE 0xVA`` byte scan (module capture). Shared by
#: unindexed-source filters so each status/depgraph/cmake pass compiles once.
ADDRESS_BYTES_MODULE_RE = re.compile(rb"ADDRESS:\s+(\S+)\s+0[xX][0-9a-fA-F]+")
#: Same pattern with a VA capture for orphan live-set scans.
ADDRESS_BYTES_MODULE_VA_RE = re.compile(rb"ADDRESS:\s+(\S+)\s+0[xX]([0-9a-fA-F]+)")


# One dialect per project: compile/parse once, not per file.
_anchor_pattern = functools.lru_cache(maxsize=16)(re.compile)
_address_template = functools.lru_cache(maxsize=16)(Template)


#: Metadata tags that may not appear as ``KEY: value`` comments.  Module scope
#: keeps the ~40-entry set out of every per-file call; ``metadata_comments``
#: runs once per source in anchor discovery.
_RESERVED_METADATA_KEYS = frozenset(
    {
        "ORIGIN",
        "NAME",
        "TYPE",
        "KIND",
        "FILE",
        "MODULE",
        "VA",
        "STORAGE_KIND",
        "BACKING",
        "LINK_SYMBOL",
        "FUNCTION",
        "STUB",
        "LIBRARY",
        "GLOBAL",
        "DATA",
        "VTABLE",
        "STRING",
        "SUPPORT",
        "STATUS",
        "STATUS_HISTORY",
        "BINDING_HISTORY",
        "SIZE",
        "CFLAGS",
        "TOOLCHAIN",
        "BLOCKER",
        "BLOCKER_DELTA",
        "SOURCE",
        "NOTE",
        "GHIDRA",
        "ANALYSIS",
        "SKIP",
        "GLOBALS",
        "LOCALS",
        "COMMENTS",
        "PROVE_CONSTRAINTS",
        "ORIGINS",
        "VERIFICATION",
        "UPDATED_BY",
        "UPDATED_AT",
        "STRUCT",
        "CALLERS",
        "SECTION",
        "SYMBOL",
        "PROTOTYPE",
    }
)


# A reported comment's body starts with a reserved key and a colon, so a
# source without any ``KEY:`` text has none and is not parsed. Scanning for
# ``:`` with ``str.find`` (C memchr) and checking the preceding ``[A-Z_]`` run
# against ``_RESERVED_METADATA_KEYS`` is ~13x faster than a 44-branch regex.
def _has_reserved_key_colon(source: str) -> bool:
    keys = _RESERVED_METADATA_KEYS
    find = source.find
    pos = find(":")
    while pos >= 0:
        if pos >= 2 and "A" <= source[pos - 1] <= "Z":
            if pos >= 7 and source[pos - 7 : pos] == "ADDRESS":
                pos = find(":", pos + 1)
                continue
            start = pos - 1
            while start > 0 and ("A" <= source[start - 1] <= "Z" or source[start - 1] == "_"):
                start -= 1
            if pos - start >= 2 and source[start:pos] in keys:
                return True
        pos = find(":", pos + 1)
    return False


_SYMBOL_COMMENT_RE = re.compile(r"SYMBOL:\s+(?P<symbol>\S+)")


@dataclass(frozen=True, slots=True)
class AddressAnchor:
    """An address and the declaration it immediately precedes; no stored state."""

    module: str
    va: int
    line: int
    definition_line: int
    name: str
    kind: str
    prototype: str = ""
    symbol: str = ""


def address_comment(module: str, va: int, *, syntax: AddressCommentFormat | None = None) -> str:
    """Render an address-only comment using the selected dialect (default C89)."""
    syntax = syntax or DEFAULT_ADDRESS_COMMENTS
    if not module or any(c.isspace() for c in module) or any(c in module for c in "/*{}()"):
        raise ValueError("an address anchor needs one target module name")
    if va < 0:
        raise ValueError("an address anchor cannot have a negative address")
    return _address_template(syntax.render_template).substitute(
        module=nfc_module(module), va=f"0x{va:08x}"
    )


def _function_declarations(source: str) -> dict[int, list[tuple[str, str, str]]]:
    """Index C function definitions by their first source line."""
    declarations: dict[int, list[tuple[str, str, str]]] = {}
    prototypes = function_signatures(source)
    functions = find_c_function_definitions(source)
    counts = Counter(name for name, _ in functions) if len(functions) != len(prototypes) else {}
    for name, line in functions:
        signatures = (
            function_signatures(source, line=line) if counts.get(name, 0) > 1 else prototypes
        )
        declarations.setdefault(line, []).append((name, "FUNCTION", signatures.get(name, "")))
    return declarations


def _add_variable_declarations(
    source: str, declarations: dict[int, list[tuple[str, str, str]]]
) -> None:
    """Merge file-scope variable declarations/definitions into *declarations*."""
    for var in find_extern_variables(source, include_definitions=True):
        declarations.setdefault(var.line, []).append((var.name, "DATA", ""))


def _declarations(source: str) -> dict[int, list[tuple[str, str, str]]]:
    """Index existing AST declaration inventories by their first source line."""
    declarations = _function_declarations(source)
    _add_variable_declarations(source, declarations)
    return declarations


_TOP_COMMENT_CONTAINERS: frozenset[str] = frozenset(
    {
        "translation_unit",
        "preproc_if",
        "preproc_ifdef",
        "preproc_elif",
        "preproc_elifdef",
        "preproc_else",
        "linkage_specification",
        "declaration_list",
        "ERROR",
    }
)


def _top_level_comments_and_fns(tree: Any) -> tuple[list[tuple[int, int]], list[Any], bool]:
    """Return top-level comment spans, function definitions, and bare-block flag in one walk."""
    spans: list[tuple[int, int]] = []
    fn_nodes: list[Any] = []
    has_top_compound = False
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        kind = node.type
        if kind == "comment":
            spans.append((node.start_byte, node.end_byte))
        elif kind == "function_definition":
            fn_nodes.append(node)
        elif kind in _TOP_COMMENT_CONTAINERS:
            stack.extend(reversed(node.named_children))
        elif kind == "compound_statement":
            has_top_compound = True
    return spans, fn_nodes, has_top_compound


def _declarations_from_fn_nodes(
    source: str,
    src: bytes,
    fn_nodes: list[Any],
    target_lines: set[int],
) -> dict[int, list[tuple[str, str, str]]]:
    """Build function declarations directly from error-free AST nodes without re-parsing."""
    declarations: dict[int, list[tuple[str, str, str]]] = {}
    # (name, line) -> first start byte, ordered as find_c_function_definitions orders its memo.
    sites: dict[tuple[str, int], int] = {}
    sigs: dict[tuple[int, str], str] = {}
    for node in fn_nodes:
        declarator = node.child_by_field_name("declarator")
        if declarator is None:
            continue
        name = _find_function_name_in_node(declarator, src)
        if not name:
            continue
        node_line = node.start_point[0] + 1
        sites.setdefault((name, node_line), node.start_byte)
        if node_line in target_lines and (node_line, name) not in sigs:
            body = node.child_by_field_name("body")
            if body is not None:
                text = src[node.start_byte : body.start_byte].decode(
                    "utf-8", errors="surrogateescape"
                )
                sigs[node_line, name] = " ".join(text.split())
    ordered = sorted(sites, key=lambda site: (site[1], sites[site], site[0]))
    for name, node_line in ordered:
        declarations.setdefault(node_line, []).append(
            (name, "FUNCTION", sigs.get((node_line, name), ""))
        )
    if ordered:
        store_source_value("function_definitions_memo", source, tuple(ordered))
    return declarations


# Reused by function/data scans and related targets; retain values, never ASTs.
# The character cap must exceed a project's anchored sources: a command that
# reads every source several times (recommend, catalog) evicts each entry
# before its next pass when the working set is larger. A 3,094-file project
# held 9.8 MB of anchored source against the former 8 MiB cap.
_ANCHOR_CACHE: OrderedDict[tuple[str, AddressCommentFormat], tuple[AddressAnchor, ...]] = (
    OrderedDict()
)
_ANCHOR_CACHE_CHARS = 0
_ANCHOR_CACHE_MAX_CHARS = 32 * 1024 * 1024
_ANCHOR_CACHE_MAX_ENTRIES = 8192
_ANCHOR_LOCK = threading.RLock()
#: Parses this process ran before it consults the stored facts: opening them
#: costs about 40 parses, so a command reading a few sources never does.
_ANCHOR_FACTS_MIN_PARSES = 40
_ANCHOR_PARSES = 0


def clear_anchor_cache() -> None:
    """Drop every retained anchor result."""
    global _ANCHOR_CACHE_CHARS
    with _ANCHOR_LOCK:
        _ANCHOR_CACHE.clear()
        _ANCHOR_CACHE_CHARS = 0


def parse_address_anchors(
    source: str, *, syntax: AddressCommentFormat | None = None
) -> list[AddressAnchor]:
    """Bind optional ADDRESS comments to declarations, cached by complete content.

    Results are immutable records returned in a fresh list. Edits invalidate by
    content; invalid input is never cached. Retention is bounded by characters
    and entries so repeated scans do not retain unbounded source or AST state.
    """
    global _ANCHOR_CACHE_CHARS
    if syntax is None:
        syntax = DEFAULT_ADDRESS_COMMENTS
        if "ADDRESS:" not in source:
            return []
    elif syntax.regex == DEFAULT_ADDRESS_COMMENT_REGEX:
        if "ADDRESS:" not in source:
            return []
    else:
        check_address_comment_pattern(syntax.regex)
    key = (source, syntax)
    with _ANCHOR_LOCK:
        cached = _ANCHOR_CACHE.get(key)
        if cached is not None:
            _ANCHOR_CACHE.move_to_end(key)
            return list(cached)
    result = _persisted_anchors(source, syntax)
    _refuse_same_module_stack(result)
    if len(source) <= _ANCHOR_CACHE_MAX_CHARS:
        with _ANCHOR_LOCK:
            if key not in _ANCHOR_CACHE:
                _ANCHOR_CACHE[key] = tuple(result)
                _ANCHOR_CACHE_CHARS += len(source)
                while (
                    len(_ANCHOR_CACHE) > _ANCHOR_CACHE_MAX_ENTRIES
                    or _ANCHOR_CACHE_CHARS > _ANCHOR_CACHE_MAX_CHARS
                ):
                    evicted, _ = _ANCHOR_CACHE.popitem(last=False)
                    _ANCHOR_CACHE_CHARS -= len(evicted[0])
    return result


def _persisted_anchors(source: str, syntax: AddressCommentFormat) -> list[AddressAnchor]:
    """:func:`_parse_address_anchors` through the command's stored facts."""
    global _ANCHOR_PARSES
    if _ANCHOR_PARSES < _ANCHOR_FACTS_MIN_PARSES:
        _ANCHOR_PARSES += 1
        return _parse_address_anchors(source, syntax)
    key = f"{syntax.style}\0{syntax.regex}\0{source}".encode("utf-8", errors="surrogateescape")
    computed: list[AddressAnchor] | None = None

    def _compute() -> list[tuple[str, int, int, int, str, str, str, str]]:
        nonlocal computed
        computed = _parse_address_anchors(source, syntax)
        return [
            (a.module, a.va, a.line, a.definition_line, a.name, a.kind, a.prototype, a.symbol)
            for a in computed
        ]

    rows = command_facts("anchors", __file__, pascal.__file__).get(key, _compute)
    return computed if computed is not None else [AddressAnchor(*row) for row in rows]


def _refuse_same_module_stack(anchors: list[AddressAnchor]) -> None:
    """Refuse two same-module anchors on one data declaration.

    A function body may stack one module's anchors (identical copies at several
    VAs); a variable has one address per target.
    """
    if len(anchors) <= 1:
        return
    seen: dict[tuple[str, int], AddressAnchor] = {}
    symbols: dict[tuple[str, int], str] = {}
    for anchor in anchors:
        if anchor.kind == "FUNCTION":
            if (
                anchor.symbol
                and symbols.setdefault((anchor.module, anchor.va), anchor.symbol) != anchor.symbol
            ):
                raise ValueError(
                    f"line {anchor.line}: conflicting SYMBOL comments for {anchor.module} 0x{anchor.va:x}"
                )
            continue
        first = seen.setdefault((anchor.module, anchor.definition_line), anchor)
        if first is not anchor:
            raise ValueError(
                f"line {first.line}: {anchor.module} anchors 0x{first.va:x} (line {first.line}) "
                f"and 0x{anchor.va:x} (line {anchor.line}) both bind {anchor.name!r} at line "
                f"{anchor.definition_line}; put each address directly above its own declaration"
            )


def _scan_anchor_comments(
    src: bytes,
    comments: list[tuple[int, int]],
    pattern: Any,
    *,
    is_default: bool = False,
) -> list[tuple[str, int, int, int, int]]:
    pending: list[tuple[str, int, int, int, int]] = []
    # Comment spans come back in source order (sorted query, or the Delphi
    # scan). Advance the line on every span, skipped ones included, so a later
    # address is not counted from a cursor past its start.
    line_cursor = 0
    line_number = 1
    for comment_idx, (start_byte, end_byte) in enumerate(comments):
        if is_default and src.find(b"ADDRESS:", start_byte, end_byte) < 0:
            continue
        line_number += src.count(b"\n", line_cursor, start_byte)
        line_cursor = start_byte
        comment = src[start_byte:end_byte].decode("utf-8", errors="surrogateescape")
        if comment.startswith("//"):
            comment = comment.removesuffix("\r")
        body = comment_body(comment)
        # Counted in NFC code points: an NFD body otherwise reads as twice
        # its character count and is refused as over-long.
        match = (
            pattern.fullmatch(body)
            if (body.isascii() and len(body) <= ADDRESS_COMMENT_BODY_MAX_CHARS)
            or within_char_limit(body, ADDRESS_COMMENT_BODY_MAX_CHARS)
            else None
        )
        if match is None and not body.startswith("ADDRESS:"):
            continue
        line = line_number
        start = src.rfind(b"\n", 0, start_byte) + 1
        end = src.find(b"\n", end_byte)
        end = len(src) if end < 0 else end
        if (
            match is None
            or "\n" in comment
            or "\r" in comment
            or src[start:start_byte].strip()
            or src[end_byte:end].strip()
        ):
            raise ValueError(f"line {line}: expected a full-line ADDRESS: MODULE 0xVA comment")
        module, address = match["module"], match["va"]
        va = _anchor_va(address) if address else None
        if not module or any(c.isspace() for c in module) or va is None:
            raise ValueError(f"line {line}: expected module and hexadecimal va captures")
        pending.append((nfc_module(module), va, line, end_byte, comment_idx))
    return pending


def _single_declaration(
    declarations: dict[int, list[tuple[str, str, str]]], line: int, target_line: int
) -> tuple[str, str, str]:
    choices = declarations.get(target_line, [])
    if len(choices) != 1:
        raise ValueError(f"line {line}: address must precede exactly one declaration")
    return choices[0]


_C_HEADER_KEYWORDS = frozenset(
    {
        "auto",
        "break",
        "case",
        "char",
        "const",
        "continue",
        "default",
        "do",
        "double",
        "else",
        "enum",
        "extern",
        "float",
        "for",
        "goto",
        "if",
        "inline",
        "int",
        "long",
        "register",
        "restrict",
        "return",
        "short",
        "signed",
        "sizeof",
        "static",
        "struct",
        "switch",
        "typedef",
        "union",
        "unsigned",
        "void",
        "volatile",
        "while",
        "__declspec",
        "__attribute__",
        "__asm",
        "_asm",
        "asm",
    }
)


_TRAILING_IDENT_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*\Z")
_TRAILING_IDENT_SEARCH = _TRAILING_IDENT_RE.search
_BAD_DATA_DECL_SEARCH = re.compile(r"/[*/]|[(){},\[\]\"'#:]").search
_BAD_DATA_TYPE_SEARCH = re.compile(r"typedef|struct|union|enum|__declspec|__attribute").search
_OPERATOR_SEARCH = re.compile(r"\boperator\b").search
_WS_OR_SLASH = frozenset(" \t\r\v\f\n/")


_FAST_C_HEADER_MATCH = re.compile(
    r"([A-Za-z_][^()=:\[\]\n\r\t/\"'#}]*?[\s*])([A-Za-z_][A-Za-z0-9_]*)[ \t]*\([^()=:/\"'#}]*\)[ \t]*"
).match


def _simple_c_function_header(header: str) -> tuple[str, str] | None:
    """Extract ``(name, normalized_signature)`` for a trivial standard C function header.

    Returns ``None`` on any complexity (nested parens, function-pointer return
    types, attributes/``__declspec``, K&R parameter declarations, trailing
    qualifiers, macros with parens, or non-identifier tokens before ``(``) so
    the caller falls back to tree-sitter.
    """
    m = _FAST_C_HEADER_MATCH(header)
    if m is not None and m.end() == len(header):
        name = m.group(2)
        if name in _C_HEADER_KEYWORDS:
            return None
        ret_part = m.group(1)
        if "__declspec" in ret_part or "__attribute" in ret_part:
            return None
        if "  " not in header and "\n" not in header and "\t" not in header and "\r" not in header:
            return name, header.strip()
        return name, " ".join(header.split())
    lp = header.find("(")
    if lp <= 0 or header.find("(", lp + 1) >= 0:
        return None
    rp = header.find(")", lp + 1)
    if rp < 0 or header.find(")", rp + 1) >= 0:
        return None
    if "=" in header or ":" in header:
        return None
    if rp + 1 < len(header) and header[rp + 1 :].strip():
        return None
    before = header[:lp].rstrip()
    if not before:
        return None
    # Identifier immediately preceding '('.
    ident_match = _TRAILING_IDENT_SEARCH(before)
    if ident_match is None:
        return None
    name = ident_match.group(0)
    if name in _C_HEADER_KEYWORDS:
        return None
    ret_part = before[: ident_match.start()].strip()
    if (
        not ret_part
        or "[" in ret_part
        or "]" in ret_part
        or "__declspec" in ret_part
        or "__attribute" in ret_part
    ):
        return None
    return name, " ".join(header.split())


_FAST_ANCHOR_BODY_MATCH = re.compile(r"ADDRESS:\s+([\x21-\x7e]+)\s+0x0*([0-9a-fA-F]{1,16})\Z").match
_FAST_ANCHOR_LINE_MATCH = re.compile(
    r"[ \t]*(?:/\*[ \t]*ADDRESS:[ \t]+([\x21-\x7e]+)[ \t]+0x0*([0-9a-fA-F]{1,16})[ \t]*\*/"
    r"|//[ \t]*ADDRESS:[ \t]+([\x21-\x7e]+)[ \t]+0x0*([0-9a-fA-F]{1,16}))[ \t\r]*"
).match
_WS_COMMENT_MATCH = re.compile(r"(?:[ \t\r\v\f\n]+|//[^\n]*(?:\n|\Z)|/\*[\s\S]*?\*/)*").match
_CPP_NON_FUNC_KEYWORDS = _C_HEADER_KEYWORDS | frozenset(
    {
        "catch",
        "class",
        "delete",
        "namespace",
        "new",
        "operator",
        "private",
        "protected",
        "public",
        "template",
        "throw",
        "try",
        "using",
    }
)

_CPP_OPERATOR_TOKENS: tuple[str, ...] = (
    "new[]",
    "delete[]",
    "new",
    "delete",
    "<<=",
    ">>=",
    "<=>",
    "->*",
    "->",
    "++",
    "--",
    "<<",
    ">>",
    "<=",
    ">=",
    "==",
    "!=",
    "&&",
    "||",
    "+=",
    "-=",
    "*=",
    "/=",
    "%=",
    "^=",
    "&=",
    "|=",
    "()",
    "[]",
    "+",
    "-",
    "*",
    "/",
    "%",
    "^",
    "&",
    "|",
    "~",
    "!",
    "=",
    "<",
    ">",
    ",",
)

_CPP_FORBIDDEN_RET_HEADS = frozenset(
    {"namespace", "typedef", "using", "return", "goto", "case", "else", "do"}
)
_CPP_QUAL_PREFIX = r"(?:[A-Za-z_][A-Za-z0-9_]*(?:\s*<[^<>]*>)?\s*::\s*)"
_CPP_DTOR_RE = re.compile(rf"(?P<qual>{_CPP_QUAL_PREFIX}*)~(?P<dtor>[A-Za-z_][A-Za-z0-9_]*)\Z")
_CPP_IDENT_RE = re.compile(rf"(?P<qual>{_CPP_QUAL_PREFIX}*)(?P<ident>[A-Za-z_][A-Za-z0-9_]*)\Z")
_CPP_OPERATOR_KW_RE = re.compile(rf"\b(?P<qual>{_CPP_QUAL_PREFIX}*)operator\b")
_CPP_OP_TRAILING_QUAL_RE = re.compile(r"^(?:const|volatile|override|final|noexcept)\b")


def _strip_c_comments(text: str) -> str:
    """Replace ``/* ... */`` and ``// ...`` comments with spaces outside string literals."""
    if "/*" not in text and "//" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == quote:
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            if nl < 0:
                out.append(" ")
                break
            out.append("\n")
            i = nl + 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end < 0:
                out.append(" ")
                break
            out.append(" ")
            i = end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _skip_balanced(text: str, pos: int, open_ch: str, close_ch: str) -> int:
    """Return the index immediately after the matching ``close_ch``, or ``-1``."""
    depth = 0
    i = pos
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _normalize_cpp_qual(qual: str) -> str:
    return re.sub(r"\s*::\s*", "::", qual.strip())


def _match_cpp_operator_token(text: str, pos: int) -> tuple[str, int] | None:
    """Match a C++ overloadable operator symbol at *pos* in *text*."""
    n = len(text)
    while pos < n and text[pos].isspace():
        pos += 1
    for word in ("new", "delete"):
        if text.startswith(word, pos):
            bracket = pos + len(word)
            while bracket < n and text[bracket].isspace():
                bracket += 1
            if text.startswith("[]", bracket):
                return word + "[]", bracket + 2
    for tok in _CPP_OPERATOR_TOKENS:
        if text.startswith(tok, pos):
            end = pos + len(tok)
            if tok in ("new", "delete") and end < n and (text[end].isalnum() or text[end] == "_"):
                continue
            return tok, end
    return None


def _validate_cpp_trailing_suffix(suffix: str) -> bool:
    """Return True if *suffix* is a valid C++ post-parameter function qualifier/initializer list."""
    i = 0
    n = len(suffix)
    while i < n:
        while i < n and suffix[i].isspace():
            i += 1
        if i >= n:
            return True
        if suffix[i] == ":" and (i + 1 >= n or suffix[i + 1] != ":"):
            # Constructor member initializer list: `: base(x), field(y)`
            return bool(suffix[i + 1 :].strip())
        if suffix.startswith("->", i):
            # Trailing return type: `-> RetType`
            rest = suffix[i + 2 :].strip()
            return bool(rest) and "=" not in rest
        if suffix.startswith("&&", i):
            i += 2
            continue
        if suffix[i] == "&":
            i += 1
            continue
        m = _CPP_OP_TRAILING_QUAL_RE.match(suffix[i:])
        if m is not None:
            word = m.group(0)
            i += len(word)
            if word == "noexcept":
                j = i
                while j < n and suffix[j].isspace():
                    j += 1
                if j < n and suffix[j] == "(":
                    end = _skip_balanced(suffix, j, "(", ")")
                    if end < 0:
                        return False
                    i = end
            continue
        if suffix.startswith("throw", i) and (
            i + 5 >= n or not (suffix[i + 5].isalnum() or suffix[i + 5] == "_")
        ):
            j = i + 5
            while j < n and suffix[j].isspace():
                j += 1
            if j < n and suffix[j] == "(":
                end = _skip_balanced(suffix, j, "(", ")")
                if end < 0:
                    return False
                i = end
                continue
            return False
        if suffix.startswith("__attribute__", i) or suffix.startswith("__attribute", i):
            j = suffix.find("(", i)
            if j < 0:
                return False
            end = _skip_balanced(suffix, j, "(", ")")
            if end < 0:
                return False
            i = end
            continue
        return False
    return True


def _cpp_function_header(header: str) -> tuple[str, str] | None:
    """Extract ``(name, normalized_signature)`` for a C++ function/method definition header.

    Supports qualified methods (``Class::method``), constructors, destructors
    (``Class::~Class``), overloaded and conversion operators (``Class::operator=``,
    ``Class::operator()``, ``operator==``), ``const``/``noexcept``/``override``
    qualifiers, constructor member initializer lists, template return types, and
    reference/pointer return types.
    """
    cleaned = _strip_c_comments(header).strip()
    if not cleaned or ";" in cleaned or "#" in cleaned:
        return None
    raw_sig = " ".join(cleaned.split())

    idx = 0
    n = len(cleaned)
    # Strip optional leading `template <...>` clauses.
    while cleaned.startswith("template", idx) and (
        idx + 8 < n and not (cleaned[idx + 8].isalnum() or cleaned[idx + 8] == "_")
    ):
        j = idx + 8
        while j < n and cleaned[j].isspace():
            j += 1
        if j >= n or cleaned[j] != "<":
            return None
        end = _skip_balanced(cleaned, j, "<", ">")
        if end < 0:
            return None
        idx = end
        while idx < n and cleaned[idx].isspace():
            idx += 1

    # Strip optional leading `extern "C"` linkage specifier on a single function.
    if cleaned.startswith("extern", idx):
        m_ext = re.match(r'extern\s+"[^"]+"\s+', cleaned[idx:])
        if m_ext is not None:
            idx += m_ext.end()

    s = cleaned[idx:]
    sn = len(s)
    # Locate the parameter list `(...)`, skipping `operator()`, attributes, and `<...>`.
    lp = -1
    i = 0
    while i < sn:
        ch = s[i]
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < sn:
                if s[i] == "\\" and i + 1 < sn:
                    i += 2
                    continue
                if s[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if (
            ch == "o"
            and s.startswith("operator", i)
            and (i == 0 or not (s[i - 1].isalnum() or s[i - 1] == "_"))
            and (i + 8 >= sn or not (s[i + 8].isalnum() or s[i + 8] == "_"))
        ):
            op_match = _match_cpp_operator_token(s, i + 8)
            if op_match is not None:
                i = op_match[1]
                continue
            i += 8
            continue
        if (s.startswith("__attribute__", i) or s.startswith("__declspec", i)) and (
            i == 0 or not (s[i - 1].isalnum() or s[i - 1] == "_")
        ):
            j = s.find("(", i)
            if j >= 0:
                end = _skip_balanced(s, j, "(", ")")
                if end < 0:
                    return None
                i = end
                continue
        if ch == "<":
            end = _skip_balanced(s, i, "<", ">")
            if end > 0:
                i = end
                continue
        if ch == "(":
            lp = i
            break
        i += 1
    if lp <= 0:
        return None
    rp = _skip_balanced(s, lp, "(", ")")
    if rp < 0:
        return None
    if not _validate_cpp_trailing_suffix(s[rp:]):
        return None

    before = s[:lp].rstrip()
    if not before or "}" in before:
        return None

    # Mask the contents of balanced template lists while retaining original spans.
    name_text = list(before)
    i = 0
    while i < len(before):
        if before[i] == "<":
            end = _skip_balanced(before, i, "<", ">")
            if end > i:
                name_text[i + 1 : end - 1] = " " * (end - i - 2)
                i = end
                continue
        i += 1
    name_text = "".join(name_text)

    # 1. Check for `operator` (overloaded or conversion operator) at the end of `before`.
    op_matches = list(_CPP_OPERATOR_KW_RE.finditer(name_text))
    if op_matches:
        last_op = op_matches[-1]
        qual = _normalize_cpp_qual(before[last_op.start("qual") : last_op.end("qual")])
        op_rest = before[last_op.end() :].strip()
        if not op_rest:
            return None
        tok_match = _match_cpp_operator_token(op_rest, 0)
        if tok_match is not None and tok_match[1] == len(op_rest):
            tok = tok_match[0]
            ret_part = before[: last_op.start()].strip()
            if not ret_part or "=" in ret_part:
                return None
            if ret_part.split()[0] in _CPP_FORBIDDEN_RET_HEADS:
                return None
            sep = " " if tok in ("new", "delete", "new[]", "delete[]") else ""
            return f"{qual}operator{sep}{tok}", raw_sig
        # Conversion operator (e.g. `Foo::operator bool` or `operator const char*`).
        conv_type = " ".join(op_rest.split())
        if "=" in conv_type or not conv_type:
            return None
        return f"{qual}operator {conv_type}", raw_sig

    # 2. Check for destructor: `[Class::]~Class`.
    dtor_match = _CPP_DTOR_RE.search(name_text)
    if dtor_match is not None:
        start = dtor_match.start()
        if start == 0 or not (before[start - 1].isalnum() or before[start - 1] == "_"):
            ret_part = before[:start].strip()
            if "=" in ret_part:
                return None
            qual = _normalize_cpp_qual(before[dtor_match.start("qual") : dtor_match.end("qual")])
            return f"{qual}~{dtor_match.group('dtor')}", raw_sig

    # 3. Qualified or unqualified identifier: `[ns::][Class::]method` or `Class::Class`.
    ident_match = _CPP_IDENT_RE.search(name_text)
    if ident_match is None:
        return None
    start = ident_match.start()
    if start > 0 and (before[start - 1].isalnum() or before[start - 1] == "_"):
        return None
    ident = ident_match.group("ident")
    if ident in _CPP_NON_FUNC_KEYWORDS:
        return None
    qual = _normalize_cpp_qual(before[ident_match.start("qual") : ident_match.end("qual")])
    name = f"{qual}{ident}"
    ret_part = before[:start].strip()

    # Detect constructors (`Class::Class` or `ns::Class::Class`).
    is_ctor = False
    if qual:
        last_scope = qual.rstrip(":").rsplit("::", 1)[-1]
        base_scope = last_scope.split("<", 1)[0].strip()
        if base_scope == ident:
            is_ctor = True

    if not is_ctor:
        if not ret_part or "=" in ret_part:
            return None
        first_tok = ret_part.split()[0]
        if first_tok in _CPP_FORBIDDEN_RET_HEADS:
            return None
    elif "=" in ret_part:
        return None

    return name, raw_sig


def _extract_cpp_header_at(src: bytes, pos: int) -> tuple[str, str] | None:
    """Scan from *pos* in *src* for a C++ function definition header up to its body ``{``."""
    n = len(src)
    i = pos
    paren_depth = 0
    seen_rparen = False
    in_init_list = False
    brace_pos = -1
    while i < n:
        b = src[i]
        if b in (ord('"'), ord("'")):
            quote = b
            i += 1
            while i < n:
                if src[i] == ord("\\") and i + 1 < n:
                    i += 2
                    continue
                if src[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if b == ord("/") and i + 1 < n:
            if src[i + 1] == ord("/"):
                nl = src.find(b"\n", i + 2)
                i = n if nl < 0 else nl + 1
                continue
            if src[i + 1] == ord("*"):
                end = src.find(b"*/", i + 2)
                if end < 0:
                    return None
                i = end + 2
                continue
        if b == ord("("):
            paren_depth += 1
        elif b == ord(")"):
            if paren_depth > 0:
                paren_depth -= 1
                if paren_depth == 0:
                    seen_rparen = True
        elif paren_depth == 0:
            if b == ord(";") or b == ord("}"):
                return None
            if b == ord(":") and seen_rparen:
                if i + 1 < n and src[i + 1] == ord(":"):
                    i += 2
                    continue
                in_init_list = True
            elif b == ord("{"):
                # In a constructor member initializer list, handle brace-init `field{val}`.
                if in_init_list:
                    j = i - 1
                    while j > pos and src[j] in (32, 9, 10, 13):
                        j -= 1
                    if j >= pos and (
                        (65 <= src[j] <= 90)
                        or (97 <= src[j] <= 122)
                        or (48 <= src[j] <= 57)
                        or src[j] in (ord("_"), ord(">"))
                    ):
                        # Skip balanced `{...}` of brace-initialized member.
                        b_depth = 1
                        k = i + 1
                        while k < n and b_depth > 0:
                            if src[k] == ord("{"):
                                b_depth += 1
                            elif src[k] == ord("}"):
                                b_depth -= 1
                            k += 1
                        if b_depth == 0:
                            # If followed by `,` or another member init, keep scanning.
                            m = k
                            while m < n and src[m] in (32, 9, 10, 13):
                                m += 1
                            if m < n and src[m] in (ord(","), ord("{")):
                                i = k
                                continue
                brace_pos = i
                break
        i += 1
    if brace_pos < 0:
        return None
    # Reject single-line ambiguous trailing declarations (`void f() {} int g;`).
    line_end = src.find(b"\n", pos)
    if line_end < 0:
        line_end = n
    if brace_pos < line_end:
        # Walk balanced braces on the same line to check if anything follows the body `}`.
        depth = 0
        k = brace_pos
        close_pos = -1
        while k < line_end:
            ch = src[k]
            if ch == ord("{"):
                depth += 1
            elif ch == ord("}"):
                depth -= 1
                if depth == 0:
                    close_pos = k
                    break
            k += 1
        if close_pos >= 0:
            trailing = _strip_c_comments(
                src[close_pos + 1 : line_end].decode("utf-8", errors="surrogateescape")
            ).strip()
            if trailing:
                return None
    header = src[pos:brace_pos].decode("utf-8", errors="surrogateescape")
    return _cpp_function_header(header)


def _fast_c_function_anchors(source: str, pattern: Any) -> list[AddressAnchor] | None:
    """Fast path for default C files whose ADDRESS: anchors all precede function definitions.

    Uses a conservative fast path for trivial standard C function headers and
    tree-sitter on each anchored header slice (plus ``{}``) for complex ones.
    Returns ``None`` on any syntax ambiguity, data anchor, preprocessor
    directive, or possible comment/string/brace nesting so the caller falls
    back to the full AST path.
    """
    if "SYMBOL:" in source:
        return None
    n = len(source)
    find = source.find
    rfind = source.rfind
    count = source.count
    has_block_comment: bool | None = None
    anchors_raw: list[tuple[str, int, int, int]] = []
    pos = find("ADDRESS:")
    line_cursor = 0
    line_num = 1
    brace_cursor = 0
    brace_balance = 0
    fast_body_match = _FAST_ANCHOR_BODY_MATCH
    fast_line_match = _FAST_ANCHOR_LINE_MATCH
    max_body = ADDRESS_COMMENT_BODY_MAX_CHARS
    while pos >= 0:
        line_start = rfind("\n", 0, pos) + 1
        line_end = find("\n", pos)
        if line_end < 0:
            line_end = n
        fast_lm = (
            fast_line_match(source, line_start, line_end)
            if line_end - line_start <= max_body
            else None
        )
        if fast_lm is not None and fast_lm.end() == line_end:
            g1, g2, g3, g4 = fast_lm.groups()
            if g1 is not None:
                if "*/" in g1:
                    return None
                module = g1
                hex_digits = g2
            else:
                module = g3
                hex_digits = g4
            va_val = int(hex_digits, 16)
        else:
            raw_line = source[line_start:line_end].strip()
            if (
                raw_line.startswith("/*")
                and raw_line.endswith("*/")
                and raw_line.find("*/") == len(raw_line) - 2
            ):
                body = raw_line[2:-2].strip()
            elif raw_line.startswith("//"):
                body = raw_line[2:].strip()
            else:
                return None
            if not (
                (body.isascii() and len(body) <= max_body) or within_char_limit(body, max_body)
            ):
                return None
            fast_m = fast_body_match(body)
            if fast_m is not None:
                module, hex_digits = fast_m.group(1, 2)
                va_val = int(hex_digits, 16)
            else:
                match = pattern.fullmatch(body)
                if match is None:
                    return None
                raw_module, address = match["module"], match["va"]
                parsed_va = _anchor_va(address) if address else None
                if not raw_module or any(c.isspace() for c in raw_module) or parsed_va is None:
                    return None
                module = nfc_module(raw_module)
                va_val = parsed_va
        # Check the immediately preceding line for a backslash line continuation
        # (a multiline string literal cannot reach this line without one).
        if line_start >= 2:
            prev_ch = source[line_start - 2]
            if prev_ch == "\\" or (
                line_start >= 3 and prev_ch == "\r" and source[line_start - 3] == "\\"
            ):
                return None
            if has_block_comment is None:
                has_block_comment = "/*" in source
            if has_block_comment:
                # The previous anchor already checked the prefix before its line.
                last_open = rfind("/*", line_cursor, line_start)
                if last_open >= 0 and find("*/", last_open + 2, line_start) < 0:
                    return None
        if line_start > brace_cursor:
            brace_balance += count("{", brace_cursor, line_start) - count(
                "}", brace_cursor, line_start
            )
            brace_cursor = line_start
            if brace_balance != 0:
                return None
        if line_start > line_cursor:
            line_num += count("\n", line_cursor, line_start)
            line_cursor = line_start
        anchors_raw.append((module, va_val, line_num, line_end))
        pos = find("ADDRESS:", line_end)

    if not anchors_raw:
        return []

    out: list[AddressAnchor] = []
    out_append = out.append
    decl_cache: dict[int, tuple[str, str, str]] | None = {} if len(anchors_raw) > 1 else None
    fn_defs: dict[str, int] = {}
    ws_comment_match = _WS_COMMENT_MATCH
    ws_or_slash = _WS_OR_SLASH
    bad_data_decl_search = _BAD_DATA_DECL_SEARCH
    bad_data_type_search = _BAD_DATA_TYPE_SEARCH
    trailing_ident_search = _TRAILING_IDENT_SEARCH
    operator_search = _OPERATOR_SEARCH
    fast_hdr_match = _FAST_C_HEADER_MATCH
    c_header_keywords = _C_HEADER_KEYWORDS
    previous_decl_pos = previous_decl_line = 0
    for module, va, line, line_end in anchors_raw:
        if line_end >= n:
            return None
        p = line_end + 1
        target_line = line + 1
        # The first pass already ruled out anchors inside block comments, so
        # a stacked anchor ends at a token boundary in the skipped span.
        if p <= previous_decl_pos:
            p = previous_decl_pos
            target_line = previous_decl_line
        elif p < n and source[p] in ws_or_slash:
            ws_m = ws_comment_match(source, p)
            if ws_m is not None and ws_m.end() > p:
                end_p = ws_m.end()
                target_line += count("\n", p, end_p)
                p = end_p
                previous_decl_pos = p
                previous_decl_line = target_line
        if p >= n or (source[p] == "/" and p + 1 < n and source[p + 1] == "*"):
            return None
        cached_decl = decl_cache.get(target_line) if decl_cache is not None else None
        if cached_decl is not None:
            name, kind, sig = cached_decl
        else:
            if source[p] == "#":
                return None
            decl_line_end = find("\n", p)
            if decl_line_end < 0:
                decl_line_end = n
            semi_on_line = find(";", p, decl_line_end)
            brace = find("{", p, decl_line_end)
            if semi_on_line >= 0 and (brace < 0 or semi_on_line < brace):
                # Trivial single-declarator file-scope data declaration on one line
                # (e.g. ``int g0;`` or ``int g0 = 0;``): handle without tree-sitter.
                if source[semi_on_line + 1 : decl_line_end].strip():
                    return None
                decl = source[p:semi_on_line]
                if bad_data_decl_search(decl) is not None:
                    return None
                eq = decl.find("=")
                if eq >= 0:
                    if decl.find("=", eq + 1) >= 0:
                        return None
                    lhs = decl[:eq].rstrip()
                else:
                    lhs = decl.rstrip()
                ident_match = trailing_ident_search(lhs)
                if ident_match is None:
                    return None
                name = ident_match.group(0)
                if name in c_header_keywords:
                    return None
                type_part = lhs[: ident_match.start()].strip()
                if not type_part or bad_data_type_search(type_part) is not None:
                    return None
                kind, sig = "DATA", ""
            else:
                if brace < 0:
                    if semi_on_line >= 0 or find("}", p, decl_line_end) >= 0:
                        return None
                    brace = find("{", decl_line_end)
                    if brace < 0 or find(";", decl_line_end, brace) >= 0:
                        return None
                # Allow a single-line function body (`int f(void) { ...; }`) when the
                # line contains exactly one '{' and one '}' with nothing trailing after '}'.
                # Any other ';' or '}' on the anchored line (e.g. `int f() {} int g_x;`)
                # falls back to tree-sitter.
                elif not (decl_line_end - brace == 2 and source[brace + 1] == "}"):
                    close_brace = rfind("}", brace + 1, decl_line_end)
                    if close_brace >= 0:
                        if (
                            (
                                close_brace + 1 < decl_line_end
                                and source[close_brace + 1 : decl_line_end].strip()
                            )
                            or find("{", brace + 1, close_brace) >= 0
                            or find("}", brace + 1, close_brace) >= 0
                        ):
                            return None
                    elif find(";", brace + 1, decl_line_end) >= 0:
                        return None
                hdr_m = fast_hdr_match(source, p, brace)
                if hdr_m is not None and hdr_m.end() == brace:
                    ret_part, name = hdr_m.groups()
                    if name in c_header_keywords:
                        return None
                    if "__declspec" in ret_part or "__attribute" in ret_part:
                        return None
                    if find("  ", p, brace) < 0:
                        if source[brace - 1] == " " and source[brace - 2] != " ":
                            sig = source[p : brace - 1]
                        else:
                            sig = source[p:brace].rstrip()
                    else:
                        sig = " ".join(source[p:brace].split())
                    kind = "FUNCTION"
                else:
                    header = source[p:brace]
                    if (
                        "/*" in header
                        or "//" in header
                        or '"' in header
                        or "'" in header
                        or "#" in header
                        or "}" in header
                    ):
                        return None
                    simple = _simple_c_function_header(header)
                    if simple is not None:
                        name, sig = simple
                    elif "::" in header or operator_search(header) is not None:
                        cpp = _extract_cpp_header_at(
                            source[p:].encode("utf-8", errors="surrogateescape"), 0
                        )
                        if cpp is None:
                            return None
                        name, sig = cpp
                    else:
                        masked_header = mask_msvc_syntax(header)
                        tree, parsed_bytes = parse_c_source(masked_header + "{}")
                        root = tree.root_node
                        if root.has_error or root.named_child_count != 1:
                            cpp = _cpp_function_header(header)
                            if cpp is None:
                                return None
                            name, sig = cpp
                        else:
                            fn = root.named_children[0]
                            if fn.type != "function_definition":
                                cpp = _cpp_function_header(header)
                                if cpp is None:
                                    return None
                                name, sig = cpp
                            else:
                                declarator = fn.child_by_field_name("declarator")
                                body_node = fn.child_by_field_name("body")
                                if declarator is None or body_node is None:
                                    return None
                                raw_header = (
                                    parsed_bytes
                                    if masked_header is header
                                    else header.encode("utf-8", errors="surrogateescape")
                                )
                                name = _find_function_name_in_node(declarator, raw_header)
                                if not name:
                                    return None
                                sig_text = raw_header[fn.start_byte : body_node.start_byte].decode(
                                    "utf-8", errors="surrogateescape"
                                )
                                sig = " ".join(sig_text.split())
                    kind = "FUNCTION"
            if decl_cache is not None:
                decl_cache[target_line] = (name, kind, sig)
        if kind == "FUNCTION":
            fn_defs[name] = target_line
        out_append(AddressAnchor(module, va, line, target_line, name, kind, sig))
    if fn_defs:
        store_source_value("anchored_definitions_memo", source, fn_defs)
    return out


def _extract_symbol_overrides(
    src: bytes,
    comments: list[tuple[int, int]],
    resolved: list[tuple[str, int, int, int, int, int]],
) -> list[str]:
    """Bind optional full-line ``SYMBOL: <name>`` comments adjacent to ``ADDRESS:`` anchors."""
    if b"SYMBOL:" not in src:
        return [""] * len(resolved)
    symbols = [""] * len(resolved)
    num_comments = len(comments)
    by_target: dict[int, list[int]] = {}
    for idx, item in enumerate(resolved):
        by_target.setdefault(item[3], []).append(idx)

    for group in by_target.values():
        first_cidx = resolved[group[0]][5]
        last_cidx = resolved[group[-1]][5]
        decl_pos = resolved[group[0]][4]

        block_start = first_cidx
        while block_start > 0:
            prev_end = comments[block_start - 1][1]
            cur_start = comments[block_start][0]
            if src[prev_end:cur_start].strip():
                break
            block_start -= 1

        block_end = last_cidx
        while block_end + 1 < num_comments:
            nxt_start, nxt_end = comments[block_end + 1]
            if nxt_end > decl_pos:
                break
            if src[comments[block_end][1] : nxt_start].strip():
                break
            block_end += 1

        sym_comments: list[tuple[int, str]] = []
        for cidx in range(block_start, block_end + 1):
            c_start, c_end = comments[cidx]
            if src.find(b"SYMBOL:", c_start, c_end) < 0:
                continue
            comment = src[c_start:c_end].decode("utf-8", errors="surrogateescape")
            if comment.startswith("//"):
                comment = comment.removesuffix("\r")
            body = comment_body(comment)
            if not body.startswith("SYMBOL:"):
                continue
            line_start = src.rfind(b"\n", 0, c_start) + 1
            line_end = src.find(b"\n", c_end)
            line_end = len(src) if line_end < 0 else line_end
            match = _SYMBOL_COMMENT_RE.fullmatch(body)
            if (
                match is None
                or "\n" in comment
                or "\r" in comment
                or src[line_start:c_start].strip()
                or src[c_end:line_end].strip()
            ):
                sym_line = src.count(b"\n", 0, c_start) + 1
                raise ValueError(f"line {sym_line}: expected a full-line SYMBOL: <name> comment")
            sym_comments.append((cidx, match["symbol"]))

        if not sym_comments:
            continue

        # Pair each anchor with any SYMBOL: comment immediately following it before the next anchor.
        for g_pos, r_idx in enumerate(group):
            c_cur = resolved[r_idx][5]
            c_next = resolved[group[g_pos + 1]][5] if g_pos + 1 < len(group) else block_end + 1
            following_syms = {s for sc, s in sym_comments if c_cur < sc < c_next}
            if len(following_syms) > 1:
                raise ValueError(f"line {resolved[r_idx][2]}: conflicting SYMBOL comments")
            if following_syms:
                symbols[r_idx] = next(iter(following_syms))

        # If a single SYMBOL: appears in the comment block (e.g. before the first ADDRESS:
        # or after a stack of ADDRESS: comments), apply it to any anchor without its own.
        if len(sym_comments) == 1:
            shared_sym = sym_comments[0][1]
            for r_idx in group:
                if not symbols[r_idx]:
                    symbols[r_idx] = shared_sym

    return symbols


def _parse_address_anchors(source: str, syntax: AddressCommentFormat) -> list[AddressAnchor]:
    """Bind full-line ADDRESS comments to exactly the next C/C++ declaration.

    Stacked addresses can identify one declaration in several targets. Comments
    and blank lines are skipped; intervening code, directives, ambiguous multiple
    declarators and dangling anchors are errors. Text inside strings is not an
    anchor. Extern declarations are views and do not establish storage ownership.
    """
    pattern = _anchor_pattern(syntax.regex)
    is_default = syntax.regex == DEFAULT_ADDRESS_COMMENT_REGEX
    fn_nodes: list[Any] | None = None
    has_top_compound = True
    tree = None
    if syntax.style == "delphi":
        src = source.encode("utf-8", errors="surrogateescape")
        masked, comments, declarations = pascal_syntax(src)
        pending = _scan_anchor_comments(src, comments, pattern, is_default=is_default)
    else:
        if is_default:
            fast = _fast_c_function_anchors(source, pattern)
            if fast is not None:
                return fast
        skeleton = blank_top_level_bodies(source) if is_default else None
        parse_input = skeleton if skeleton is not None else source
        masked_source = mask_msvc_syntax(parse_input)
        tree, parsed_bytes = parse_c_source(masked_source)
        used_skeleton = parse_input is not source
        if used_skeleton and tree.root_node.has_error:
            parse_input = source
            masked_source = mask_msvc_syntax(source)
            tree, parsed_bytes = parse_c_source(masked_source)
            used_skeleton = False
        src = (
            parsed_bytes
            if masked_source is parse_input
            else parse_input.encode("utf-8", errors="surrogateescape")
        )
        masked = None
        declarations = None
        if is_default:
            comments, fn_nodes, has_top_compound = _top_level_comments_and_fns(tree)
            pending = _scan_anchor_comments(src, comments, pattern, is_default=True)
            in_body_addr = source.count("ADDRESS:") > len(pending)
            if (used_skeleton and has_top_compound) or in_body_addr:
                if used_skeleton:
                    masked_source = mask_msvc_syntax(source)
                    tree, parsed_bytes = parse_c_source(masked_source)
                    src = (
                        parsed_bytes
                        if masked_source is source
                        else source.encode("utf-8", errors="surrogateescape")
                    )
                    fn_nodes = None
                    used_skeleton = False
                if in_body_addr:
                    # Fall back to every AST comment (including inside function bodies)
                    # so malformed in-body ADDRESS: comments still raise identically.
                    comments = [(node.start_byte, node.end_byte) for node in comment_nodes(tree)]
                    pending = _scan_anchor_comments(src, comments, pattern, is_default=True)
                else:
                    comments, fn_nodes, has_top_compound = _top_level_comments_and_fns(tree)
                    pending = _scan_anchor_comments(src, comments, pattern, is_default=True)
        else:
            comments = [(node.start_byte, node.end_byte) for node in comment_nodes(tree)]
            pending = _scan_anchor_comments(src, comments, pattern)
    if not pending:
        return []
    result: list[AddressAnchor] = []
    if masked is not None:
        # Delphi path: masked and declarations are already built by pascal_syntax.
        assert declarations is not None
        lines = split_source_lines(bytes(masked).decode("utf-8", errors="surrogateescape"))
        for module, va, line, _end_byte, _cidx in pending:
            following = line
            while following < len(lines) and not lines[following].strip():
                following += 1
            name, kind, prototype = _single_declaration(declarations, line, following + 1)
            result.append(AddressAnchor(module, va, line, following + 1, name, kind, prototype))
        return result

    # C/C++ path: scan forward in src from each anchor's end_byte, skipping
    # subsequent comment spans without copying or splitting the entire file.
    src_len = len(src)
    num_comments = len(comments)
    resolved: list[tuple[str, int, int, int, int, int]] = []
    for module, va, line, end_byte, comment_idx in pending:
        # Advance past the anchor's own line.
        nl = src.find(b"\n", end_byte)
        if nl < 0:
            raise ValueError(f"line {line}: address must precede exactly one declaration")
        pos = nl + 1
        target_line = line + 1
        cidx = comment_idx + 1
        found_line: int | None = None
        while pos < src_len:
            while cidx < num_comments and comments[cidx][1] <= pos:
                cidx += 1
            if cidx < num_comments and comments[cidx][0] <= pos:
                c_end = comments[cidx][1]
                target_line += src.count(b"\n", pos, c_end)
                pos = c_end
                cidx += 1
                continue
            b = src[pos]
            if b == 10:  # '\n'
                target_line += 1
                pos += 1
            elif b in (32, 9, 13, 11, 12):  # ASCII whitespace
                pos += 1
            else:
                # str.isspace also covers \x1c-\x1f and non-ASCII spaces (U+00A0, U+3000).
                width = 1 if b < 0xC0 else 2 if b < 0xE0 else 3 if b < 0xF0 else 4
                if src[pos : pos + width].decode("utf-8", errors="surrogateescape").isspace():
                    pos += width
                    continue
                found_line = target_line
                break
        if found_line is None:
            raise ValueError(f"line {line}: address must precede exactly one declaration")
        resolved.append((module, va, line, found_line, pos, comment_idx))

    if (
        fn_nodes is not None
        and tree is not None
        and not tree.root_node.has_error
        and not has_top_compound
    ):
        declarations = _declarations_from_fn_nodes(
            source, src, fn_nodes, {item[3] for item in resolved}
        )
    else:
        declarations = _function_declarations(source)

    # C++ fallback: tree-sitter-c cannot parse qualified C++ methods (`Class::method`),
    # destructors (`Class::~Class`), constructors with initializer lists, operators,
    # or reference return types cleanly. When a line is missing from C declarations
    # or the C AST had parse errors on it, try the C++ function header parser.
    has_parse_error = tree is not None and tree.root_node.has_error
    cpp_checked: set[int] = set()
    for _module, _va, _line, found_line, pos, _cidx in resolved:
        if found_line in cpp_checked:
            continue
        cpp_checked.add(found_line)
        existing_decls = declarations.get(found_line)
        if existing_decls is None or (
            has_parse_error and len(existing_decls) == 1 and existing_decls[0][1] == "FUNCTION"
        ):
            cpp = _extract_cpp_header_at(src, pos)
            if cpp is not None:
                cpp_name, cpp_sig = cpp
                if existing_decls is None or (
                    "::" in cpp_name
                    or "operator" in cpp_name
                    or "~" in cpp_name
                    or cpp_name != existing_decls[0][0]
                ):
                    declarations[found_line] = [(cpp_name, "FUNCTION", cpp_sig)]

    # Most anchored C files contain only function definitions; avoid the extra
    # variable-tree parse/walk unless an anchored line is not a function or may
    # hold another top-level item: a ';' or '}' on it (`int x; int f() {}`,
    # `int f() {} int g_x;`). A line ending in the function's opening '{' cannot.
    need_vars = False
    for _module, _va, _line, found_line, pos, _cidx in resolved:
        if found_line not in declarations:
            need_vars = True
            break
        line_end = src.find(b"\n", pos)
        if line_end < 0:
            line_end = src_len
        if src.find(b";", pos, line_end) >= 0 or src.find(b"}", pos, line_end) >= 0:
            need_vars = True
            break
    if need_vars:
        _add_variable_declarations(source, declarations)

    symbol_overrides = _extract_symbol_overrides(src, comments, resolved)

    for (module, va, line, found_line, _pos, _cidx), sym in zip(
        resolved, symbol_overrides, strict=True
    ):
        name, kind, prototype = _single_declaration(declarations, line, found_line)
        result.append(AddressAnchor(module, va, line, found_line, name, kind, prototype, sym))
    return result


def add_address_anchor(
    source: str, module: str, va: int, name: str, *, syntax: AddressCommentFormat | None = None
) -> str:
    """Add an address anchor above each definition or declaration of *name*.

    Skip declarations that already have a matching ``(module, va, name)``
    anchor. Raise ``ValueError`` when no declaration of *name* exists.
    """
    syntax = syntax or DEFAULT_ADDRESS_COMMENTS
    declarations = (
        pascal_syntax(source.encode("utf-8", errors="surrogateescape"))[2]
        if syntax.style == "delphi"
        else _declarations(source)
    )
    lines_to_anchor = {
        line for line, choices in declarations.items() if any(row[0] == name for row in choices)
    }
    if not lines_to_anchor:
        raise ValueError(f"cannot place address anchor: no declaration of {name!r}")
    for anchor in parse_address_anchors(source, syntax=syntax):
        if anchor.module == module and anchor.va == va and anchor.name == name:
            lines_to_anchor.discard(anchor.definition_line)
    newline = "\r\n" if "\r\n" in source else "\n"
    lines = split_source_lines(source, keepends=True)
    for line in sorted(lines_to_anchor, reverse=True):
        lines.insert(line - 1, address_comment(module, va, syntax=syntax) + newline)
    return "".join(lines)


def comment_body(comment: str) -> str:
    """Remove one lexical comment delimiter, retaining only its stripped body."""
    if comment.startswith("{"):
        return comment[1:-1].strip()
    if comment.startswith(("/*", "(*")):
        return comment[2:-2].strip()
    return comment[2:].strip()


def _is_paired_symbol_comment(
    src: bytes, comments: list[Any], idx: int, pattern: re.Pattern[str]
) -> bool:
    """Check adjacent comments for a configured address anchor."""
    for step in (-1, 1):
        previous = idx
        i = idx + step
        while 0 <= i < len(comments):
            left, right = sorted((previous, i))
            if src[comments[left].end_byte : comments[right].start_byte].strip():
                break
            comment = src[comments[i].start_byte : comments[i].end_byte].decode(
                "utf-8", errors="surrogateescape"
            )
            body = comment_body(comment)
            if within_char_limit(body, ADDRESS_COMMENT_BODY_MAX_CHARS) and pattern.fullmatch(body):
                return True
            previous, i = i, i + step
    return False


def metadata_comments(
    source: str, *, syntax: AddressCommentFormat | None = None
) -> list[tuple[int, str]]:
    """Find forbidden metadata tags in actual comments, without reading values."""
    if not _has_reserved_key_colon(source):
        return []
    if syntax is not None and syntax.style == "delphi":
        src = source.encode("utf-8", errors="surrogateescape")
        _, comments, _ = pascal_syntax(src)
        found: list[tuple[int, str]] = []
        line_cursor = 0
        line_number = 1
        for start, end in comments:
            line_number += src.count(b"\n", line_cursor, start)
            line_cursor = start
            key = comment_body(src[start:end].decode("utf-8", errors="surrogateescape")).partition(
                ":"
            )[0]
            if key in _RESERVED_METADATA_KEYS:
                found.append((line_number, key))
        return found
    regex = syntax.regex if syntax is not None else DEFAULT_ADDRESS_COMMENT_REGEX
    cache_key = source if regex == DEFAULT_ADDRESS_COMMENT_REGEX else regex + "\0" + source
    cached = recall_source_value("metadata_comment_memo", cache_key)
    if cached is not None:
        return list(cached)
    parse_input = source
    if len(source) > 1024:
        skeleton = blank_top_level_bodies(source)
        if isinstance(skeleton, str):
            if not _has_reserved_key_colon(skeleton):
                store_source_value("metadata_comment_memo", cache_key, ())
                return []
            parse_input = skeleton
    tree, src = parse_c_source(parse_input)
    if parse_input is not source and tree.root_node.has_error:
        tree, src = parse_c_source(source)
    found = []
    all_comments = comment_nodes(tree)
    for idx, node in enumerate(all_comments):
        parent = node.parent
        # A tuple constant, not a set literal: this predicate runs once per
        # ancestor of every comment, and a fresh set per step is pure overhead.
        while parent is not None and parent.type not in (
            "function_definition",
            "compound_statement",
        ):
            parent = parent.parent
        if parent is not None:
            continue
        text = src[node.start_byte : node.end_byte].decode("utf-8", errors="surrogateescape")
        body = text[2:-2].strip() if text.startswith("/*") else text[2:].strip()
        key, separator, _value = body.partition(":")
        if separator and key in _RESERVED_METADATA_KEYS:
            if key == "SYMBOL" and _is_paired_symbol_comment(
                src, all_comments, idx, _anchor_pattern(regex)
            ):
                continue
            found.append((node.start_point[0] + 1, key))
    store_source_value("metadata_comment_memo", cache_key, tuple(found))
    return found
