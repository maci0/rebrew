"""Address-only source anchors bound to the next declaration by syntax."""

from __future__ import annotations

import functools
import re
import threading
from collections import Counter, OrderedDict
from dataclasses import dataclass
lazy import unicodedata
lazy from string import Template
lazy from typing import Any

lazy from rebrew.c_syntax.parser import (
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
lazy from rebrew.metadata.pascal import pascal_syntax
lazy from rebrew.utils import split_source_lines

_VA_RE = re.compile(r"0x[0-9a-fA-F]+")

#: Default ``ADDRESS: MODULE 0xVA`` byte scan (module capture). Shared by
#: unindexed-source filters so each status/depgraph/cmake pass compiles once.
ADDRESS_BYTES_MODULE_RE = re.compile(rb"ADDRESS:\s+(\S+)\s+0[xX][0-9a-fA-F]+")
#: Same pattern with a VA capture for orphan live-set scans.
ADDRESS_BYTES_MODULE_VA_RE = re.compile(rb"ADDRESS:\s+(\S+)\s+0[xX]([0-9a-fA-F]+)")


@functools.lru_cache(maxsize=16)
def _anchor_pattern(regex: str) -> re.Pattern[str]:
    """Compiled address-comment pattern; one dialect per project, recompiled per file was pure overhead."""
    return re.compile(regex)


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
    pos = source.find(":")
    while pos >= 0:
        if pos >= 2 and "A" <= source[pos - 1] <= "Z":
            start = pos - 1
            while start > 0 and ("A" <= source[start - 1] <= "Z" or source[start - 1] == "_"):
                start -= 1
            if pos - start >= 2 and source[start:pos] in keys:
                return True
        pos = source.find(":", pos + 1)
    return False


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


def address_comment(module: str, va: int, *, syntax: AddressCommentFormat | None = None) -> str:
    """Render an address-only comment using the selected dialect (default C89)."""
    syntax = syntax or DEFAULT_ADDRESS_COMMENTS
    if not module or any(c.isspace() for c in module) or any(c in module for c in "/*{}()"):
        raise ValueError("an address anchor needs one target module name")
    if va < 0:
        raise ValueError("an address anchor cannot have a negative address")
    return Template(syntax.render_template).substitute(
        module=unicodedata.normalize("NFC", module), va=f"0x{va:08x}"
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
                sigs[(node_line, name)] = " ".join(text.split())
    ordered = sorted(sites, key=lambda site: (site[1], sites[site], site[0]))
    for name, node_line in ordered:
        declarations.setdefault(node_line, []).append(
            (name, "FUNCTION", sigs.get((node_line, name), ""))
        )
    if ordered:
        store_source_value("function_definitions_memo", source, tuple(ordered))
    return declarations


_BODY_SCAN_RE = re.compile(
    r'(?://[^\n]*+|/\*[^*]*+\*++(?:[^/*][^*]*+\*++)*+/|"(?:[^"\\]++|\\.)*+"|\'(?:[^\'\\]++|\\.)*+\')'
    r"|#[ \t]*+(?:(if|ifdef|ifndef|elif|else|endif)\b)?[^\n\\]*+(?:\\[\s\S][^\n\\]*+)*+"
    r"|([{}])"
)


def _blank_top_level_bodies(source: str) -> str | None:
    """Blank top-level function bodies and large multi-element initializers, preserving line numbers.

    Tracks balanced ``#if``/``#elif``/``#else``/``#endif`` brace depths so files
    with conditional blocks still skeletonize cleanly. Returns ``None`` if
    braces are unbalanced (caller falls back to full source). Preserves any
    block containing ``ADDRESS:`` or ``extern``, unbalanced conditional branches,
    and zero-initializer candidates (initializers without commas or <= 32 chars).
    """
    cached = recall_source_value("skeleton_memo", source)
    if cached is not None:
        return None if cached is False else cached
    if "{" not in source:
        store_source_value("skeleton_memo", source, source)
        return source
    depth = 0
    body_start = -1
    body_pp_depth = 0
    body_pp_ok = True
    is_init = False
    out: list[str] = []
    last = 0
    pp_stack: list[tuple[int, list[int], bool]] = []
    for match in _BODY_SCAN_RE.finditer(source):
        li = match.lastindex
        if li is None:
            continue
        if li == 1:
            kw = match.group(1)
            if kw in ("if", "ifdef", "ifndef"):
                pp_stack.append((depth, [], False))
            elif kw in ("elif", "else") and pp_stack:
                entry_d, ends, _has_else = pp_stack[-1]
                ends.append(depth)
                if kw == "else":
                    pp_stack[-1] = (entry_d, ends, True)
                depth = entry_d
                if len(pp_stack) <= body_pp_depth:
                    body_pp_ok = False
            elif kw == "endif" and pp_stack:
                entry_d, ends, has_else = pp_stack.pop()
                ends.append(depth)
                if not has_else:
                    ends.append(entry_d)
                if len(set(ends)) != 1 or len(pp_stack) < body_pp_depth:
                    body_pp_ok = False
                depth = ends[0]
            continue
        tok = match.group(2)
        if tok == "{":
            if depth == 0:
                idx = match.start() - 1
                while idx >= 0 and source[idx] in " \t\r\n":
                    idx -= 1
                if idx >= 0 and source[idx] == ")":
                    body_start = match.end()
                    body_pp_depth = len(pp_stack)
                    body_pp_ok = True
                    is_init = False
                elif idx >= 0 and source[idx] == "=":
                    body_start = match.end()
                    body_pp_depth = len(pp_stack)
                    body_pp_ok = True
                    is_init = True
                else:
                    body_start = -1
            depth += 1
        else:
            if depth <= 0:
                store_source_value("skeleton_memo", source, False)
                return None
            depth -= 1
            if depth == 0 and body_start >= 0:
                end = match.start()
                if not body_pp_ok or len(pp_stack) != body_pp_depth:
                    body_start = -1
                    continue
                body = source[body_start:end]
                if is_init:
                    if len(body) <= 32 or "," not in body or "ADDRESS:" in body:
                        body_start = -1
                        continue
                    out.append(source[last:body_start])
                    nl_count = body.count("\n")
                    out.append("1" + ("\n" * nl_count) if nl_count else "1")
                else:
                    if "ADDRESS:" in body or "extern" in body:
                        body_start = -1
                        continue
                    out.append(source[last:body_start])
                    nl_count = body.count("\n")
                    out.append("\n" * nl_count if nl_count else " ")
                last = end
                body_start = -1
    if depth != 0:
        store_source_value("skeleton_memo", source, False)
        return None
    if not out:
        store_source_value("skeleton_memo", source, source)
        return source
    out.append(source[last:])
    skeleton = "".join(out)
    store_source_value("skeleton_memo", source, skeleton)
    return skeleton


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
    syntax = syntax or DEFAULT_ADDRESS_COMMENTS
    if syntax.regex == DEFAULT_ADDRESS_COMMENT_REGEX:
        if "ADDRESS:" not in source:
            return []
    else:
        check_address_comment_pattern(syntax.regex)
    key = (source, syntax)
    with _ANCHOR_LOCK:
        if key in _ANCHOR_CACHE:
            _ANCHOR_CACHE.move_to_end(key)
            return list(_ANCHOR_CACHE[key])
    result = _parse_address_anchors(source, syntax)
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
    return list(result)


def _refuse_same_module_stack(anchors: list[AddressAnchor]) -> None:
    """Refuse two same-module anchors on one data declaration.

    A function body may stack one module's anchors (identical copies at several
    VAs); a variable has one address per target.
    """
    seen: dict[tuple[str, int], AddressAnchor] = {}
    for anchor in anchors:
        if anchor.kind == "FUNCTION":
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
        match = pattern.fullmatch(body) if len(body) <= ADDRESS_COMMENT_BODY_MAX_CHARS else None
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
        if (
            not module
            or any(c.isspace() for c in module)
            or not address
            or _VA_RE.fullmatch(address) is None
        ):
            raise ValueError(f"line {line}: expected module and hexadecimal va captures")
        pending.append(
            (unicodedata.normalize("NFC", module), int(address, 16), line, end_byte, comment_idx)
        )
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


_TRAILING_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def _simple_c_function_header(header: str) -> tuple[str, str] | None:
    """Extract ``(name, normalized_signature)`` for a trivial standard C function header.

    Returns ``None`` on any complexity (nested parens, function-pointer return
    types, attributes/``__declspec``, K&R parameter declarations, trailing
    qualifiers, macros with parens, or non-identifier tokens before ``(``) so
    the caller falls back to tree-sitter.
    """
    lp = header.find("(")
    if lp <= 0 or header.find("(", lp + 1) >= 0:
        return None
    rp = header.find(")", lp + 1)
    if rp < 0 or header.find(")", rp + 1) >= 0:
        return None
    if header[rp + 1 :].strip():
        return None
    before = header[:lp].rstrip()
    if not before:
        return None
    # Identifier immediately preceding '('.
    ident_match = _TRAILING_IDENT_RE.search(before)
    if ident_match is None:
        return None
    start = ident_match.start()
    if start > 0 and (before[start - 1].isalnum() or before[start - 1] == "_"):
        return None
    name = ident_match.group(0)
    if name in _C_HEADER_KEYWORDS:
        return None
    ret_part = before[:start].strip()
    if not ret_part:
        return None
    if (
        "__declspec" in ret_part
        or "__attribute" in ret_part
        or "=" in header
        or "[" in ret_part
        or "]" in ret_part
        or ":" in header
    ):
        return None
    return name, " ".join(header.split())


def _fast_c_function_anchors(source: str, pattern: Any) -> list[AddressAnchor] | None:
    """Fast path for default C files whose ADDRESS: anchors all precede function definitions.

    Uses a conservative fast path for trivial standard C function headers and
    tree-sitter on each anchored header slice (plus ``{}``) for complex ones.
    Returns ``None`` on any syntax ambiguity, data anchor, preprocessor
    directive, or possible comment/string/brace nesting so the caller falls
    back to the full AST path.
    """
    n = len(source)
    has_block_comment = "/*" in source
    anchors_raw: list[tuple[str, int, int, int]] = []
    pos = source.find("ADDRESS:")
    line_cursor = 0
    line_num = 1
    brace_cursor = 0
    brace_balance = 0
    while pos >= 0:
        line_start = source.rfind("\n", 0, pos) + 1
        line_end = source.find("\n", pos)
        if line_end < 0:
            line_end = n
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
        if len(body) > ADDRESS_COMMENT_BODY_MAX_CHARS:
            return None
        parts = body.split()
        if (
            len(parts) == 3
            and parts[0] == "ADDRESS:"
            and parts[1].isascii()
            and parts[2].startswith("0x")
            and len(parts[2]) > 2
            and parts[2][2:].isalnum()
        ):
            try:
                va_val = int(parts[2], 16)
            except ValueError:
                return None
            module = parts[1]
        else:
            match = pattern.fullmatch(body)
            if match is None:
                return None
            raw_module, address = match["module"], match["va"]
            if (
                not raw_module
                or any(c.isspace() for c in raw_module)
                or not address
                or _VA_RE.fullmatch(address) is None
            ):
                return None
            module = (
                raw_module if raw_module.isascii() else unicodedata.normalize("NFC", raw_module)
            )
            va_val = int(address, 16)
        # Check the immediately preceding line for a backslash line continuation
        # (a multiline string literal cannot reach this line without one).
        if line_start >= 2 and (
            source[line_start - 2] == "\\"
            or (line_start >= 3 and source[line_start - 3 : line_start - 1] == "\\\r")
        ):
            return None
        if has_block_comment:
            last_open = source.rfind("/*", 0, line_start)
            if last_open >= 0 and source.find("*/", last_open + 2, line_start) < 0:
                return None
        brace_balance += source.count("{", brace_cursor, line_start) - source.count(
            "}", brace_cursor, line_start
        )
        brace_cursor = line_start
        if brace_balance != 0:
            return None
        line_num += source.count("\n", line_cursor, line_start)
        line_cursor = line_start
        anchors_raw.append((module, va_val, line_num, line_end))
        pos = source.find("ADDRESS:", line_end)

    if not anchors_raw:
        return []

    out: list[AddressAnchor] = []
    decl_cache: dict[int, tuple[str, str]] = {}
    for module, va, line, line_end in anchors_raw:
        if line_end >= n:
            return None
        p = line_end + 1
        target_line = line + 1
        while p < n:
            ch = source[p]
            if ch == "\n":
                target_line += 1
                p += 1
            elif ch in " \t\r\v\f":
                p += 1
            elif ch == "/" and p + 1 < n:
                nxt = source[p + 1]
                if nxt == "/":
                    nl = source.find("\n", p + 2)
                    if nl < 0:
                        return None
                    target_line += 1
                    p = nl + 1
                elif nxt == "*":
                    ce = source.find("*/", p + 2)
                    if ce < 0:
                        return None
                    target_line += source.count("\n", p, ce + 2)
                    p = ce + 2
                else:
                    break
            else:
                break
        if p >= n:
            return None
        cached_decl = decl_cache.get(target_line)
        if cached_decl is not None:
            name, sig = cached_decl
        else:
            if source[p] == "#":
                return None
            brace = source.find("{", p)
            if brace < 0 or source.find(";", p, brace) >= 0:
                return None
            line_end = source.find("\n", p)
            if line_end < 0:
                line_end = n
            # A ';' or '}' on the anchored line may end another top-level item there
            # (`int f() {} int g_x;`): the full parse decides, as _parse_address_anchors does.
            if source.find(";", p, line_end) >= 0 or source.find("}", p, line_end) >= 0:
                return None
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
            else:
                masked_header = mask_msvc_syntax(header)
                tree, parsed_bytes = parse_c_source(masked_header + "{}")
                root = tree.root_node
                if root.has_error or root.named_child_count != 1:
                    return None
                fn = root.named_children[0]
                if fn.type != "function_definition":
                    return None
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
            decl_cache[target_line] = (name, sig)
        out.append(AddressAnchor(module, va, line, target_line, name, "FUNCTION", sig))
    if out:
        store_source_value(
            "anchored_definitions_memo", source, {a.name: a.definition_line for a in out}
        )
    return out


def _parse_address_anchors(source: str, syntax: AddressCommentFormat) -> list[AddressAnchor]:
    """Bind full-line ADDRESS comments to exactly the next C declaration.

    Stacked addresses can identify one declaration in several targets. Comments
    and blank lines are skipped; intervening code, directives, ambiguous multiple
    declarators and dangling anchors are errors. Text inside strings is not an
    anchor. Extern declarations are views and do not establish storage ownership.
    """
    pattern = _anchor_pattern(syntax.regex)
    is_default = syntax.regex == DEFAULT_ADDRESS_COMMENT_REGEX
    if syntax.style == "delphi":
        src = source.encode("utf-8", errors="surrogateescape")
        masked, comments, declarations = pascal_syntax(src)
        pending = _scan_anchor_comments(src, comments, pattern, is_default=is_default)
    else:
        if is_default:
            fast = _fast_c_function_anchors(source, pattern)
            if fast is not None:
                return fast
        skeleton = _blank_top_level_bodies(source) if is_default else None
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
        fn_nodes: list[Any] | None = None
        has_top_compound = True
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

    # C path: scan forward in src from each anchor's end_byte, skipping
    # subsequent comment spans without copying or splitting the entire file.
    src_len = len(src)
    num_comments = len(comments)
    resolved: list[tuple[str, int, int, int, int]] = []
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
        resolved.append((module, va, line, found_line, pos))

    if fn_nodes is not None and not tree.root_node.has_error and not has_top_compound:
        declarations = _declarations_from_fn_nodes(
            source, src, fn_nodes, {item[3] for item in resolved}
        )
    else:
        declarations = _function_declarations(source)
    # Most anchored C files contain only function definitions; avoid the extra
    # variable-tree parse/walk unless an anchored line is not a function or may
    # hold another top-level item: a ';' or '}' on it (`int x; int f() {}`,
    # `int f() {} int g_x;`). A line ending in the function's opening '{' cannot.
    need_vars = False
    for _module, _va, _line, found_line, pos in resolved:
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

    for module, va, line, found_line, _pos in resolved:
        name, kind, prototype = _single_declaration(declarations, line, found_line)
        result.append(AddressAnchor(module, va, line, found_line, name, kind, prototype))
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
    # The C branch reads only *source*: a store walk binds each file several
    # times per command, and the comment query is the cost.
    cached = recall_source_value("metadata_comment_memo", source)
    if cached is not None:
        return list(cached)
    parse_input = source
    if len(source) > 1024:
        skeleton = _blank_top_level_bodies(source)
        if isinstance(skeleton, str):
            if not _has_reserved_key_colon(skeleton):
                store_source_value("metadata_comment_memo", source, ())
                return []
            parse_input = skeleton
    tree, src = parse_c_source(parse_input)
    if parse_input is not source and tree.root_node.has_error:
        tree, src = parse_c_source(source)
    found = []
    for node in comment_nodes(tree):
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
            found.append((node.start_point[0] + 1, key))
    store_source_value("metadata_comment_memo", source, tuple(found))
    return found
