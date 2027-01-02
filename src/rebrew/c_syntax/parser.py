"""Shared tree-sitter C parsing utilities for rebrew.

Provides AST-based extraction of C function definitions, extern function
declarations, and extern variable declarations.

Tree-sitter natively distinguishes function definitions from declarations,
and function declarators from variable declarators, eliminating all heuristic
regex patterns.
"""

from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass, field
from functools import lru_cache
lazy from bisect import bisect_right
lazy from collections import OrderedDict
lazy from collections.abc import Callable, Generator, Iterator, Sequence
lazy from itertools import pairwise
lazy from pathlib import Path
lazy from typing import Any, NamedTuple, cast

lazy from tree_sitter import Query, QueryCursor

lazy from rebrew import __version__
lazy from rebrew.c_syntax.conditionals import (
    conditional_fragments,
    isolate,
    structural_variants,
    top_level_blocks,
)
lazy from rebrew.cache_scope import PERSISTENT_CACHES
lazy from rebrew.fact_cache import FactCache, command_facts
lazy from rebrew.utils import BYTES_PER_MIB as BYTES_PER_MIB
lazy from rebrew.utils import parse_c_integer_literal, strip_body

logger = logging.getLogger(__name__)

# MSVC calling conventions and declspecs that tree-sitter's C grammar parses as
# identifiers; filtered out when extracting function names.
_CALLING_CONVENTIONS = frozenset(
    {
        "__cdecl",
        "__stdcall",
        "__fastcall",
        "__thiscall",
        "__clrcall",
        "__vectorcall",
        "WINAPI",
        "CALLBACK",
        "APIENTRY",
        "REBREW_NAKED",
        "_CRTIMP",
    }
)

#: Longest-first convention order.  ``_without_calling_convention`` and
#: ``_spell_pointer_stars`` scan it per type spelling, so the sort (and its
#: per-call key computation) is paid once here, not on every call.
_CALLING_CONVENTIONS_BY_LENGTH: tuple[str, ...] = tuple(
    sorted(_CALLING_CONVENTIONS, key=len, reverse=True)
)

# Pre-compiled regex for stripping calling conventions (used by strip_cc).
_CC_PATTERN = re.compile(
    r"\b("
    + "|".join(re.escape(cc) for cc in sorted(_CALLING_CONVENTIONS, key=len, reverse=True))
    + r")\b"
)


def _has_cc_keyword(source: str) -> bool:
    """Fast O(1)-branch substring guard before running ``_CC_PATTERN``."""
    return (
        "__" in source
        or "WINAPI" in source
        or "CALLBACK" in source
        or "APIENTRY" in source
        or "REBREW_NAKED" in source
        or "_CRTIMP" in source
    )


def _blank_cc_match(match: re.Match[str]) -> str:
    """Return same-length spaces for an ASCII calling-convention match."""
    return " " * (match.end() - match.start())


_BLANK_NON_NEWLINE = bytes(b if b in (10, 13) else 32 for b in range(256))
_CDECL_WORD_RE = re.compile(r"\b__cdecl\b")
_PUNCT_SPACE_RE = re.compile(r"(?:(?<!\s)\s++)?([(),*\[\]])\s*+")
_PROTO_PUNCT_RE = re.compile(r"(?:(?<!\s)\s++)?([(),*])\s*+")
_OPEN_PAREN_WS_RE = re.compile(r"\(\s+")
_WS_CLOSE_PAREN_RE = re.compile(r"(?<!\s)\s+\)")

# ---------------------------------------------------------------------------
# Lazy tree-sitter initialisation
# ---------------------------------------------------------------------------

_language: Any = None
_parser_lock = threading.Lock()
# Per-thread parsers: tree-sitter TSParser is per-thread state and the GIL is
# released inside ts_parser_parse, so a shared parser is a C-level data race
# under concurrent GA workers.
_tls = threading.local()


def _get_parser() -> tuple[Any, Any]:
    """Return a (parser, language) pair, lazily initialised.

    The language is initialised once under a lock; each thread then gets its
    own Parser instance (tree-sitter's TSParser is per-thread state).
    The language reference is taken under the lock too: an unlocked outer
    ``None`` check is a data race under free threading (same discipline as
    lint's ``_LazyPathSet``).
    """
    global _language
    with _parser_lock:
        if _language is None:
            try:
                import tree_sitter_c
                from tree_sitter import Language
            except ImportError as exc:
                # Core dependencies: ``uv pip install`` never reaches a
                # ``uv tool`` venv. Pinned like README's install.
                raise ImportError(
                    "tree-sitter and tree-sitter-c are required. "
                    "Reinstall rebrew so its core dependencies install: "
                    f"uv tool install --reinstall rebrew @ git+https://github.com/maci0/rebrew.git@v{__version__}"
                ) from exc
            _language = Language(tree_sitter_c.language())
        language = _language

    tls_parser = getattr(_tls, "parser", None)
    if tls_parser is None:
        from tree_sitter import Parser

        tls_parser = Parser(language)
        _tls.parser = tls_parser
    return tls_parser, language


def get_ts_parser() -> tuple[Any, Any] | None:
    """Return a cached (parser, language) pair, or None if tree-sitter is unavailable."""
    try:
        return _get_parser()
    except ImportError:
        return None


# One tree per distinct body per thread (concurrent walks cannot share one).
# Parsing without an old tree keeps cached trees valid. The 8192-entry cap
# matches the source-text memo and lets scan_globals reuse parses across its
# extern and role passes. Sources over the size cap are parsed and forgotten.
_PARSE_MEMO_MAX = 8192
_PARSE_MEMO_MAX_BYTES = 2 * 1024 * 1024
# A tree costs several times its source, so a count bound alone leaves the
# heap as the limit (a full scan parks a tree per file in long-lived
# processes).  Bound retained source as ``matcher.ast_engine`` bounds its tree
# memo; a miss re-parses, never serves a stale tree.
_PARSE_MEMO_MAX_TOTAL_BYTES = 16 * 1024 * 1024


def _remember_parse_tree(
    memo: OrderedDict[Any, Any],
    key: Any,
    parsed: Any,
    byte_attr: str,
) -> None:
    """Store one tree, evicting the oldest until the count and byte caps hold.

    *key* is the parsed source (bytes for :func:`parse_c_source`, str for the
    variable-tree memo); its length is the retained-size estimate the caller's
    ``byte_attr`` counter tracks.  The newest entry survives even when it alone
    exceeds the budget, so one oversized source is still reusable.
    """
    total = getattr(_tls, byte_attr, 0)
    stale = memo.pop(key, None)
    if stale is not None:
        total -= len(key)
    memo[key] = parsed
    total += len(key)
    memo.move_to_end(key)
    while len(memo) > 1 and (len(memo) > _PARSE_MEMO_MAX or total > _PARSE_MEMO_MAX_TOTAL_BYTES):
        oldest, _ = memo.popitem(last=False)
        total -= len(oldest)
    setattr(_tls, byte_attr, total)


def clear_parse_caches() -> None:
    """Drop this thread's parse and source-value memos; keep the parser itself."""
    for attr in (
        "parse_memo",
        "variable_tree_memo",
        "function_trees_memo",
        "comments_literals_mask_memo",
        "function_definitions_memo",
        "function_definition_spans_memo",
        "extern_function_names_memo",
        "extern_definition_memo",
        "extern_variable_memo",
        "file_definition_memo",
        "msvc_mask_memo",
        "msvc_asm_spans_memo",
        "function_signatures_memo",
        "function_signatures_by_line_memo",
        "metadata_comment_memo",
        "protected_spans_memo",
        "skeleton_memo",
        "top_level_body_ranges_memo",
        "anchored_definitions_memo",
    ):
        memo = getattr(_tls, attr, None)
        if memo is not None:
            memo.clear()
            byte_attr = f"{attr}_bytes"
            if hasattr(_tls, byte_attr):
                setattr(_tls, byte_attr, 0)


#: Source values a command keeps between runs, with the type of each.
_STORED_VALUES: dict[str, Any] = {
    "definition_versions_memo": dict[str, tuple[tuple[int, int, bool], ...]],
    "extern_definition_memo": tuple[tuple[Any, ...], ...],
    "extern_function_names_memo": tuple[str, ...],
    "extern_variable_memo": tuple[tuple[Any, ...], ...],
    "file_definition_memo": tuple[tuple[Any, ...], ...],
    "function_definition_spans_memo": tuple[tuple[str, int, int], ...],
    "function_definitions_memo": tuple[tuple[str, int], ...],
    "function_signatures_by_line_memo": dict[int, dict[str, str]],
    "function_signatures_memo": tuple[tuple[str, str], ...],
    "metadata_comment_memo": tuple[tuple[int, str], ...],
    "top_level_body_ranges_memo": tuple[tuple[int, int, bool], ...] | bool,
}
#: Values this process derived before it consults the stored ones: opening them
#: costs about as much, so a command reading a few sources never does.
_STORED_VALUES_MIN = 40
_values_derived = 0


def _stored_values() -> FactCache | None:
    """The command's stored source values, or None while deriving is cheaper."""
    if _values_derived < _STORED_VALUES_MIN or not PERSISTENT_CACHES.get():
        return None
    # The metadata modules derive some of the values.
    metadata = Path(__file__).parents[1] / "metadata"
    modules = [str(metadata / name) for name in ("anchors.py", "source_provenance.py")]
    return command_facts("source-values", *modules)


def _value_key(attr: str, source: str) -> bytes:
    return f"{attr}\0{source}".encode("utf-8", errors="surrogateescape")


def recall_source_value(attr: str, source: str) -> Any | None:
    """A result derived earlier for exactly *source*, or None.

    This thread's memo answers first, then the values stored by earlier
    commands for the kinds in :data:`_STORED_VALUES`.
    """
    memo: OrderedDict[str, Any] | None = getattr(_tls, attr, None)
    hit = None if memo is None else memo.get(source)
    if hit is not None:
        cast("OrderedDict[str, Any]", memo).move_to_end(source)
        return hit
    if attr in _STORED_VALUES and (stored := _stored_values()) is not None:
        hit = stored.find(_value_key(attr, source), _STORED_VALUES[attr])
        if hit is not None:
            _memoize_source_value(attr, source, hit)
    return hit


def store_source_value(attr: str, source: str, value: Any) -> None:
    """Remember an immutable *value* derived only from *source*, bounded like trees."""
    global _values_derived
    if attr in _STORED_VALUES:
        _values_derived += 1
        if (stored := _stored_values()) is not None:
            stored.put(_value_key(attr, source), value)
    _memoize_source_value(attr, source, value)


def _memoize_source_value(attr: str, source: str, value: Any) -> None:
    if len(source) > _PARSE_MEMO_MAX_BYTES:
        return
    memo: OrderedDict[str, Any] | None = getattr(_tls, attr, None)
    if memo is None:
        memo = OrderedDict()
        setattr(_tls, attr, memo)
        setattr(_tls, f"{attr}_bytes", 0)
    _remember_parse_tree(memo, source, value, f"{attr}_bytes")


def parse_c_source(source: str | bytes) -> tuple[Any, bytes]:
    """Parse C source and return (tree, source_bytes) as a tuple.

    Parses are memoized per thread, so extractors that read the same bytes once
    per pass (the context extractors, BinSync import) share one tree.
    """
    parser, _ = _get_parser()
    if isinstance(source, str):
        # surrogateescape keeps compile-path lossless round-trips intact;
        # clean Unicode (read_source_text) encodes as ordinary UTF-8.
        source = source.encode("utf-8", errors="surrogateescape")
    # bytes pass through unchanged: tree-sitter is byte-oriented, and an
    # errors="replace" re-encode turns each invalid byte into three-byte U+FFFD,
    # shifting later node offsets (a cp1252 0xE9 made protected_spans miss a
    # string literal).
    memo: OrderedDict[bytes, tuple[Any, bytes]] | None = None
    key: bytes | None = None
    if len(source) <= _PARSE_MEMO_MAX_BYTES:
        memo = getattr(_tls, "parse_memo", None)
        if memo is None:
            memo = OrderedDict()
            _tls.parse_memo = memo
            _tls.parse_memo_bytes = 0
        elif not hasattr(_tls, "parse_memo_bytes"):
            _tls.parse_memo_bytes = sum(len(entry) for entry in memo)
        key = source
        hit = memo.get(key)
        if hit is not None:
            memo.move_to_end(key)
            return hit
    parsed = (parser.parse(source), source)
    if key is not None and memo is not None:
        _remember_parse_tree(memo, key, parsed, "parse_memo_bytes")
    return parsed


# ---------------------------------------------------------------------------
# Node helpers
# ---------------------------------------------------------------------------


def comment_nodes(tree: Any) -> list[Any]:
    """Find actual C comments with a native query instead of a Python node walk."""

    query = getattr(_tls, "comment_query", None)
    if query is None:
        query = Query(_get_parser()[1], "(comment) @comment")
        _tls.comment_query = query
    return sorted(
        QueryCursor(query).captures(tree.root_node).get("comment", []),
        key=lambda node: node.start_byte,
    )


def recovered_trees(tree: Any, parser_bytes: bytes) -> Iterator[tuple[Any, int, int]]:
    """Same-coordinate parses of top-level blocks that an erroneous node spans.

    A body the grammar cannot parse (statement macros without semicolons) can
    leave its definition unclosed and bury every later definition in one
    ERROR. Each top-level brace block overlapping such a node is parsed alone,
    the rest of *parser_bytes* (the input *tree* was parsed from) blanked, so
    offsets stay those of that input.
    Yields ``(tree, start, end)`` with the block's byte span. A file of one
    block yields nothing.
    """
    root = tree.root_node
    broken = [(node.start_byte, node.end_byte) for node in root.named_children if node.has_error]
    if not broken:
        return
    blocks = top_level_blocks(parser_bytes)
    if len(blocks) < 2:
        return
    b_idx = 0
    n_broken = len(broken)
    for start, end in blocks:
        while b_idx < n_broken and broken[b_idx][1] <= start:
            b_idx += 1
        if b_idx < n_broken and broken[b_idx][0] < end:
            yield parse_c_source(isolate(parser_bytes, start, end))[0], start, end


def _structure_trees(
    tree: Any, raw: bytes, parser_bytes: bytes
) -> Iterator[tuple[Any, bytes, list[tuple[int, int]]]]:
    yield from _conditional_trees(tree, raw)
    for recovered, _start, _end in recovered_trees(tree, parser_bytes):
        yield recovered, raw, []


def _conditional_trees(tree: Any, raw: bytes) -> Iterator[tuple[Any, bytes, list[tuple[int, int]]]]:
    if not tree.root_node.has_error:
        yield tree, raw, []
        return
    parser_bytes = tree.root_node.text
    if not parser_bytes or b"#" not in parser_bytes:
        yield tree, raw, []
        return
    fragments, regions = conditional_fragments(parser_bytes)
    if not fragments:
        yield tree, raw, regions
        return
    for variant in structural_variants(parser_bytes, fragments):
        variant_tree, _ = parse_c_source(variant)
        yield variant_tree, raw, regions


def parse_c_structure(source: str | bytes) -> tuple[Any, bytes, list[tuple[int, int]]]:
    """A same-coordinate structural AST and original conditional regions.

    Equivalent brace fragments select their first branch. This is for bounded
    source slices; inventories use every alternative rather than evaluating macros.
    """
    tree, raw = parse_c_source(source)
    return next(_conditional_trees(tree, raw))


def _function_trees(source: str) -> Iterator[tuple[Any, bytes, list[tuple[int, int]]]]:
    # Every caller reads all trees, and lint reads them twice per source: keep
    # them, so the MSVC masking and structural reparses run once per text.
    cached = recall_source_value("function_trees_memo", source)
    if cached is None:
        masked = mask_msvc_syntax(source)
        tree, parser_bytes = parse_c_source(masked)
        raw = parser_bytes if masked is source else source.encode("utf-8", errors="surrogateescape")
        masked_kr = _mask_old_style_bytes(tree, parser_bytes)
        if masked_kr is not None:
            tree, parser_bytes = parse_c_source(masked_kr)
        cached = tuple(_structure_trees(tree, raw, parser_bytes))
        store_source_value("function_trees_memo", source, cached)
    return iter(cached)


def iter_c_nodes(root: Any) -> Iterator[Any]:
    """Yield an AST's named nodes in source order without recursive frames."""
    pending = [root]
    while pending:
        node = pending.pop()
        yield node
        pending.extend(reversed(node.named_children))


def node_text(node: Any, source_bytes: bytes) -> str:
    """Return the source text for a tree-sitter node."""
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="surrogateescape")


def node_operator(node: Any, source_bytes: bytes) -> str:
    """Return the stripped ``operator`` field text of *node*, or ``""`` when absent."""
    op = node.child_by_field_name("operator")
    return node_text(op, source_bytes).strip() if op is not None else ""


def unwrap_parens(node: Any) -> Any:
    """Strip surrounding ``parenthesized_expression`` nodes (comments ignored)."""
    while node is not None and node.type == "parenthesized_expression":
        if node.named_child_count == 1:
            child = node.named_child(0)
            if child is None or child.type == "comment":
                return node
            node = child
            continue
        inner = [c for c in node.named_children if c.type != "comment"]
        if len(inner) != 1:
            return node
        node = inner[0]
    return node


def pointer_cast_pointee(
    type_desc: Any,
    data: bytes,
    specifier_type: Callable[[Any, bytes], str],
) -> tuple[str, int] | None:
    """Return ``(pointee_type, star_count)`` for a pointer ``type_descriptor``.

    *specifier_type* supplies the normalized base-type text, so callers keep
    their own text-decoding choice.
    """
    decl = type_desc.child_by_field_name("declarator")
    stars = 0
    while decl is not None and decl.type == "abstract_pointer_declarator":
        stars += 1
        decl = decl.child_by_field_name("declarator")
    if stars == 0 or decl is not None:
        return None
    base = specifier_type(type_desc, data)
    if not base:
        return None
    if stars == 1:
        return base, 1
    return f"{base} {'*' * (stars - 1)}", stars


def walk_tree[R](root: Any, step: Callable[[Any], Generator[Any, Any, R]]) -> R:
    """Run the depth-first walk *step* from *root* without one Python frame per tree level.

    ``step(node)`` is a generator: where a recursive walk would call itself on a node, it
    yields that node and receives the result its visit returns; its own ``return`` is its
    result.  A tree is as deep as its input lets it be (an expression chain, a declarator or
    ``#if`` nest), so a recursion per level raised RecursionError on a crafted file.
    """
    stack = [step(root)]
    result: Any = None
    while True:
        try:
            child = stack[-1].send(result)
        except StopIteration as done:
            stack.pop()
            if not stack:
                # StopIteration.value is untyped; here it is the root step's return, an R.
                return cast("R", done.value)
            result = done.value
            continue
        stack.append(step(child))
        result = None


def _c_escape_value(text: str) -> int | None:
    """Value of one C character escape, or None.

    *text* includes the leading backslash (``\\n``, ``\\x10``, ``\\0``).
    A value above 255 is not a bound.
    """
    if not text.startswith("\\") or len(text) < 2:
        return None
    body = text[1:]
    simple = {
        "a": 7,
        "b": 8,
        "f": 12,
        "n": 10,
        "r": 13,
        "t": 9,
        "v": 11,
        "\\": 92,
        "'": 39,
        '"': 34,
        "?": 63,
    }
    if body in simple:
        return simple[body]
    if body.startswith("x"):
        digits = body[1:]
        if digits and all(ch in "0123456789abcdefABCDEF" for ch in digits):
            value = int(digits, 16)
            return value if value <= 255 else None
        return None
    if all(ch in "01234567" for ch in body) and len(body) <= 3:
        value = int(body, 8)
        return value if value <= 255 else None
    return None


def _c_quot(left: int, right: int) -> int:
    """C toward-zero quotient. *right* is not zero.

    Integer lane only: ``int(left / right)`` rounds through a float first,
    and a quotient just below an integer can round up to it
    (``(3 * 2**52 - 1) / 3`` reads ``4503599627370495.5``, truncating to
    ``2**52`` instead of ``2**52 - 1``). ``//`` floors, so negate the
    magnitude when the signs differ and a remainder exists.
    """
    if (left < 0) != (right < 0) and left % right:
        return -(-left // right)
    return left // right


#: 32-bit MSVC scalar widths. The same numbers as ``types._PRIMITIVE_SIZES``.
_SIZEOF_PRIMITIVES: dict[str, int] = {
    "char": 1,
    "bool": 1,
    "short": 2,
    "short int": 2,
    "int": 4,
    "long": 4,
    "long int": 4,
    "float": 4,
    "double": 8,
    "long long": 8,
    "long long int": 8,
    "__int64": 8,
    "long double": 8,
    "wchar_t": 2,
}


_CHAR_PREFIX_SIZES: dict[str, int] = {"": 4, "L": 2, "u": 2, "U": 4, "u8": 1}
_STRING_PREFIX_WIDTHS: dict[str, int] = {"": 1, "u8": 1, "L": 2, "u": 2, "U": 4}


def _char_literal_size(literal_text: str) -> int | None:
    """Byte size of a character constant on the 32-bit MSVC C model."""
    quote = literal_text.find("'")
    return None if quote < 0 else _CHAR_PREFIX_SIZES.get(literal_text[:quote])


def _string_prefix_width(literal_text: str) -> int | None:
    """Bytes per code unit for a string prefix on the 32-bit MSVC model."""
    quote = literal_text.find('"')
    return None if quote < 0 else _STRING_PREFIX_WIDTHS.get(literal_text[:quote])


def _string_units(node: Any, source: bytes) -> tuple[int, int] | None:
    """(code units, unit width) of a string literal, without the NUL.

    Adjacent literals add and must share a width. A non-ASCII source
    character stays unknown.
    """
    if node.type == "concatenated_string":
        total = 0
        width: int | None = None
        for child in node.named_children:
            part = _string_units(child, source)
            if part is None:
                return None
            units, this_width = part
            if width is None:
                width = this_width
            elif width != this_width:
                return None
            total += units
        if width is None:
            return None
        return total, width
    if node.type != "string_literal":
        return None
    width = _string_prefix_width(node_text(node, source))
    if width is None:
        return None
    total = 0
    for child in node.named_children:
        if child.type == "string_content":
            text = node_text(child, source)
            if not text.isascii():
                return None
            total += len(text)
        elif child.type == "escape_sequence":
            if _c_escape_value(node_text(child, source)) is None:
                return None
            total += 1
        else:
            return None
    return total, width


def _without_calling_convention(text: str) -> str:
    """Drop one leading MSVC calling convention, or return *text*.

    ``__cdecl*row`` is ``*row``. The convention is not the name, and a
    name that only starts with the same letters stays a name.
    """
    for convention in _CALLING_CONVENTIONS_BY_LENGTH:
        if not text.startswith(convention):
            continue
        rest = text.removeprefix(convention)
        if rest[:1].isalnum() or rest[:1] == "_":
            continue
        return rest
    return text


def _spell_pointer_stars(stars: str) -> str:
    """Put a space back between a calling convention and its star.

    Normalization glues ``__cdecl *`` into ``__cdecl*``. The convention
    stays on the pointer.
    """
    for convention in _CALLING_CONVENTIONS_BY_LENGTH:
        rest = stars[len(convention) :]
        if stars.startswith(convention) and rest.startswith("*"):
            return f"{convention} {rest}"
    return stars


def is_pointer_to_array(text: str) -> bool:
    """True when *text* is ``T (*)[N]`` or ``T (*name)[N]``, not ``T *[N]``.

    A ``(*)`` inside brackets is the bound's type.
    ``int[sizeof(char (*)[4])]`` is an array of int, not a pointer.
    ``T (*name[N])`` keeps its brackets inside the parentheses, so it is
    an array of pointers, not one pointer to an array.
    ``T (__cdecl *name)[N]`` is still one pointer. The calling convention
    sits before the star and is not a dimension.
    """
    depth = 0
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "[":
            depth += 1
        elif char == "]" and depth:
            depth -= 1
        elif char == "(" and depth == 0:
            close = text.find(")", index + 1)
            if close == -1:
                return False
            inside = "".join(text[index + 1 : close].split())
            after = text[close + 1 :].lstrip()
            # Stars, then an optional name; inner brackets are
            # ``(*name[N])``. A space-stripped qualifier (``*const``) or a
            # ``__cdecl`` before the star is still this one pointer.
            if inside and "[" not in inside and "(" not in inside and after.startswith("["):
                body = _without_calling_convention(inside)
                stars = len(body) - len(body.lstrip("*"))
                ident = body[stars:]
                if stars and (not ident or ident.isidentifier()):
                    return True
        index += 1
    return False


# ``const``/``volatile`` may qualify the pointer (``* const [N]``); it is
# neither bound nor element type. A calling convention may precede the star
# (``__cdecl *[N]``); it is not the name and does not change the pointer count.
_POINTER_QUALIFIER = r"(?:\s*(?:const|volatile)\b)*"
CALLING_CONVENTION = (
    r"(?:(?:"
    + "|".join(re.escape(cc) for cc in sorted(_CALLING_CONVENTIONS, key=len, reverse=True))
    + r")\b\s*)?"
)
_ABSTRACT_POINTER_ARRAY_INNER_RE = re.compile(
    r"\A\s*("
    + CALLING_CONVENTION
    + r"\*+"
    + _POINTER_QUALIFIER
    + r")\s*((?:\[(?:[^\[\]]|\[[^\]]*\])*\])+)\s*\Z"
)
# ``(*name[N])`` is the type ``(*[N])``; the identifier is not a bound.
# ``(* const name[N])`` and ``(__cdecl *name[N])`` keep the qualifier or
# convention on the pointer. ``(*name)[N]`` (no inner brackets) does not match.
_NAMED_POINTER_ARRAY_INNER_RE = re.compile(
    r"\A\s*("
    + CALLING_CONVENTION
    + r"\*+"
    + _POINTER_QUALIFIER
    + r")\s*(?!const\b|volatile\b)[A-Za-z_]\w*\s*"
    + r"((?:\[(?:[^\[\]]|\[[^\]]*\])*\])+)\s*\Z"
)
# ``(name[N])`` is ``name[N]``. No star: this is not ``(*name[N])``.
_PAREN_ARRAY_NAME_RE = re.compile(r"\A\s*([A-Za-z_]\w*)\s*((?:\[(?:[^\[\]]|\[[^\]]*\])*\])+)\s*\Z")
# ``(*name)`` inside a bound. No brackets inside. The name is not a qualifier.
# ``(__cdecl *name)`` keeps the calling convention on the star.
_NESTED_POINTER_NAME_RE = re.compile(
    r"\A\s*("
    + CALLING_CONVENTION
    + r"\*+"
    + _POINTER_QUALIFIER
    + r")\s*(?!const\b|volatile\b)[A-Za-z_]\w*\s*\Z"
)
# Hoisted out of the per-declarator walk: the pattern text never changes, and
# rebuilding it for every parenthesized declarator re-entered ``re``'s cache.
_GROUPED_CALLING_CONVENTION_RE = re.compile(r"\(\s*(" + CALLING_CONVENTION + r")\*+")


def abstract_pointer_array_dimensions(text: str) -> tuple[int | str | None, ...] | None:
    """Dimensions of ``T (*[N])``, ``T (**[N])``, or ``T (*[N])(params)``.

    None when *text* is not that form. ``T (*)[N]`` keeps its brackets
    outside the parentheses, so it is one pointer, not an array of them.
    Each element is one pointer.
    """
    depth = 0
    start = -1
    for index, char in enumerate(text):
        if char == "(":
            if depth == 0:
                start = index
            depth += 1
        elif char == ")" and depth:
            depth -= 1
            if depth == 0 and start >= 0:
                matched = _ABSTRACT_POINTER_ARRAY_INNER_RE.match(text[start + 1 : index])
                if matched:
                    _base, dimensions = array_type_shape(f"char _{matched.group(2)}")
                    return dimensions or None
                start = -1
    return None


#: Most ``sizeof`` types folded one inside another's array bound (``int[sizeof(int[...])]``),
#: the depth :func:`array_type_shape`'s fold allows itself: each one starts that fold over.
_SIZEOF_TYPE_NESTING_MAX = 32

#: Largest ``sizeof`` extent in the 32-bit model: the whole address space.
#: A byte product past this (``sizeof(int[2**30][2])``, bounds within
#: signed-int range) is an impossible object: size unknown, mirroring
#: ``types.type_size``'s object cap.
_MAX_SIZEOF_BYTES = 0xFFFFFFFF


def _sizeof_type_size(type_text: str) -> int | None:
    """:func:`_measure_sizeof_type`, or None past :data:`_SIZEOF_TYPE_NESTING_MAX` nested ``sizeof`` types.

    The nesting is the file's to choose, and each level re-enters :func:`array_type_shape`, so
    without the cap a deep one raised RecursionError.
    """
    depth = getattr(_tls, "sizeof_depth", 0)
    if depth >= _SIZEOF_TYPE_NESTING_MAX:
        return None
    _tls.sizeof_depth = depth + 1
    try:
        return _measure_sizeof_type(type_text)
    finally:
        _tls.sizeof_depth = depth


def _measure_sizeof_type(type_text: str) -> int | None:
    """Byte size of a ``sizeof`` type on the 32-bit MSVC model, or None.

    Pointers are 4, including ``T (*)[N]``. ``T *[N]`` is an array of
    pointers. An unknown typedef and ``sizeof`` of an expression other
    than a string are unknown.
    """
    spelling = " ".join(type_text.split())
    while spelling.startswith(("const ", "volatile ")):
        spelling = spelling.split(None, 1)[1]
    # ``T (*)[N]`` is one pointer. Reading ``[N]`` as its dimension sized
    # ``sizeof(char (*)[4])`` as 16. ``T *[N]`` has no ``(*)`` and is an array.
    if is_pointer_to_array(spelling):
        return 4
    # ``T (*[N])`` is N pointers. The brackets sit inside the parentheses,
    # so the array shape never saw them and the object stayed one pointer.
    abstract = abstract_pointer_array_dimensions(spelling)
    if abstract:
        total = 4
        for bound in abstract:
            if not isinstance(bound, int) or bound < 0:
                return None
            total *= bound
            if total > _MAX_SIZEOF_BYTES:
                return None
        return total
    if "[" in spelling:
        base, dimensions = array_type_shape(spelling)
        if not dimensions:
            return None
        base_size = _sizeof_type_size(base)
        if base_size is None:
            return None
        total = base_size
        for bound in dimensions:
            if not isinstance(bound, int) or bound < 0:
                return None
            total *= bound
            if total > _MAX_SIZEOF_BYTES:
                return None
        return total
    if "*" in spelling:
        return 4
    if spelling in {"unsigned", "signed"}:
        return 4
    spelling = spelling.removeprefix("unsigned ").removeprefix("signed ")
    return _SIZEOF_PRIMITIVES.get(spelling)


def _sizeof_identifier_array(
    node: Any, source: bytes, fold: Callable[..., int | None]
) -> int | None:
    """Size of ``name[N]...`` when the element name is not a C keyword.

    Tree-sitter parses ``sizeof(wchar_t[3])`` as a subscript. ``int[2]``
    is a type and does not come here. A negative bound and an unknown
    name stay unknown.
    """
    bounds: list[int] = []
    current = node
    while current is not None and current.type == "subscript_expression":
        index = fold(current.child_by_field_name("index"))
        if index is None or index < 0:
            return None
        bounds.append(index)
        current = current.child_by_field_name("argument")
    if current is None or current.type != "identifier":
        return None
    element = _SIZEOF_PRIMITIVES.get(node_text(current, source))
    if element is None:
        return None
    total = element
    for bound in bounds:
        total *= bound
        if total > _MAX_SIZEOF_BYTES:
            return None
    return total


def _c_rem(left: int, right: int) -> int:
    """C remainder. The sign follows the dividend. *right* is not zero."""
    return left - _c_quot(left, right) * right


def _integer_cast_range(type_text: str, limit: int) -> tuple[int, int] | None:
    """Inclusive range of an integer cast that keeps the value unchanged.

    Widths are the 32-bit MSVC model (``long`` is 4, plain ``char`` is
    signed). A cast that would truncate or turn a negative into an unsigned
    bit pattern is not a range here. Pointer casts are unknown.
    """
    words = [word for word in type_text.split() if word not in {"const", "volatile"}]
    spelling = " ".join(words)
    if not spelling or "*" in spelling:
        return None
    signed = (-(limit + 1), limit)
    # An unsigned result above the signed maximum does not fit an intermediate.
    unsigned = (0, limit)
    ranges = {
        "char": (-128, 127),
        "signed char": (-128, 127),
        "unsigned char": (0, 255),
        "short": (-32768, 32767),
        "signed short": (-32768, 32767),
        "short int": (-32768, 32767),
        "signed short int": (-32768, 32767),
        "unsigned short": (0, 65535),
        "unsigned short int": (0, 65535),
        "int": signed,
        "signed": signed,
        "signed int": signed,
        "long": signed,
        "signed long": signed,
        "long int": signed,
        "signed long int": signed,
        "unsigned": unsigned,
        "unsigned int": unsigned,
        "unsigned long": unsigned,
        "unsigned long int": unsigned,
        "long long": signed,
        "signed long long": signed,
        "long long int": signed,
        "signed long long int": signed,
        "__int64": signed,
        "signed __int64": signed,
        "unsigned long long": unsigned,
        "unsigned long long int": unsigned,
        "unsigned __int64": unsigned,
    }
    return ranges.get(spelling)


def _pointer_array_element(
    normalized: str, *, int_bits: int = 32
) -> tuple[str, tuple[int | str | None, ...]] | None:
    """Element type and object dimensions of ``T (*[N])`` or ``T (*[N])[M]``.

    None when *normalized* is not that form. ``T (*)[N]`` keeps its brackets
    outside the parentheses. ``T (*[N])`` is the same array as ``T *[N]``.
    A pointee bound is folded the same way as an object bound, so ``[03]``
    and ``[3]`` name one element type.
    """
    dimensions = abstract_pointer_array_dimensions(normalized)
    if not dimensions:
        return None
    depth = 0
    start = -1
    for index, char in enumerate(normalized):
        if char == "(":
            if depth == 0:
                start = index
            depth += 1
        elif char == ")" and depth:
            depth -= 1
            if depth == 0 and start >= 0:
                matched = _ABSTRACT_POINTER_ARRAY_INNER_RE.match(normalized[start + 1 : index])
                if matched:
                    prefix = normalized[:start].rstrip()
                    stars = _spell_pointer_stars(matched.group(1))
                    pointee = normalized[index + 1 :].lstrip()
                    if not pointee:
                        gap = "" if stars.startswith("*") else " "
                        return f"{prefix}{gap}{stars}", dimensions
                    _base, pointee_dims = array_type_shape(f"char _{pointee}", int_bits=int_bits)
                    if not pointee_dims:
                        return f"{prefix} ({stars}){pointee}", dimensions
                    folded = "".join("[]" if dim is None else f"[{dim}]" for dim in pointee_dims)
                    return f"{prefix} ({stars}){folded}", dimensions
                start = -1
    return None


def _drop_one_pointer_array_name(text: str) -> str:
    """Rewrite one named pointer declarator, or return *text*.

    ``(*name[N])`` becomes ``(*[N])`` at any depth. ``(*name)[N]`` keeps
    its name at the top level. Inside a bound the name hides ``(*)[N]``,
    so ``sizeof(char (*row)[4])`` becomes ``sizeof(char (*)[4])``.
    """
    stack: list[tuple[int, int]] = []
    brackets = 0
    for index, char in enumerate(text):
        if char == "[":
            brackets += 1
        elif char == "]" and brackets:
            brackets -= 1
        elif char == "(":
            stack.append((index, brackets))
        elif char == ")" and stack:
            start, opened = stack.pop()
            inside = text[start + 1 : index]
            matched = _NAMED_POINTER_ARRAY_INNER_RE.match(inside)
            if matched:
                return text[: start + 1] + matched.group(1) + matched.group(2) + text[index:]
            if opened and text[index + 1 :].lstrip().startswith("["):
                named = _NESTED_POINTER_NAME_RE.match(inside)
                if named:
                    return text[: start + 1] + named.group(1) + text[index:]
    return text


def _drop_pointer_array_name(text: str) -> str:
    """Rewrite ``T (*name[N])`` to ``T (*[N])``.

    The identifier hid the brackets, so a named declaration was not the
    abstract array of pointers. A pointer qualifier stays
    (``(* const name[N])`` becomes ``(* const [N])``). ``T (*name)[N]``
    is one pointer and keeps its name. A name nested inside a bound,
    as in ``sizeof(char (*row)[4])`` or ``sizeof(int (*table[2])[3])``,
    is removed so the bound can fold.
    """
    # Each rewrite drops one identifier, so the text strictly shrinks;
    # *len(text)* passes bound the loop even if a future rewrite does not.
    for _ in range(len(text) + 1):
        rewritten = _drop_one_pointer_array_name(text)
        if rewritten == text:
            return text
        assert len(rewritten) < len(text)
        text = rewritten
    return text


def _drop_parenthesized_array_name(text: str) -> str:
    """Rewrite ``T (name[N])`` to ``T name[N]``.

    The parentheses hid the bound, so the declaration was one element.
    A ``(*)`` form is not this. A parenthesis inside brackets, as in
    ``sizeof(wchar_t[3])``, is the bound and is left unchanged.
    """
    depth = 0
    brackets = 0
    start = -1
    for index, char in enumerate(text):
        if char == "[":
            brackets += 1
        elif char == "]" and brackets:
            brackets -= 1
        elif char == "(" and brackets == 0:
            if depth == 0:
                start = index
            depth += 1
        elif char == ")" and depth:
            depth -= 1
            if depth == 0 and brackets == 0 and start >= 0:
                matched = _PAREN_ARRAY_NAME_RE.match(text[start + 1 : index])
                if matched:
                    prefix = text[:start]
                    insert = matched.group(1) + matched.group(2)
                    if prefix and (prefix[-1].isalnum() or prefix[-1] == "_"):
                        insert = " " + insert
                    return prefix + insert + text[index + 1 :]
                start = -1
    return text


def _has_nonempty_error(node: Any) -> bool:
    """True when *node* has an error other than an empty identifier.

    ``sizeof((int))`` parses as a cast with a zero-width operand. That
    empty identifier is the whole error; a missing token or a real
    ``ERROR`` node is not.
    """

    def step(node: Any) -> Generator[Any, bool, bool]:
        if node.type == "identifier" and node.start_byte == node.end_byte:
            return False
        if node.type == "ERROR" or node.is_missing:
            return True
        if node.has_error:
            for child in node.children:
                if (yield child):
                    return True
        return False

    return walk_tree(node, step)


def _may_be_unsigned(node: Any, source: bytes) -> bool:
    """True when the expression at *node* may have an unsigned type.

    A ``u``-suffixed literal, a ``sizeof`` (``size_t``) or a cast anywhere
    in the expression may make it unsigned.
    """

    def step(node: Any) -> Generator[Any, bool, bool]:
        if node.type in {"sizeof_expression", "cast_expression"}:
            return True
        if node.type == "number_literal":
            text = node_text(node, source)
            return "u" in text[len(text.rstrip("uUlL")) :].lower()
        for child in node.children:
            if (yield child):
                return True
        return False

    return walk_tree(node, step)


def array_type_shape(
    type_str: str, *, int_bits: int = 32
) -> tuple[str, tuple[int | str | None, ...]]:
    """Normalize a type's array bounds without changing its source spelling.

    Unknown expressions stay strings; only an omitted bound becomes None.
    Folding stays inside signed-int values so a negative intermediate can
    still produce a nonnegative bound (``4 + -2``). Nonnegative ``&``,
    ``|``, and ``^`` fold too. An integer cast that does not change the
    value folds (``(int)(2 + 2)``). A constant ``?:`` folds when both
    arms do. A comma expression folds to its rightmost operand.
    ``sizeof`` of a known 32-bit type folds (``sizeof(int)`` is 4,
    and so is ``sizeof((int))``),
    and ``sizeof`` of a string counts its code units plus one NUL at
    the literal's width (``sizeof("hi")`` is 3, ``sizeof(L"hi")`` is 6).
    A comparison of constants is 0 or 1. ``&&``, ``||``, and ``!`` are
    0 or 1, not the operand. A character constant folds (``'A'`` is 65).
    ``sizeof`` of a character constant is the size of its type
    (``sizeof('A')`` is 4, ``sizeof(L'A')`` is 2).
    ``sizeof(wchar_t[3])`` is 6. An unknown subscript stays unknown.
    ``sizeof(char (*)[4])`` is 4. ``sizeof(char *[2])`` is 8.
    ``int (*[2])[3]`` is two pointers to ``int[3]``, the same shape as
    ``int (*[1 + 1])[03]`` and ``int (*table[2])[3]``. ``int (*)[4]``
    stays one pointer. ``int (*row)[4]`` keeps its name.
    ``int (__cdecl *table[2])[3]`` is the same two pointers.
    ``char (__cdecl *row)[4]`` stays one pointer.
    A negative final bound is returned as that integer; callers
    reject it. Overflow, a negative shift, a shift count of 31 or more,
    bitwise on a negative, ``~`` on an operand that may be unsigned
    (``~0u``), and a cast that would truncate stay unknown.
    """
    normalized = " ".join(type_str.split()).replace(" *", "*")
    # ``T (*name[N])[M]`` is ``T (*[N])[M]``. The name hid both bounds,
    # so the first ``[`` was not the object's dimension.
    normalized = _drop_pointer_array_name(normalized)
    # ``T (name[N])`` is ``T name[N]``. The parentheses hid the bound.
    normalized = _drop_parenthesized_array_name(normalized)
    # In ``T (*[N])[M]``, normalize the object and pointee bounds separately
    # so equivalent spellings such as ``[2]`` and ``[1 + 1]`` agree.
    shaped = _pointer_array_element(normalized, int_bits=int_bits)
    if shaped is not None:
        return shaped
    base, bracket, suffix = normalized.partition("[")
    if not bracket:
        return normalized, ()
    if suffix == "]":
        return base.strip(), (None,)
    if suffix.endswith("]") and "[" not in suffix:
        inner = suffix[:-1].strip()
        if inner.isascii() and inner.isdigit() and (inner == "0" or not inner.startswith("0")):
            bound = int(inner)
            if 0 < bound <= (1 << (int_bits - 1)) - 1:
                return base.strip(), (bound,)
    tree, source = parse_c_source(f"int __rebrew_array[{suffix};")
    # ``sizeof((int))`` is a type; tree-sitter reports the extra parentheses
    # as a cast of an empty identifier, the only error in an otherwise
    # complete declaration. Any other error is an unfoldable bound.
    if _has_nonempty_error(tree.root_node) or len(tree.root_node.named_children) != 1:
        return normalized, ()
    declarator = tree.root_node.named_children[0].child_by_field_name("declarator")
    limit = (1 << (int_bits - 1)) - 1

    def fold(node: Any, depth: int = 0) -> int | None:
        if node is None or depth > 32:
            return None
        value = None
        if node.type == "number_literal":
            try:
                value = parse_c_integer_literal(node_text(node, source))
            except ValueError:
                return None
        elif node.type == "char_literal":
            # One character or one escape. ``'AB'`` is not a bound.
            pieces = [
                child
                for child in node.named_children
                if child.type in {"character", "escape_sequence"}
            ]
            if len(pieces) != 1:
                return None
            piece = pieces[0]
            if piece.type == "character":
                text = node_text(piece, source)
                if len(text) != 1:
                    return None
                value = ord(text)
            else:
                value = _c_escape_value(node_text(piece, source))
                if value is None:
                    return None
        elif node.type == "parenthesized_expression":
            return fold(node.named_children[0], depth + 1)
        elif node.type == "unary_expression":
            argument = fold(node.child_by_field_name("argument"), depth + 1)
            operator = node.child_by_field_name("operator")
            if argument is None or operator is None:
                return None
            match node_text(operator, source):
                case "+":
                    value = argument
                case "-":
                    value = -argument
                case "!":
                    value = int(argument == 0)
                case "~":
                    # ``~x == -x - 1`` holds only for signed operands (``~0u``
                    # is ``UINT_MAX``); the untyped fold leaves a possibly
                    # unsigned operand, and bitwise on a negative, unknown.
                    if argument < 0 or _may_be_unsigned(node, source):
                        return None
                    value = -argument - 1
                case _:
                    return None
        elif node.type == "cast_expression":
            inner = fold(node.child_by_field_name("value"), depth + 1)
            type_node = node.child_by_field_name("type")
            if inner is None or type_node is None:
                return None
            span = _integer_cast_range(node_text(type_node, source), limit)
            if span is None or not span[0] <= inner <= span[1]:
                return None
            value = inner
        elif node.type == "conditional_expression":
            # Both arms must be constant.  A name in the unused arm is
            # still not an integer constant expression.
            condition = fold(node.child_by_field_name("condition"), depth + 1)
            consequence = fold(node.child_by_field_name("consequence"), depth + 1)
            alternative = fold(node.child_by_field_name("alternative"), depth + 1)
            if condition is None or consequence is None or alternative is None:
                return None
            value = consequence if condition != 0 else alternative
        elif node.type == "comma_expression":
            # The value is the rightmost operand. Every operand must fold.
            parts = node.named_children
            if not parts:
                return None
            folded = [fold(part, depth + 1) for part in parts]
            if any(item is None for item in folded):
                return None
            value = folded[-1]
        elif node.type == "sizeof_expression":
            described = node.named_children[0] if node.named_children else None
            # ``sizeof((int))`` is a type: tree-sitter reads a cast of an
            # empty identifier wrapped in one parenthesized expression per
            # extra pair; peel those before the one-level unwrap below. A
            # real value (``sizeof((int)(1))``, ``sizeof((2))``) keeps its
            # operand.
            while described is not None and described.type == "parenthesized_expression":
                cast = described
                while cast is not None and cast.type == "parenthesized_expression":
                    cast = cast.named_children[0] if cast.named_children else None
                operand = (
                    cast.child_by_field_name("value")
                    if cast is not None and cast.type == "cast_expression"
                    else None
                )
                if operand is None or operand.start_byte != operand.end_byte:
                    break
                assert cast is not None
                described = cast.child_by_field_name("type")
            if described is not None and described.type == "parenthesized_expression":
                described = described.named_children[0] if described.named_children else None
            if described is None:
                return None
            if described.type == "char_literal":
                # ``sizeof('A')`` is 4. The value fold is a different number.
                size = _char_literal_size(node_text(described, source))
                if size is None:
                    return None
                value = size
            elif described.type == "identifier":
                # ``wchar_t`` is not a tree-sitter keyword, so
                # ``sizeof(wchar_t)`` is an identifier, not a type.
                size = _SIZEOF_PRIMITIVES.get(node_text(described, source))
                if size is None:
                    return None
                value = size
            elif described.type == "subscript_expression":
                # ``sizeof(wchar_t[3])`` is a subscript of that identifier.
                size = _sizeof_identifier_array(described, source, fold)
                if size is None:
                    return None
                value = size
            elif described.type == "type_descriptor":
                size = _sizeof_type_size(node_text(described, source))
                if size is None:
                    return None
                value = size
            elif described.type in {"string_literal", "concatenated_string"}:
                # The count includes one NUL of the literal's unit width.
                # ``sizeof("hi")`` is 3. ``sizeof(L"hi")`` is 6.
                sized = _string_units(described, source)
                if sized is None:
                    return None
                units, width = sized
                value = (units + 1) * width
            else:
                # ``sizeof(2)`` is the size of an expression's type, not 2.
                return None
        elif node.type == "binary_expression":
            left = fold(node.child_by_field_name("left"), depth + 1)
            right = fold(node.child_by_field_name("right"), depth + 1)
            if left is None or right is None:
                return None
            operator = node.child_by_field_name("operator")
            if operator is not None:
                match node_text(operator, source):
                    case "+":
                        value = left + right
                    case "-":
                        value = left - right
                    case "*":
                        value = left * right
                    case "/":
                        # Toward zero, including a negative operand.
                        # ``1 / 0`` is not a bound.  Python ``//`` floors.
                        if right == 0:
                            return None
                        value = _c_quot(left, right)
                    case "%":
                        if right == 0:
                            return None
                        value = _c_rem(left, right)
                    case "<<" | ">>":
                        # A negative operand or a count outside 0..30 is
                        # undefined for a signed 32-bit int.
                        if left < 0 or right < 0 or right >= 31:
                            return None
                        value = (
                            left << right if node_text(operator, source) == "<<" else left >> right
                        )
                    case "&" | "|" | "^":
                        # Signed bitwise is not assumed to be two's complement.
                        if left < 0 or right < 0:
                            return None
                        match node_text(operator, source):
                            case "&":
                                value = left & right
                            case "|":
                                value = left | right
                            case "^":
                                value = left ^ right
                            case _:
                                return None
                    case "<":
                        value = int(left < right)
                    case ">":
                        value = int(left > right)
                    case "<=":
                        value = int(left <= right)
                    case ">=":
                        value = int(left >= right)
                    case "==":
                        value = int(left == right)
                    case "!=":
                        value = int(left != right)
                    case "&&":
                        # 0 or 1, not the operand. Both sides must fold.
                        value = int(left != 0 and right != 0)
                    case "||":
                        value = int(left != 0 or right != 0)
                    case _:
                        return None
        # Macros stay symbolic (``value`` is None for an identifier).
        if value is None or value < -(limit + 1) or value > limit:
            return None
        return value

    dimensions: list[int | str | None] = []
    while declarator is not None and declarator.type == "array_declarator":
        size = declarator.child_by_field_name("size")
        value = fold(size)
        dimensions.insert(
            0, value if value is not None or size is None else node_text(size, source)
        )
        declarator = declarator.child_by_field_name("declarator")
    if declarator is None or declarator.type != "identifier":
        return normalized, ()
    return base.strip(), tuple(dimensions)


def mask_comments_and_literals(source: str) -> str:
    """Same-length copy of *source* with comments and string/char literals blanked.

    Uses ``tree-sitter-c`` so comments inside string literals and quotes inside
    comments are handled accurately while preserving every newline (and line
    number).  Memoized per thread via :func:`recall_source_value`.
    """
    cached: str | None = recall_source_value("comments_literals_mask_memo", source)
    if cached is not None:
        return cached
    if not any(ch in source for ch in ('"', "'", "/")):
        store_source_value("comments_literals_mask_memo", source, source)
        return source
    tree, data = parse_c_source(source)

    query = getattr(_tls, "mask_comments_query", None)
    if query is None:
        query = Query(_get_parser()[1], "(comment) @m (string_literal) @m (char_literal) @m")
        _tls.mask_comments_query = query
    nodes = QueryCursor(query).captures(tree.root_node).get("m", ())
    if not nodes:
        store_source_value("comments_literals_mask_memo", source, source)
        return source
    out = bytearray(data)
    blank_table = _BLANK_NON_NEWLINE
    for node in nodes:
        s, e = node.start_byte, node.end_byte
        out[s:e] = data[s:e].translate(blank_table)
    masked = bytes(out).decode("utf-8", errors="surrogateescape")
    store_source_value("comments_literals_mask_memo", source, masked)
    return masked


def protected_spans(source: str | bytes) -> list[tuple[int, int]]:
    """Byte spans of text a rename must NOT rewrite: literals and macro names.

    Preserve string data such as ``puts("foo")`` when renaming the symbol
    ``foo``. Macro definition names also retain their spelling.

    Returns sorted, non-overlapping ``(start, end)`` byte offsets for every
    string/character literal and for the NAME of a ``#define`` (the macro's own
    definition keeps its name; its uses elsewhere are still renamed).

    :raises ImportError: tree-sitter is unavailable.
    """
    # Native query (as in comment_nodes): a Python walk over every node cost
    # ~3x the cached parse, once per file for renames/inline-strings. Memoized
    # like mask_msvc_syntax because successive passes re-ask for the same source.
    key = source if isinstance(source, str) else None
    if key is not None:
        cached: tuple[tuple[int, int], ...] | None = recall_source_value(
            "protected_spans_memo", key
        )
        if cached is not None:
            return list(cached)
    tree, _data = parse_c_source(source)

    query = getattr(_tls, "protected_query", None)
    if query is None:
        query = Query(
            _get_parser()[1],
            "(string_literal) @lit (char_literal) @lit"
            " (preproc_def name: (_) @def) (preproc_function_def name: (_) @def)",
        )
        _tls.protected_query = query
    captures = QueryCursor(query).captures(tree.root_node)
    spans = [
        (int(node.start_byte), int(node.end_byte))
        for name in ("lit", "def")
        for node in captures.get(name, ())
    ]
    spans.sort()
    if key is not None:
        store_source_value("protected_spans_memo", key, tuple(spans))
    return spans


def _declspec_spans(source: str) -> Iterator[tuple[int, int]]:
    """Find complete MSVC attributes without revisiting an incomplete one's text."""
    keyword = "__declspec"
    end = 0
    length = len(source)
    cached_attribute = ""
    while (start := source.find(keyword, end)) >= 0:
        if cached_attribute and source.startswith(cached_attribute, start):
            end = start + len(cached_attribute)
            yield start, end
            continue
        end = start + len(keyword)
        while end < length and source[end].isspace():
            end += 1
        if end == length or source[end] != "(":
            continue

        depth = 1
        quote = ""
        end += 1
        while end < length:
            char = source[end]
            end += 1
            if quote:
                if char == "\\":
                    end += 1
                elif char == quote:
                    quote = ""
            elif char not in "()/'\"":
                continue
            elif char in ('"', "'"):
                quote = char
            elif char == "/" and source.startswith("*", end):
                closing = source.find("*/", end + 1)
                if closing < 0:
                    return
                end = closing + 2
            elif char == "/" and source.startswith("/", end):
                end = source.find("\n", end + 1)
                if end < 0:
                    return
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    if end - start <= 256:
                        cached_attribute = source[start:end]
                    yield start, end
                    break
        else:
            return


def _replace_declspecs(source: str, replacement: Callable[[str, int], str]) -> str:
    if "__declspec" not in source:
        return source
    parts: list[str] = []
    previous = 0
    for start, end in _declspec_spans(source):
        parts.extend((source[previous:start], replacement(source[start:end], start)))
        previous = end
    if not parts:
        return source
    parts.append(source[previous:])
    return "".join(parts)


def strip_declspecs(source: str) -> str:
    """Remove complete MSVC declaration attributes while keeping calling conventions."""
    return _replace_declspecs(source, lambda _text, _start: "")


def strip_cc(source: str) -> str:
    """Remove MSVC calling conventions from C source before tree-sitter parsing.

    Tree-sitter's standard C grammar doesn't recognise ``__cdecl``,
    ``__stdcall``, etc., causing parse errors.
    """
    if " __cdecl " in source:
        source = source.replace(" __cdecl ", "  ")
    if _has_cc_keyword(source):
        source = _CC_PATTERN.sub("", source)
    return strip_declspecs(source)


def _find_child(node: Any, *types: str) -> Any | None:
    """Return the first child matching any of *types*, or None."""
    for child in node.children:
        if child.type in types:
            return child
    return None


def _single_identifier_error(node: Any) -> Any | None:
    """The identifier in an ERROR that is only that token, else None."""
    if node.type != "ERROR" or node.is_missing:
        return None
    children = [child for child in node.children if child.type != "comment"]
    if (
        len(children) == 1
        and children[0].type == "identifier"
        and not children[0].has_error
        and not children[0].is_missing
    ):
        return children[0]
    return None


def _plain_header_macro(root: Any, name: bytes) -> bool:
    """A file-local define of *name* is empty or one identifier, if it exists.

    ``#define local static`` and an undefined ``ZEXPORT`` are header macros.
    ``#define local static +`` is not, and does not make the definition bounded.
    """
    raw = root.text
    if (
        raw is not None
        and b"\\\n" not in raw
        and b"\\\r\n" not in raw
        and _define_name_pattern(name).search(raw) is None
    ):
        return True
    pending = [root]
    while pending:
        current = pending.pop()
        if current.type == "preproc_function_def":
            ident = next((child for child in current.children if child.type == "identifier"), None)
            if ident is not None and ident.text == name:
                return False
            continue
        if current.type == "preproc_def":
            ident = next((child for child in current.children if child.type == "identifier"), None)
            if ident is not None and ident.text == name:
                arg = next(
                    (child for child in current.children if child.type == "preproc_arg"), None
                )
                replacement = b"" if arg is None or arg.text is None else arg.text.strip()
                if replacement and (
                    not replacement.isascii() or not replacement.decode("ascii").isidentifier()
                ):
                    return False
            continue
        pending.extend(current.children)
    return True


@lru_cache(maxsize=256)
def _define_name_pattern(name: bytes) -> re.Pattern[bytes]:
    """Cached ``#define <name>`` search pattern; _plain_header_macro runs per type token."""
    return re.compile(rb"#[ \t]*define[ \t]+" + re.escape(name) + rb"\b")


def function_definition_bounded(node: Any) -> bool:
    """True for one function_definition with an error-free body and declarator.

    A single identifier ERROR in the header is the grammar's report of an
    unknown macro (``local int name(...)`` or ``int ZEXPORT name(...)``),
    including when that macro occupies the declarator name and the real
    identifier sits in the ERROR. A define of that identifier in the same
    file must be empty or a single identifier. The body, the parameter list
    and any K&R parameter declarations must be error-free. A prototype, a
    comment, or a broken declarator or body is not a definition.
    """
    if node.type != "function_definition" or node.is_missing:
        return False
    body = node.child_by_field_name("body")
    declarator = node.child_by_field_name("declarator")
    if (
        body is None
        or declarator is None
        or body.type != "compound_statement"
        or body.has_error
        or body.is_missing
        or declarator.is_missing
    ):
        return False
    root = node
    while root.parent is not None:
        root = root.parent
    pending = [child for child in node.children if child is not body]
    while pending:
        current = pending.pop()
        if current.is_missing:
            return False
        if current.type == "type_identifier" and (
            current.text is None or not _plain_header_macro(root, current.text)
        ):
            return False
        if current.type == "ERROR":
            ident = _single_identifier_error(current)
            if ident is None or ident.text is None or not _plain_header_macro(root, ident.text):
                return False
            continue
        if current.has_error:
            pending.extend(current.children)
    return True


def find_function_name_in_node(declarator: Any, source_bytes: bytes) -> str | None:
    """Walk a declarator to find the function name identifier."""
    if declarator.type == "function_declarator" and declarator.child_count == 2:
        first = declarator.child(0)
        second = declarator.child(1)
        if (
            first is not None
            and second is not None
            and first.type == "identifier"
            and second.type == "parameter_list"
        ):
            return node_text(first, source_bytes)

    stack = [declarator]
    while stack:
        node = stack.pop()
        kind = node.type
        if kind == "function_declarator":
            # Recovery can put an export macro in the name field and the real name in ERROR.
            children = [c for c in node.children if c.type != "comment"]
            if (
                len(children) >= 3
                and children[0].type in ("identifier", "pointer_declarator")
                and children[1].type == "ERROR"
                and children[2].type == "parameter_list"
            ):
                recovered = [c for c in children[1].children if c.type != "comment"]
                if len(recovered) == 1 and recovered[0].type == "identifier":
                    return node_text(recovered[0], source_bytes)
            for child in reversed(node.children):
                ckind = child.type
                if ckind in (
                    "identifier",
                    "type_identifier",
                    "field_identifier",
                    "parenthesized_declarator",
                ):
                    stack.append(child)
        elif kind in ("pointer_declarator", "parenthesized_declarator"):
            # Search the nested function_declarator FIRST so Borland convention
            # keywords tree-sitter marks as ERROR (``far``/``pascal`` in
            # ``void far *pascal f(...)``, not C89 keywords) are not taken as the name.
            children = node.children
            for child in reversed(children):
                if child.type != "function_declarator":
                    stack.append(child)
            for child in reversed(children):
                if child.type == "function_declarator":
                    stack.append(child)
        elif kind in ("identifier", "type_identifier", "field_identifier"):
            return node_text(node, source_bytes)
        else:
            stack.extend(reversed(node.children))
    return None


def find_declarator_name(declarator: Any, source_bytes: bytes) -> str | None:
    """Walk a declarator to find the variable/function name identifier."""
    # Fast path: the common extern is a bare identifier; the generator
    # walk below would allocate a frame per node for no search.
    if declarator.type == "identifier":
        return node_text(declarator, source_bytes)

    def step(declarator: Any) -> Generator[Any, str | None, str | None]:
        if declarator.type == "identifier":
            return node_text(declarator, source_bytes)
        if declarator.type == "array_declarator":
            # int foo[10]: name is an identifier child of the array_declarator
            for child in declarator.children:
                if child.type == "identifier":
                    return node_text(child, source_bytes)
                if child.type in ("pointer_declarator", "array_declarator"):
                    name = yield child
                    if name:
                        return name
        if declarator.type == "pointer_declarator":
            for child in declarator.children:
                name = yield child
                if name:
                    return name
        if declarator.type == "init_declarator":
            for child in declarator.children:
                if child.type != "=" and child.type not in ("number_literal", "string_literal"):
                    name = yield child
                    if name:
                        return name
        # Function declarator declares a function, not a variable
        if declarator.type == "function_declarator":
            return None  # Caller should skip this
        for child in declarator.children:
            name = yield child
            if name:
                return name
        return None

    return walk_tree(declarator, step)


def find_declarator_identifier(declarator: Any, source_bytes: bytes) -> str | None:
    """Walk any declarator (including function & fn-ptr) to its identifier."""

    def step(declarator: Any) -> Generator[Any, str | None, str | None]:
        if declarator is None:
            return None
        if declarator.type == "identifier":
            return node_text(declarator, source_bytes)
        inner = declarator.child_by_field_name("declarator")
        if inner is not None:
            return (yield inner)
        for child in declarator.named_children:
            if child.type in (
                "identifier",
                "pointer_declarator",
                "array_declarator",
                "function_declarator",
                "parenthesized_declarator",
                "init_declarator",
            ):
                name = yield child
                if name:
                    return name
        return None

    return walk_tree(declarator, step)


_FUNC_DECL_SKIP: frozenset[str] = frozenset(
    {
        "initializer_list",
        "argument_list",
        "comment",
        "string_literal",
        "number_literal",
        "char_literal",
    }
)


def _has_function_declarator(node: Any) -> bool:
    """Return True if *node* or any descendant is a function_declarator."""
    pending = [node]
    while pending:
        current = pending.pop()
        ctype = current.type
        if ctype == "function_declarator":
            return True
        if ctype in _FUNC_DECL_SKIP:
            continue
        pending.extend(current.named_children)
    return False


def _count_pointer_depth(declarator: Any) -> int:
    """Count pointer depth (number of * in pointer_declarator chain)."""
    depth = 0
    node = declarator
    while node is not None and node.type == "pointer_declarator":
        depth += 1
        node = _find_child(node, "pointer_declarator")
    return depth


def _unwrap_grouping(node: Any) -> Any:
    """Drop parentheses that do not change the declarator.

    ``(*name[N])`` and ``(name[N])`` are the same objects as ``*name[N]``
    and ``name[N]``. ``(*name)[N]`` is not unwrapped here: the array sits
    outside the parentheses.
    """
    if node.type != "parenthesized_declarator":
        return node
    inner = node.child_by_field_name("declarator")
    if inner is None:
        inner = next((child for child in node.named_children), None)
    return inner if inner is not None else node


def _paren_pointer_stars(node: Any) -> int | None:
    """Star count of ``(*name)`` or ``(**name)``.

    None when *node* is not that form. Brackets inside the parentheses
    are ``(*name[N])``, an array of pointers, not one pointer.
    """
    if node is None or node.type != "parenthesized_declarator":
        return None
    inner = _unwrap_grouping(node)
    if inner.type != "pointer_declarator":
        return None
    depth = _count_pointer_depth(inner)
    cursor = inner
    while cursor is not None and cursor.type == "pointer_declarator":
        nxt = _find_child(cursor, "pointer_declarator", "array_declarator", "identifier")
        if nxt is not None and nxt.type == "array_declarator":
            return None
        cursor = nxt
    if cursor is None or cursor.type != "identifier" or not depth:
        return None
    return depth


def _pointee_array_stars(node: Any) -> int | None:
    """Stars of ``(*name)[N]`` or ``(**name)[N][M]``, else None."""
    cursor = node
    while cursor is not None and cursor.type == "array_declarator":
        stars = _paren_pointer_stars(cursor.child_by_field_name("declarator"))
        if stars:
            return stars
        cursor = cursor.child_by_field_name("declarator")
    return None


def _pointer_array_to_array(node: Any) -> tuple[int, Any] | None:
    """Stars and object array of ``(*name[N])[M]``.

    The brackets outside the parentheses are the pointee. None for
    ``(*name)[M]`` (no array inside the parentheses) and for a plain array.
    """
    if node is None or node.type != "array_declarator":
        return None
    cursor = node
    while cursor is not None and cursor.type == "array_declarator":
        inner = cursor.child_by_field_name("declarator")
        if inner is not None and inner.type == "parenthesized_declarator":
            unwrapped = _unwrap_grouping(inner)
            if unwrapped.type != "pointer_declarator":
                return None
            depth = _count_pointer_depth(unwrapped)
            scan = unwrapped
            array = None
            while scan is not None and scan.type == "pointer_declarator":
                nxt = _find_child(scan, "pointer_declarator", "array_declarator", "identifier")
                if nxt is not None and nxt.type == "array_declarator":
                    array = nxt
                    break
                scan = nxt
            if array is None or not depth:
                return None
            return depth, array
        cursor = inner
    return None


def _grouped_calling_convention(node: Any, source_bytes: bytes) -> str:
    """``__cdecl `` when a parenthesized pointer spells a calling convention.

    The convention is blanked for the grammar, so a star count cannot see
    it. ``const`` after the star is not this prefix. An empty string when
    the declarator has no calling convention.
    """
    # Only a parenthesized declarator can spell ``( <cc> *``; a plain
    # identifier/pointer/array cannot, so skip the decode + regex there.
    # Nested forms (``(*cb)`` inside an array declarator) keep the search.
    if node.type == "identifier":
        return ""
    text = node_text(node, source_bytes)
    if node.type != "parenthesized_declarator" and "(" not in text:
        return ""
    matched = _GROUPED_CALLING_CONVENTION_RE.search(text)
    if matched is None:
        return ""
    convention = matched.group(1).strip()
    return f"{convention} " if convention else ""


def _extract_array_suffix(declarator: Any, source_bytes: bytes) -> str:
    """Extract array suffix like '[10]' or '[]' from an array_declarator."""
    if declarator.type != "array_declarator":
        return ""
    parts = []
    node = declarator
    while node.type == "array_declarator":
        for child in node.children:
            if child.type == "[":
                bracket_start = child.start_byte
                bracket_open_end = child.end_byte
                for sibling in node.children:
                    if sibling.type == "]":
                        # A truncated declarator (``extern int a[;``) gets a
                        # zero-width ``]`` that leaves a dangling ``[``; only a
                        # ``]`` strictly after the ``[`` closes a span.
                        if (
                            getattr(sibling, "is_missing", False)
                            or sibling.end_byte <= bracket_open_end
                        ):
                            break
                        span = source_bytes[bracket_start : sibling.end_byte].decode(
                            "utf-8", errors="surrogateescape"
                        )
                        if not span.endswith("]") or span.count("[") != span.count("]"):
                            break
                        parts.append(span)
                        break
                break
        inner = _find_child(node, "array_declarator", "identifier", "pointer_declarator")
        if inner and inner.type == "array_declarator":
            node = inner
        else:
            break
    # tree-sitter nests array_declarators outermost-bracket-first, so
    # ``foo[10][5]`` collects "[5]" then "[10]"; the source spells
    # "[10][5]" and the suffix must match.
    return "".join(reversed(parts))


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def iter_function_name_and_proto(source: str) -> list[tuple[str, str]]:
    """Return ``(name, prototype)`` for every function definition in *source*.

    The prototype includes the return type, calling convention, name, and
    parameter list (without the body).  Definitions inside ERROR fragments are
    skipped.  This is the shared primitive behind
    :func:`extract_function_name_and_proto`, which takes the first match.
    """
    try:
        trees = _function_trees(source)
    except ImportError:
        return []

    results: list[tuple[str, str]] = []

    def walk(node: Any) -> Generator[Any]:
        if node.type == "function_definition":
            compound = _find_child(node, "compound_statement")
            if compound:
                proto_bytes = src_bytes[node.start_byte : compound.start_byte].strip()
                proto = proto_bytes.decode("utf-8", errors="surrogateescape").strip()
                # Normalise CRLF prototypes to LF so the returned proto is
                # stable regardless of the source file's line endings.
                proto = proto.replace("\r\n", "\n").replace("\r", "\n")
            else:
                proto = node_text(node, src_bytes)

            declarator = _find_child(node, "function_declarator", "pointer_declarator")
            name: str | None = None
            if declarator is not None:
                name = find_function_name_in_node(declarator, src_bytes)
            else:
                # Try deeper: sometimes the declarator is nested
                for child in node.children:
                    name = find_function_name_in_node(child, src_bytes)
                    if name:
                        break
            if name:
                results.append((name, proto))
            return

        # Skip ERROR nodes (tree-sitter marks unparseable fragments as ERROR);
        # recursing into them produces spurious matches.
        if node.type == "ERROR":
            return
        for child in node.children:
            yield child

    for tree, _raw, _regions in trees:
        src_bytes = _raw
        walk_tree(tree.root_node, walk)
    return list(dict.fromkeys(results))


def extract_function_name_and_proto(source: str) -> tuple[str, str] | None:
    """Extract the first function definition's name and prototype from C source.

    Returns ``(name, prototype_string)`` or ``None`` if no function definition
    is found.  The prototype includes the return type, calling convention, name,
    and parameter list (without the body).

    """
    results = iter_function_name_and_proto(source)
    return results[0] if results else None


def extract_function_name_from_line(line: str) -> tuple[str, str] | None:
    """Try to extract a function name and prototype from a single code line.

    Appends ``{}`` to the line so tree-sitter can recognize it as a function
    definition.

    Returns ``(name, prototype)`` or ``None``.  The *prototype* is the cleaned
    original line (with calling conventions preserved) without trailing ``{``.
    """
    # Strip BOM if present (files saved with UTF-8 BOM have it on the first line).
    if line.startswith("\ufeff"):
        line = line.lstrip("\ufeff")
    stripped = line.strip().rstrip("{;").strip()
    if not stripped:
        return None
    # Strip MSVC calling conventions so tree-sitter can parse the function
    cleaned = strip_cc(stripped)
    try:
        result = extract_function_name_and_proto(cleaned + " {}")
    except UnicodeEncodeError:
        return None
    if result:
        name, _ = result
        return name, stripped
    return None


def _pointer_kr_parameters_end(body: Any, source: bytes) -> int | None:
    """End byte of the identifier list of a pointer-returning K&R header before *body*.

    The grammar parses that header as declarations followed by a top-level block.
    """
    declaration = body.prev_named_sibling
    while declaration is not None and declaration.type in ("declaration", "comment"):
        declarator = declaration.child_by_field_name("declarator")
        stack = (
            [declarator]
            if declarator is not None and declarator.type == "pointer_declarator"
            else []
        )
        while stack:
            node = stack.pop()
            if node.type == "function_declarator":
                parameters = node.child_by_field_name("parameters")
                if (
                    parameters is None
                    or not parameters.named_children
                    or any(
                        parameter.type != "comment"
                        and (
                            parameter.type != "parameter_declaration"
                            or len(parameter.named_children) != 1
                            or parameter.named_children[0].type != "type_identifier"
                        )
                        for parameter in parameters.named_children
                    )
                ):
                    continue
                # A prototype's first token after ')' is ';', even with comments.
                tokens = [declaration]
                while tokens:
                    token = tokens.pop()
                    if token.end_byte <= parameters.end_byte or token.type == "comment":
                        continue
                    if token.child_count:
                        tokens.extend(reversed(token.children))
                    else:
                        if token.type in (
                            "identifier",
                            "type_identifier",
                            "primitive_type",
                            "type_qualifier",
                            "struct",
                            "union",
                            "enum",
                            "const",
                            "volatile",
                            "register",
                        ) and find_function_name_in_node(node, source):
                            return int(parameters.end_byte)
                        break
            stack.extend(reversed(node.named_children))
        declaration = declaration.prev_named_sibling
    return None


def _iter_function_defs(root: Any) -> Iterator[Any]:
    """Yield ``function_definition`` nodes in document order, descending only into container nodes."""
    pending = [root]
    while pending:
        node = pending.pop()
        ntype = node.type
        if ntype == "function_definition":
            yield node
        elif ntype in _FN_CONTAINER_TYPES:
            pending.extend(reversed(node.named_children))


_BODY_SCAN_RE = re.compile(
    r'(?://[^\n]*+|/\*[^*]*+\*++(?:[^/*][^*]*+\*++)*+/|"(?:[^"\\]++|\\.)*+"|\'(?:[^\'\\]++|\\.)*+\')'
    r"|#[ \t]*+(?:(if|ifdef|ifndef|elif|else|endif)\b)?[^\n\\]*+(?:\\[\s\S][^\n\\]*+)*+"
    r"|([{}])"
)

# Skip-prefix variant for top_level_body_ranges: consumes comments, string/char
# literals, non-conditional preprocessor lines, and ordinary code inside C's re
# loop so finditer allocates a Match only on { / } / conditional directives.
_BODY_FAST_RE = re.compile(
    r"(?:[^/\"'#{}]+"
    r"|//[^\n]*+"
    r"|/\*[^*]*+\*++(?:[^/*][^*]*+\*++)*+/"
    r"|/"
    r'|"(?:[^"\\]++|\\.)*+"|"'
    r"|'(?:[^'\\]++|\\.)*+'|'"
    r"|#[ \t]*+(?!(?:if|ifdef|ifndef|elif|else|endif)\b)[^\n\\]*+(?:\\[\s\S][^\n\\]*+)*+"
    r")*+"
    r"(?:(#[ \t]*+(?:if|ifdef|ifndef|elif|else|endif)\b[^\n\\]*+(?:\\[\s\S][^\n\\]*+)*+)|([{}]))"
)

# Even faster variant when '#' does not appear anywhere in source.
_BODY_FAST_NO_PP_RE = re.compile(
    r"(?:[^/\"'{}]+"
    r"|//[^\n]*+"
    r"|/\*[^*]*+\*++(?:[^/*][^*]*+\*++)*+/"
    r"|/"
    r'|"(?:[^"\\]++|\\.)*+"|"'
    r"|'(?:[^'\\]++|\\.)*+'|'"
    r")*+"
    r"([{}])"
)

# Non-code token scanner for the no-'#' fast path: checks whether any comment,
# string literal, or char literal is unclosed or contains '{'/'}'.  When none
# do, every brace in source is a real code brace and str.find avoids allocating
# one re.Match per brace.
_NON_CODE_BRACE_RE = re.compile(
    r"//[^\n]*+"
    r"|/\*[^*]*+\*++(?:[^/*][^*]*+\*++)*+/"
    r'|"(?:[^"\\]++|\\.)*+"'
    r"|'(?:[^'\\]++|\\.)*+'"
    r"|/\*"
    r'|"'
    r"|'"
)


def _has_non_code_brace(source: str) -> bool:
    for match in _NON_CODE_BRACE_RE.finditer(source):
        tok = match.group()
        if tok in ("/*", '"', "'") or "{" in tok or "}" in tok:
            return True
    return False


def _no_pp_brace_ranges(source: str) -> list[tuple[int, int, bool]] | None:
    depth = 0
    body_start = -1
    is_init = False
    ranges: list[tuple[int, int, bool]] = []
    append = ranges.append
    find = source.find
    ws = " \t\r\n"
    n_open = find("{", 0)
    n_close = find("}", 0)
    while n_open >= 0 or n_close >= 0:
        if n_open >= 0 and (n_close < 0 or n_open < n_close):
            if depth == 0:
                idx = n_open - 1
                while idx >= 0 and source[idx] in ws:
                    idx -= 1
                if idx >= 0:
                    ch = source[idx]
                    if ch == ")":
                        body_start = n_open + 1
                        is_init = False
                    elif ch == "=":
                        body_start = n_open + 1
                        is_init = True
                    else:
                        body_start = -1
                else:
                    body_start = -1
            depth += 1
            n_open = find("{", n_open + 1)
        else:
            if depth <= 0:
                return None
            depth -= 1
            if depth == 0 and body_start >= 0:
                append((body_start, n_close, is_init))
                body_start = -1
            n_close = find("}", n_close + 1)
    return ranges if depth == 0 else None


def top_level_body_ranges(source: str) -> list[tuple[int, int, bool]] | None:
    """Return ``(body_start, body_end, is_init)`` spans, or ``None`` if braces are unbalanced.

    Tracks balanced ``#if``/``#elif``/``#else``/``#endif`` brace depths so files
    with conditional blocks still skeletonize cleanly.
    """
    if "{" not in source:
        return []
    cached = recall_source_value("top_level_body_ranges_memo", source)
    if cached is not None:
        return None if cached is False else list(cached)
    if "#" not in source:
        if (
            '"' not in source and "'" not in source and "//" not in source and "/*" not in source
        ) or not _has_non_code_brace(source):
            fast = _no_pp_brace_ranges(source)
            store_source_value(
                "top_level_body_ranges_memo", source, False if fast is None else tuple(fast)
            )
            return fast
        depth = 0
        body_start = -1
        is_init = False
        ranges: list[tuple[int, int, bool]] = []
        for match in _BODY_FAST_NO_PP_RE.finditer(source):
            tok = match.group(1)
            if tok == "{":
                if depth == 0:
                    idx = match.start(1) - 1
                    while idx >= 0 and source[idx] in " \t\r\n":
                        idx -= 1
                    if idx >= 0 and source[idx] == ")":
                        body_start = match.end(1)
                        is_init = False
                    elif idx >= 0 and source[idx] == "=":
                        body_start = match.end(1)
                        is_init = True
                    else:
                        body_start = -1
                depth += 1
            else:
                if depth <= 0:
                    store_source_value("top_level_body_ranges_memo", source, False)
                    return None
                depth -= 1
                if depth == 0 and body_start >= 0:
                    ranges.append((body_start, match.start(1), is_init))
                    body_start = -1
        if depth != 0:
            store_source_value("top_level_body_ranges_memo", source, False)
            return None
        store_source_value("top_level_body_ranges_memo", source, tuple(ranges))
        return ranges

    depth = 0
    body_start = -1
    is_init = False
    ranges = []

    body_pp_depth = 0
    body_pp_ok = True
    pp_stack: list[tuple[int, list[int], bool]] = []
    for match in _BODY_FAST_RE.finditer(source):
        pp = match.group(1)
        if pp is not None:
            # Extract directive keyword right after '#' + optional spaces/tabs.
            p = 1
            n_pp = len(pp)
            while p < n_pp and pp[p] in " \t":
                p += 1
            q = p
            while q < n_pp and pp[q].isalpha():
                q += 1
            kw = pp[p:q]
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
                idx = match.start(2) - 1
                while idx >= 0 and source[idx] in " \t\r\n":
                    idx -= 1
                if idx >= 0 and source[idx] == ")":
                    body_start = match.end(2)
                    body_pp_depth = len(pp_stack)
                    body_pp_ok = True
                    is_init = False
                elif idx >= 0 and source[idx] == "=":
                    body_start = match.end(2)
                    body_pp_depth = len(pp_stack)
                    body_pp_ok = True
                    is_init = True
                else:
                    body_start = -1
            depth += 1
        else:
            if depth <= 0:
                store_source_value("top_level_body_ranges_memo", source, False)
                return None
            depth -= 1
            if depth == 0 and body_start >= 0:
                end = match.start(2)
                if not body_pp_ok or len(pp_stack) != body_pp_depth:
                    body_start = -1
                    continue
                ranges.append((body_start, end, is_init))
                body_start = -1
    if depth != 0:
        store_source_value("top_level_body_ranges_memo", source, False)
        return None
    store_source_value("top_level_body_ranges_memo", source, tuple(ranges))
    return ranges


def blank_top_level_bodies(source: str) -> str | None:
    """Blank top-level function bodies and large multi-element initializers, preserving line numbers.

    Returns ``None`` if braces are unbalanced (caller falls back to full source).
    Preserves any block containing ``ADDRESS:`` or ``extern``, unbalanced
    conditional branches, and zero-initializer candidates (initializers without
    commas or <= 32 chars).
    """
    cached = recall_source_value("skeleton_memo", source)
    if cached is not None:
        return None if cached is False else cached
    ranges = top_level_body_ranges(source)
    if ranges is None:
        store_source_value("skeleton_memo", source, False)
        return None
    if not ranges:
        store_source_value("skeleton_memo", source, source)
        return source
    out: list[str] = []
    last = 0
    for body_start, end, is_init in ranges:
        body = source[body_start:end]
        if is_init:
            if len(body) <= 32 or "," not in body or "ADDRESS:" in body:
                continue
            out.append(source[last:body_start])
            nl_count = body.count("\n")
            out.append("1" + ("\n" * nl_count) if nl_count else "1")
        else:
            if "ADDRESS:" in body or "extern" in body:
                continue
            out.append(source[last:body_start])
            nl_count = body.count("\n")
            out.append("\n" * nl_count if nl_count else " ")
        last = end
    if not out:
        store_source_value("skeleton_memo", source, source)
        return source
    out.append(source[last:])
    skeleton = "".join(out)
    store_source_value("skeleton_memo", source, skeleton)
    return skeleton


def find_c_function_definitions(source: str) -> list[tuple[str, int]]:
    """Find all C function definitions and return ``[(name, line), ...]``.

    *line* is 1-based.
    """
    if not source or not source.strip():
        return []
    cached = recall_source_value("function_definitions_memo", source)
    if cached is not None:
        return list(cached)
    try:
        parse_input = blank_top_level_bodies(source) if len(source) > 512 else None
        trees = _function_trees(parse_input if parse_input is not None else source)
    except ImportError:
        return []

    # Each (name, 1-based line) at the first byte any variant starts it, so the order is the
    # source's, then the name's: a set's order differed between processes.
    starts: dict[tuple[str, int], int] = {}

    for tree, src_bytes, _regions in trees:
        for node in _iter_function_defs(tree.root_node):
            # The declarator field only: an unknown macro before the name
            # (``int ZEXPORT deflate(...)``) is an ERROR identifier child.
            declarator = node.child_by_field_name("declarator")
            name = find_function_name_in_node(declarator, src_bytes) if declarator else None
            if name:
                key = (name, node.start_point[0] + 1)
                start_byte = node.start_byte
                prev = starts.get(key)
                if prev is None or start_byte < prev:
                    starts[key] = start_byte
    found = sorted(starts, key=lambda key: (key[1], starts[key], key[0]))
    store_source_value("function_definitions_memo", source, tuple(found))
    return found


def _blank_top_level_bodies_inplace(source: str) -> str | None:
    """Blank ASCII top-level function bodies and large initializers in-place with spaces.

    Preserves exact UTF-8 byte offsets of every top-level declaration and
    function definition so ``(name, start_byte, end_byte)`` spans are unchanged.
    """
    ranges = top_level_body_ranges(source)
    if ranges is None:
        return None
    if not ranges:
        return source
    out: list[str] = []
    last = 0
    for body_start, end, is_init in ranges:
        body = source[body_start:end]
        if not body.isascii():
            continue
        if is_init:
            if len(body) <= 32 or "," not in body:
                continue
            out.append(source[last:body_start])
            out.append("1" + " " * (len(body) - 1))
        else:
            if len(body) <= 8:
                continue
            out.append(source[last:body_start])
            out.append(" " * len(body))
        last = end
    if not out:
        return source
    out.append(source[last:])
    return "".join(out)


def function_definition_spans(source: str) -> list[tuple[str, int, int]]:
    """Return name and byte extent of each unambiguous parsed C definition.

    Memoized per thread like :func:`find_c_function_definitions`: recommend's
    twins lane and ``_definition_bodies`` re-read the same file, and lint /
    match splice both walk extents after another extractor already paid for
    the trees.
    """
    if not source or not source.strip():
        return []
    cached = recall_source_value("function_definition_spans_memo", source)
    if cached is not None:
        return list(cached)
    parse_input = _blank_top_level_bodies_inplace(source) if len(source) > 512 else None
    trees = list(_function_trees(parse_input if parse_input is not None else source))
    if (
        parse_input is not None
        and parse_input is not source
        and any(tree.root_node.has_error for tree, _, _ in trees)
    ):
        trees = list(_function_trees(source))
        parse_input = None
    spans: list[tuple[str, int, int]] = []
    for tree, parsed, _regions in trees:
        for node in _iter_function_defs(tree.root_node):
            declarator = node.child_by_field_name("declarator")
            name = find_function_name_in_node(declarator, parsed) if declarator else None
            if name:
                spans.append((name, node.start_byte, node.end_byte))
    if not spans and parse_input is not None and parse_input is not source:
        for tree, parsed, _regions in _function_trees(source):
            for node in _iter_function_defs(tree.root_node):
                declarator = node.child_by_field_name("declarator")
                name = find_function_name_in_node(declarator, parsed) if declarator else None
                if name:
                    spans.append((name, node.start_byte, node.end_byte))
    found = sorted(set(spans), key=lambda item: item[1])
    store_source_value("function_definition_spans_memo", source, tuple(found))
    return found


def find_extern_function_names(source: str) -> list[str]:
    """Find function names from ``extern`` function declarations."""
    if not source or "extern" not in source or not source.strip():
        return []
    cached = recall_source_value("extern_function_names_memo", source)
    if cached is not None:
        return list(cached)
    try:
        # Same-length blanking: without asm this is the text _function_trees
        # parsed, so the tree comes from the parse memo. strip_cc's deletion
        # joins a multi-line __declspec(...), which can change error recovery,
        # so such a source keeps strip_cc.
        joins_lines = any(
            source.find("\n", start, end) >= 0 for start, end in _declspec_spans(source)
        )
        text = strip_cc(source) if joins_lines else _mask_cc(source)
        if "extern" not in text:
            store_source_value("extern_function_names_memo", source, ())
            return []
        tree, src_bytes = parse_c_source(text)
    except ImportError:
        return []

    results: list[str] = []
    root = tree.root_node
    start = 0
    while (offset := src_bytes.find(b"extern", start)) >= 0:
        start = offset + 6
        token = root.descendant_for_byte_range(offset, start)
        if token is None or token.type != "extern":
            continue
        specifier = token.parent
        if specifier is None or specifier.type != "storage_class_specifier":
            continue
        declaration = specifier.parent
        if declaration is None or declaration.type != "declaration":
            continue
        # Ignore declarations nested in another declaration's initializer.
        parent = declaration.parent
        while parent is not None and parent.type != "declaration":
            parent = parent.parent
        if parent is not None:
            continue
        start = declaration.end_byte
        for child in declaration.named_children:
            if _has_function_declarator(child):
                name = find_function_name_in_node(child, src_bytes)
                if name:
                    results.append(name)
                break
    store_source_value("extern_function_names_memo", source, tuple(results))
    return results


# ---------------------------------------------------------------------------
# Extern variable parsing
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ExternVar:
    """A parsed extern variable declaration."""

    name: str
    type_str: str  # e.g. "int", "char *", "unsigned short"
    array_suffix: str  # e.g. "[10]", "[]", ""
    declaration: str = field(default="", compare=False)
    line: int = field(default=0, compare=False)
    end_line: int = field(default=0, compare=False)
    is_definition: bool = field(default=False, compare=False)


def _variable_name_node(node: Any) -> Any:
    """Follow a declarator's identifier node, excluding parameters and initializers."""
    while node is not None:
        if node.type == "identifier":
            return node
        inner = node.child_by_field_name("declarator")
        if inner is None and node.type == "parenthesized_declarator":
            inner = node.named_child(0) if node.named_child_count else None
        node = inner
    return None


def _variable_name(node: Any, source: bytes) -> str | None:
    """Follow a declarator's name, excluding parameters and initializers."""
    ident = _variable_name_node(node)
    if ident is None:
        return None
    return source[ident.start_byte : ident.end_byte].decode("utf-8", errors="surrogateescape")


def declares_function(node: Any) -> bool:
    """Distinguish a function from storage containing a function pointer."""
    closest = ""
    while node is not None:
        if node.type in {"function_declarator", "pointer_declarator", "array_declarator"}:
            closest = node.type
        inner = node.child_by_field_name("declarator")
        if inner is None and node.type == "parenthesized_declarator":
            inner = next(iter(node.named_children), None)
        node = inner
    return closest == "function_declarator"


def _file_scope(node: Any) -> bool:
    parent = node.parent
    while parent is not None and parent.type.startswith("preproc_"):
        parent = parent.parent
    return parent is not None and parent.type == "translation_unit"


# Substrings that make :func:`_variable_tree` rewrite the parser input.
# Anything else is already a faithful parse, so the token walk is skipped.
_VARIABLE_TREE_MARKERS: tuple[str, ...] = ("__asm", "_asm", *sorted(_CALLING_CONVENTIONS))
# Leaf tokens tree-sitter keeps whole: their text is never C code.
_OPAQUE_TOKENS = frozenset({"comment", "string_literal", "char_literal", "preproc_arg"})
# Candidate convention tokens: an identifier character on either side would
# make the token longer than the convention.
_CONVENTION_WORD_RE = re.compile(
    rb"(?<![A-Za-z0-9_])(?:"
    + b"|".join(
        re.escape(cc.encode()) for cc in sorted(_CALLING_CONVENTIONS, key=len, reverse=True)
    )
    + rb")(?![A-Za-z0-9_])"
)


def _convention_token_spans(tree: Any, raw: bytes) -> list[tuple[int, int]]:
    """Byte spans of calling-convention leaf tokens outside opaque tokens."""
    root = tree.root_node
    spans: list[tuple[int, int]] = []
    for match in _CONVENTION_WORD_RE.finditer(raw):
        start, end = match.span()
        node = root.descendant_for_byte_range(start, end)
        if node is None or node.start_byte != start or node.end_byte != end or node.child_count:
            continue
        while node is not None and node.type not in _OPAQUE_TOKENS:
            node = node.parent
        if node is None:
            spans.append((start, end))
    return spans


def _recall_variable_tree(source: str) -> tuple[Any, bytes] | None:
    """Return a same-thread normalization of *source*, if one is still cached."""
    if len(source) > _PARSE_MEMO_MAX_BYTES:
        return None
    memo: OrderedDict[str, tuple[Any, bytes]] | None = getattr(_tls, "variable_tree_memo", None)
    if memo is None:
        return None
    hit = memo.get(source)
    if hit is None:
        return None
    memo.move_to_end(source)
    return hit


def _store_variable_tree(source: str, parsed: tuple[Any, bytes]) -> None:
    """Remember *parsed* for a later scan of the same text on this thread."""
    if len(source) > _PARSE_MEMO_MAX_BYTES:
        return
    memo: OrderedDict[str, tuple[Any, bytes]] | None = getattr(_tls, "variable_tree_memo", None)
    if memo is None:
        memo = OrderedDict()
        _tls.variable_tree_memo = memo
        _tls.variable_tree_memo_bytes = 0
    elif not hasattr(_tls, "variable_tree_memo_bytes"):
        _tls.variable_tree_memo_bytes = sum(len(entry) for entry in memo)
    _remember_parse_tree(memo, source, parsed, "variable_tree_memo_bytes")


#: MSVC inline-assembly words that are operands, not symbol names.
_ASM_REGISTERS = frozenset(
    {
        "eax",
        "ebx",
        "ecx",
        "edx",
        "esi",
        "edi",
        "esp",
        "ebp",
        "eip",
        "ax",
        "bx",
        "cx",
        "dx",
        "si",
        "di",
        "sp",
        "bp",
        "ip",
        "al",
        "ah",
        "bl",
        "bh",
        "cl",
        "ch",
        "dl",
        "dh",
        "cs",
        "ds",
        "es",
        "fs",
        "gs",
        "ss",
        "st",
    }
) | {f"{prefix}{n}" for prefix in ("mm", "xmm", "cr", "dr") for n in range(16)}
_ASM_QUALIFIERS = frozenset(
    {
        "byte",
        "word",
        "dword",
        "qword",
        "tbyte",
        "ptr",
        "offset",
        "short",
        "near",
        "far",
    }
)
_ASM_OPERAND_WORDS = _ASM_REGISTERS | _ASM_QUALIFIERS


def _variable_tree(source: str) -> tuple[Any, bytes]:
    """Normalize MSVC syntax using tree-sitter tokens, preserving asm operands.

    The C grammar misparses MSVC assembly labels and may absorb declarations
    after the function into its body. Replace assembly with C expressions for
    its symbolic operands before scanning scopes. Strings/comments/macros remain
    opaque; calling conventions are masked only in the parser input. Returned
    source bytes retain their spelling at the same offsets as the parsed tree.

    A source with no assembly and no calling-convention token is returned from
    the first parse. A second scan of the same text on this thread reuses that
    result. The cache is thread-local and capped, same as :func:`parse_c_source`.
    """
    cached = _recall_variable_tree(source)
    if cached is not None:
        return cached
    if not ("_asm" in source or _has_cc_keyword(source)) or not any(
        marker in source for marker in _VARIABLE_TREE_MARKERS
    ):
        parsed = parse_c_source(source)
        _store_variable_tree(source, parsed)
        return parsed
    if "_asm" not in source:
        if "__declspec" not in source:
            cached_masked = recall_source_value("msvc_mask_memo", source)
            if cached_masked is not None:
                tree, parsed_bytes = parse_c_source(cached_masked)
                raw = (
                    parsed_bytes
                    if cached_masked is source
                    else source.encode("utf-8", errors="surrogateescape")
                )
                parsed = (tree, raw)
                _store_variable_tree(source, parsed)
                return parsed
        # Only calling conventions to mask and none on a directive or
        # continuation line: blank them in parser_bytes (comments/strings keep
        # length, raw untouched), hitting parse_memo when _function_trees
        # already parsed _mask_cc(source).
        raw = source.encode("utf-8", errors="surrogateescape")
        matches = list(_CONVENTION_WORD_RE.finditer(raw))
        on_preproc = False
        for match in matches:
            line_start = raw.rfind(b"\n", 0, match.start()) + 1
            if raw[line_start : match.start()].lstrip(b" \t").startswith(b"#"):
                on_preproc = True
                break
            if (line_start >= 2 and raw[line_start - 2 : line_start - 1] == b"\\") or (
                line_start >= 3 and raw[line_start - 3 : line_start - 1] == b"\\\r"
            ):
                on_preproc = True
                break
        if not on_preproc:
            if matches:
                blanked = bytearray(raw)
                for match in matches:
                    span_start, span_end = match.span()
                    blanked[span_start:span_end] = b" " * (span_end - span_start)
                parser_bytes = bytes(blanked)
            else:
                parser_bytes = raw
            tree, _ = parse_c_source(parser_bytes)
            parsed = (tree, raw)
            _store_variable_tree(source, parsed)
            return parsed
        tree, raw = parse_c_source(source)
        return _mask_variable_tree(source, raw, _convention_token_spans(tree, raw), [])
    tree, raw = parse_c_source(source)
    edits: list[tuple[int, int, bytes]] = []
    tokens: list[tuple[str, int, int, int, Any]] = []
    opaque = _OPAQUE_TOKENS
    cc_bytes = _CALLING_CONVENTIONS_BYTES
    asm_kw_bytes = _ASM_KEYWORDS_BYTES
    # Error-free top-level declarations without ``_asm`` or calling conventions
    # have balanced braces and need no edits; skipping them avoids tokenizing
    # unrelated functions in large TUs.
    has_cc = any(cc in raw for cc in cc_bytes)
    stack = [
        child
        for child in reversed(tree.root_node.children)
        if child.child_count == 0
        or child.has_error
        or child.type == "ERROR"
        or raw.find(b"_asm", child.start_byte, child.end_byte) >= 0
        or (has_cc and any(cc in raw[child.start_byte : child.end_byte] for cc in cc_bytes))
    ]
    tokens_append = tokens.append
    stack_pop = stack.pop
    stack_extend = stack.extend
    while stack:
        node = stack_pop()
        kind = node.type
        if kind in opaque or node.child_count == 0:
            if not node.is_missing:
                tokens_append((kind, node.start_byte, node.end_byte, node.start_point[0], node))
            continue
        stack_extend(reversed(node.children))

    convention_spans: list[tuple[int, int]] = []
    closing = _closing_braces(tokens)
    i = 0
    num_tokens = len(tokens)
    while i < num_tokens:
        kind, start, end, row, _node = tokens[i]
        if kind in opaque:
            i += 1
            continue
        tok_bytes = raw[start:end]
        if has_cc and tok_bytes in cc_bytes:
            convention_spans.append((start, end))
        if tok_bytes not in asm_kw_bytes or i + 1 == num_tokens:
            i += 1
            continue
        nxt = tokens[i + 1]
        if raw[nxt[1] : nxt[2]] == b"(":  # GNU asm expressions are valid C grammar.
            i += 1
            continue
        block = nxt[0] == "{"
        first = i + 2 if block else i + 1
        if block:
            if i + 1 not in closing:  # An unterminated block cannot establish scope.
                i += 1
                continue
            j = closing[i + 1]
        else:
            j = first
            while j < num_tokens:
                token = tokens[j]
                if token[3] != row or token[0] == "}" or raw[token[1] : token[2]] in asm_kw_bytes:
                    break
                j += 1
        body = tokens[first:j]
        labels = {node_text(a[4], raw) for a, b in pairwise(body) if b[0] == ":"}
        names: set[str] = set()
        opcode_row = -1
        prefix = False
        comment_row = -1
        for asm_kind, _a_start, _a_end, node_row, a_node in body:
            if asm_kind == ";":
                comment_row = node_row
            if node_row == comment_row or asm_kind not in {"identifier", "type_identifier"}:
                continue
            word = node_text(a_node, raw)
            if word in labels or word in {"__asm", "_asm"}:
                continue
            if node_row != opcode_row or prefix:
                opcode_row = node_row
                prefix = word.lower() in {"rep", "repe", "repne", "repz", "repnz", "lock"}
                continue
            if word.lower() not in _ASM_OPERAND_WORDS:
                names.add(word)
        stop = tokens[j][2] if block else (tokens[j][1] if j < num_tokens else len(raw))
        expressions = " ".join(name + ";" for name in sorted(names))
        replacement = ("{ " + expressions + " }" if block else expressions or ";").encode()
        replacement += b"\n" * raw[start:stop].count(b"\n")
        edits.append((start, stop, replacement))
        i = j + 1 if block else j
    return _mask_variable_tree(source, raw, convention_spans, edits)


def _mask_variable_tree(
    source: str,
    raw: bytes,
    convention_spans: list[tuple[int, int]],
    edits: list[tuple[int, int, bytes]],
) -> tuple[Any, bytes]:
    """Blank *convention_spans* in the parser input, apply asm *edits*, re-parse."""
    blanked = bytearray(raw)
    for start, end in convention_spans:
        blanked[start:end] = b" " * (end - start)
    parser_bytes = bytes(blanked)
    if edits:
        raw_parts: list[bytes] = []
        parser_parts: list[bytes] = []
        pos = 0
        for start, end, replacement in edits:
            raw_parts.append(raw[pos:start])
            raw_parts.append(replacement)
            parser_parts.append(parser_bytes[pos:start])
            parser_parts.append(replacement)
            pos = end
        raw_parts.append(raw[pos:])
        parser_parts.append(parser_bytes[pos:])
        raw = b"".join(raw_parts)
        parser_bytes = b"".join(parser_parts)
    tree, _ = parse_c_source(parser_bytes)
    parsed = (tree, raw)
    _store_variable_tree(source, parsed)
    return parsed


_EXTERN_WALK_SKIP_TYPES: frozenset[str] = frozenset(
    {
        "comment",
        "preproc_include",
        "preproc_def",
        "preproc_function_def",
        "preproc_call",
        "preproc_params",
        "type_definition",
        "struct_specifier",
        "enum_specifier",
        "union_specifier",
        "expression_statement",
        "return_statement",
        "break_statement",
        "continue_statement",
        "goto_statement",
        "call_expression",
        "assignment_expression",
        "binary_expression",
        "unary_expression",
        "string_literal",
        "number_literal",
        "char_literal",
        "identifier",
        "primitive_type",
        "type_identifier",
    }
)

_DECL_TYPE_NODE_TYPES: frozenset[str] = frozenset(
    {
        "type_qualifier",
        "primitive_type",
        "sized_type_specifier",
        "type_identifier",
        "struct_specifier",
        "enum_specifier",
        "union_specifier",
    }
)


def _no_function(_line: int) -> bool:
    return False


def find_extern_variables(
    source: str,
    *,
    include_definitions: bool = False,
    function_filter: Callable[[int], bool] | None = None,
    file_scope: bool = False,
) -> list[ExternVar]:
    """Find extern variable (non-function) declarations.

    Tree-sitter naturally distinguishes function declarations (which have
    ``function_declarator`` nodes) from variable declarations (which have
    plain ``identifier`` or ``pointer_declarator`` + ``identifier``).

    With *include_definitions*, file-scope **definitions** are returned too
    (``char g_t[4] = {...};``), not only ``extern`` declarations.  A
    definition is where a global's real type lives, so a caller comparing
    types across files -- conflict detection above all -- sees nothing useful
    without them: a definition typed ``int[4]`` in one file against an
    ``extern short`` in another is exactly the mismatch worth reporting, and it
    is invisible while only ``extern`` is parsed.  Off by default because the
    existing callers ask specifically about declarations.

    *file_scope* leaves out declarations inside function bodies. Its result
    is remembered per source; one under a *function_filter* is not.
    """
    if not source or source.isspace():
        return []
    if not include_definitions and "extern" not in source:
        return []
    cacheable = function_filter is None
    memo_attr = "extern_definition_memo" if include_definitions else "extern_variable_memo"
    if file_scope:
        memo_attr = "file_definition_memo"
        cacheable = cacheable and include_definitions
        function_filter = _no_function
    cached = recall_source_value(memo_attr, source) if cacheable else None
    if cached is not None:
        return [ExternVar(*fields) for fields in cached]
    try:
        cached_skeleton = (
            blank_top_level_bodies(source)
            if len(source) > 1024
            else recall_source_value("skeleton_memo", source)
        )
        parse_input = cached_skeleton if isinstance(cached_skeleton, str) else source
        tree, src_bytes = _variable_tree(parse_input)
        if parse_input is not source and tree.root_node.has_error:
            tree, src_bytes = _variable_tree(source)
    except ImportError:
        return []

    results: list[ExternVar] = []
    results_append = results.append
    type_decode_cache: dict[bytes, str] = {}
    type_decode_get = type_decode_cache.get
    type_node_types = _DECL_TYPE_NODE_TYPES

    def _handle_declaration(node: Any, at_file_scope: bool) -> None:
        if node.has_error:
            # Error recovery splices tokens from neighbouring lines into the
            # declaration (`a];` became a type with an unmatched `]`), so
            # neither its name nor its type can be trusted.
            return
        # Ultra-common fast path: ``extern <single-type> <identifier>;``
        if node.named_child_count == 3:
            c0 = node.named_child(0)
            if (
                c0 is not None
                and c0.type == "storage_class_specifier"
                and src_bytes[c0.start_byte : c0.end_byte] == b"extern"
            ):
                c1 = node.named_child(1)
                c2 = node.named_child(2)
                if (
                    c1 is not None
                    and c2 is not None
                    and c1.type in type_node_types
                    and c2.type == "identifier"
                ):
                    raw_t = src_bytes[c1.start_byte : c1.end_byte]
                    type_str = type_decode_get(raw_t)
                    if type_str is None:
                        type_str = raw_t.decode("utf-8", errors="surrogateescape")
                        type_decode_cache[raw_t] = type_str
                    n_start = node.start_byte
                    n_end = node.end_byte
                    raw_decl = src_bytes[n_start:n_end]
                    decl_text = raw_decl.decode("utf-8", errors="surrogateescape")
                    # Under UTF-8 with surrogateescape, len(str) == len(bytes)
                    # iff every byte maps 1:1 to a single code point (ASCII or
                    # lone invalid byte), so byte offsets index decl_text directly.
                    var_name = (
                        decl_text[c2.start_byte - n_start : c2.end_byte - n_start]
                        if len(decl_text) == n_end - n_start
                        else src_bytes[c2.start_byte : c2.end_byte].decode(
                            "utf-8", errors="surrogateescape"
                        )
                    )
                    start_line = node.start_point[0] + 1
                    end_line = start_line if "\n" not in decl_text else node.end_point[0] + 1
                    results_append(
                        ExternVar(
                            name=var_name,
                            type_str=type_str,
                            array_suffix="",
                            declaration=decl_text,
                            line=start_line,
                            end_line=end_line,
                            is_definition=False,
                        )
                    )
                    return

        named = node.named_children
        has_extern = False
        type_nodes: list[Any] = []
        for child in named:
            ctype = child.type
            if ctype == "storage_class_specifier":
                if src_bytes[child.start_byte : child.end_byte] == b"extern":
                    has_extern = True
            elif ctype == "ms_declspec_modifier":
                if b"dllimport" in src_bytes[child.start_byte : child.end_byte]:
                    return
            elif ctype in type_node_types:
                type_nodes.append(child)

        # A definition qualifies only at file scope: a local `int i = 0;`
        # inside a function body is not a global and must not be reported.
        if not (has_extern or (include_definitions and at_file_scope)):
            return

        if len(type_nodes) == 1:
            t0 = type_nodes[0]
            raw_t = src_bytes[t0.start_byte : t0.end_byte]
            type_str = type_decode_cache.get(raw_t)
            if type_str is None:
                type_str = raw_t.decode("utf-8", errors="surrogateescape")
                type_decode_cache[raw_t] = type_str
        elif type_nodes:
            parts: list[str] = []
            for c in type_nodes:
                raw_t = src_bytes[c.start_byte : c.end_byte]
                decoded = type_decode_cache.get(raw_t)
                if decoded is None:
                    decoded = raw_t.decode("utf-8", errors="surrogateescape")
                    type_decode_cache[raw_t] = decoded
                parts.append(decoded)
            type_str = " ".join(parts)
        else:
            type_str = ""

        first_result = len(results)
        for child in node.children_by_field_name("declarator"):
            ctype = child.type
            if ctype == "identifier":
                results.append(
                    ExternVar(
                        name=src_bytes[child.start_byte : child.end_byte].decode(
                            "utf-8", errors="surrogateescape"
                        ),
                        type_str=type_str,
                        array_suffix="",
                        is_definition=at_file_scope and not has_extern,
                    )
                )
                continue
            is_definition = at_file_scope and (
                not has_extern or child.child_by_field_name("value") is not None
            )
            # Single walk over the declarator spine computes declares_function,
            # whether a function_declarator appears on the spine, the unwrapped
            # init_declarator root, and the identifier node (was three walks).
            closest = ""
            saw_func = False
            name_node: Any = None
            walk_node: Any = child
            is_init = ctype == "init_declarator"
            decl: Any = None
            while walk_node is not None:
                wtype = walk_node.type
                if wtype in {"function_declarator", "pointer_declarator", "array_declarator"}:
                    closest = wtype
                    if wtype == "function_declarator":
                        saw_func = True
                elif wtype == "identifier" and (not is_init or decl is not None):
                    name_node = walk_node
                    break
                inner = walk_node.child_by_field_name("declarator")
                if inner is None and wtype == "parenthesized_declarator":
                    inner = walk_node.named_child(0) if walk_node.named_child_count else None
                if is_init and decl is None:
                    decl = inner
                walk_node = inner
            if closest == "function_declarator":
                continue
            if not is_init:
                decl = child
            if saw_func or _has_function_declarator(child):
                if decl is None:
                    continue
                if name_node is None:
                    name_node = _variable_name_node(decl)
                if name_node is None:
                    continue
                name = src_bytes[name_node.start_byte : name_node.end_byte].decode(
                    "utf-8", errors="surrogateescape"
                )
                decl_start = decl.start_byte
                decl_end = decl.end_byte
                # Fast single-pass left-to-right strip for standard ``(*name)(T p0, T p1, ...)``
                # where the outer node is a function_declarator with plain identifier params.
                spelling: bytes | None = None
                if decl.type == "function_declarator":
                    param_list = decl.child_by_field_name("parameters")
                    if param_list is not None and param_list.type == "parameter_list":
                        ns = name_node.start_byte
                        ne = name_node.end_byte
                        if ns < param_list.start_byte:
                            fast_pieces: list[bytes] = [src_bytes[decl_start:ns]]
                            pos = ne
                            fast_ok = True
                            for pnode in param_list.named_children:
                                if pnode.type != "parameter_declaration":
                                    if pnode.named_child_count:
                                        fast_ok = False
                                        break
                                    continue
                                pdecl = pnode.child_by_field_name("declarator")
                                if pdecl is None:
                                    continue
                                if pdecl.type == "identifier":
                                    ps = pdecl.start_byte
                                    pe = pdecl.end_byte
                                    if ps > pos:
                                        fast_pieces.append(src_bytes[pos:ps])
                                    pos = pe
                                else:
                                    fast_ok = False
                                    break
                            if fast_ok:
                                if pos < decl_end:
                                    fast_pieces.append(src_bytes[pos:decl_end])
                                spelling = b"".join(fast_pieces)

                if spelling is None:
                    # General fallback: nested function-pointer parameters or complex declarators.
                    removed: list[tuple[int, int]] = [(name_node.start_byte, name_node.end_byte)]
                    stack = [decl]
                    while stack:
                        part = stack.pop()
                        ptype = part.type
                        if ptype == "parameter_declaration":
                            parameter = part.child_by_field_name("declarator")
                            if parameter is not None:
                                if parameter.type == "identifier":
                                    removed.append((parameter.start_byte, parameter.end_byte))
                                else:
                                    p_ident = _variable_name_node(parameter)
                                    if p_ident is not None:
                                        removed.append((p_ident.start_byte, p_ident.end_byte))
                                    if parameter.named_child_count:
                                        stack.extend(parameter.named_children)
                            continue
                        if ptype == "parameter_list" or (
                            part.named_child_count
                            and ptype
                            not in (
                                "identifier",
                                "primitive_type",
                                "type_identifier",
                                "number_literal",
                            )
                        ):
                            stack.extend(part.named_children)
                    if len(removed) == 1:
                        s, e = removed[0]
                        spelling = src_bytes[decl_start:s] + src_bytes[e:decl_end]
                    else:
                        removed.sort()
                        pieces: list[bytes] = []
                        pos = decl_start
                        for s, e in removed:
                            if s > pos:
                                pieces.append(src_bytes[pos:s])
                            pos = max(pos, e)
                        if pos < decl_end:
                            pieces.append(src_bytes[pos:decl_end])
                        spelling = b"".join(pieces)

                if (
                    b"\n" not in spelling
                    and b"\r" not in spelling
                    and b"\t" not in spelling
                    and b"  " not in spelling
                ):
                    if b"( " in spelling:
                        spelling = spelling.replace(b"( ", b"(")
                    if b" )" in spelling:
                        spelling = spelling.replace(b" )", b")")
                    if b" ," in spelling:
                        spelling = spelling.replace(b" ,", b",")
                    compact = spelling.strip().decode("utf-8", errors="surrogateescape")
                else:
                    compact = " ".join(spelling.decode("utf-8", errors="surrogateescape").split())
                    if "( " in compact:
                        compact = compact.replace("( ", "(")
                    if " )" in compact:
                        compact = compact.replace(" )", ")")
                    if " ," in compact:
                        compact = compact.replace(" ,", ",")
                results_append(
                    ExternVar(
                        name=name,
                        type_str=type_str + " " + compact,
                        array_suffix="",
                        is_definition=is_definition,
                    )
                )
                continue
            if ctype in (
                "init_declarator",
                "pointer_declarator",
                "array_declarator",
                "parenthesized_declarator",
            ):
                # ``(*name[N])`` is ``*name[N]``; ``(*name)[N]`` stays a
                # pointer (brackets are the pointee). ``__cdecl`` is blanked
                # in the grammar, so read it from the original parentheses
                # before the star count.
                convention = _grouped_calling_convention(child, src_bytes)
                decl = _unwrap_grouping(child)
                if decl.type == "init_declarator":
                    inner = _find_child(
                        decl,
                        "pointer_declarator",
                        "array_declarator",
                        "identifier",
                        "parenthesized_declarator",
                    )
                    if inner:
                        decl = _unwrap_grouping(inner)
                # ``(*name)[N]`` needs an outer array declarator; walk the
                # chain only when the shape allows it, not for a bare
                # identifier/pointer/init-declarator (same for the
                # ``(*name[N])[M]`` grouped check below).
                stars = _pointee_array_stars(decl) if decl.type == "array_declarator" else None
                if stars:
                    name = _variable_name(decl, src_bytes)
                    if name is None:
                        continue
                    results.append(
                        ExternVar(
                            name=name,
                            type_str=(
                                f"{type_str} ({convention}{'*' * stars})"
                                f"{_extract_array_suffix(decl, src_bytes)}"
                            ),
                            array_suffix="",
                            is_definition=is_definition,
                        )
                    )
                    continue
                # ``(*name[N])[M]`` is N pointers to M elements. The
                # outer brackets are the pointee, so reading them as
                # the object's array dropped the pointers.
                grouped = _pointer_array_to_array(decl) if decl.type == "array_declarator" else None
                if grouped:
                    depth, object_array = grouped
                    name = _variable_name(decl, src_bytes)
                    if name is None:
                        continue
                    object_suffix = _extract_array_suffix(object_array, src_bytes)
                    pointee_suffix = _extract_array_suffix(decl, src_bytes)
                    results.append(
                        ExternVar(
                            name=name,
                            type_str=(
                                f"{type_str} ({convention}{'*' * depth}{object_suffix})"
                                f"{pointee_suffix}"
                            ),
                            array_suffix=object_suffix,
                            is_definition=is_definition,
                        )
                    )
                    continue
                ptr_depth = _count_pointer_depth(decl) if decl.type == "pointer_declarator" else 0

                array_suffix = ""
                arr_node = decl
                while arr_node and arr_node.type == "pointer_declarator":
                    arr_node = _find_child(arr_node, "pointer_declarator", "array_declarator")
                if arr_node and arr_node.type == "array_declarator":
                    array_suffix = _extract_array_suffix(arr_node, src_bytes)

                name = find_declarator_name(decl, src_bytes)
                if name:
                    full_type = type_str
                    if ptr_depth:
                        full_type += f" {convention}{'*' * ptr_depth}"
                    if array_suffix:
                        full_type += array_suffix
                    results.append(
                        ExternVar(
                            name=name,
                            type_str=full_type,
                            array_suffix=array_suffix,
                            is_definition=is_definition,
                        )
                    )
        if len(results) > first_result:
            start_line = node.start_point[0] + 1
            decl_text = src_bytes[node.start_byte : node.end_byte].decode(
                "utf-8", errors="surrogateescape"
            )
            end_line = start_line if "\n" not in decl_text else node.end_point[0] + 1
            for variable in results[first_result:]:
                variable.line = start_line
                variable.end_line = end_line
                variable.declaration = decl_text

    _skip_ext = _EXTERN_WALK_SKIP_TYPES
    _variant_index = 0
    for _variant_index, (variant_tree, _raw, _regions) in enumerate(
        _conditional_trees(tree, src_bytes)
    ):
        for top in variant_tree.root_node.named_children:
            tkind = top.type
            if tkind in _skip_ext:
                continue
            if tkind == "declaration":
                _handle_declaration(top, True)
                continue
            if tkind == "function_definition":
                if (
                    function_filter is not None and not function_filter(top.start_point[0] + 1)
                ) or src_bytes.find(b"extern", top.start_byte, top.end_byte) < 0:
                    continue
                pending = list(reversed(top.named_children))
                while pending:
                    cur = pending.pop()
                    kind = cur.type
                    if kind in _skip_ext:
                        continue
                    if kind == "declaration":
                        _handle_declaration(cur, False)
                        continue
                    pending.extend(reversed(cur.named_children))
                continue
            # Preprocessor block or other container at file scope: track scope per node.
            pending_scoped: list[tuple[Any, bool]] = [(top, tkind.startswith("preproc_"))]
            while pending_scoped:
                cur, is_top = pending_scoped.pop()
                kind = cur.type
                if kind in _skip_ext:
                    continue
                if kind == "declaration":
                    _handle_declaration(cur, _file_scope(cur))
                    continue
                if kind == "function_definition":
                    if (
                        function_filter is not None and not function_filter(cur.start_point[0] + 1)
                    ) or src_bytes.find(b"extern", cur.start_byte, cur.end_byte) < 0:
                        continue
                    pending_scoped.extend((c, False) for c in reversed(cur.named_children))
                    continue
                pending_scoped.extend((c, is_top) for c in reversed(cur.named_children))
    if _variant_index:
        unique: dict[tuple[str, str, int, int, str], ExternVar] = {}
        for variable in results:
            unique.setdefault(
                (
                    variable.name,
                    variable.type_str,
                    variable.line,
                    variable.end_line,
                    variable.declaration,
                ),
                variable,
            )
        results = sorted(unique.values(), key=lambda variable: variable.line)
    if cacheable:
        store_source_value(
            memo_attr,
            source,
            tuple(
                (
                    variable.name,
                    variable.type_str,
                    variable.array_suffix,
                    variable.declaration,
                    variable.line,
                    variable.end_line,
                    variable.is_definition,
                )
                for variable in results
            ),
        )
    return results


class _BodyEnd(NamedTuple):
    """Stack entry of :func:`find_variable_roles`: a function body's walk ends here."""

    line: int
    previous_uses: set[str]


class _Shadow(NamedTuple):
    """Stack entry of :func:`find_variable_roles`: *name* is local from here on."""

    name: str
    shadows: set[str]


_VARIABLE_ROLE_SKIP_KINDS: frozenset[str] = frozenset(
    {
        "number_literal",
        "string_literal",
        "char_literal",
        "comment",
        "primitive_type",
        "type_identifier",
        "field_identifier",
        "statement_identifier",
        "null",
        "true",
        "false",
        "storage_class_specifier",
        "type_qualifier",
    }
)


_IDENT_START_RE = re.compile(r"(?<![0-9A-Za-z_])[A-Za-z_]")
_INIT_OPEN_RE = re.compile(r"=[ \t\r\n]*\{")
_EXPR_QUERY_KINDS = frozenset(
    {
        "expression_statement",
        "return_statement",
        "initializer_list",
        "parenthesized_expression",
        "assignment_expression",
        "call_expression",
        "binary_expression",
        "conditional_expression",
        "update_expression",
        "unary_expression",
        "subscript_expression",
        "field_expression",
        "cast_expression",
    }
)


def _ident_query() -> Any:
    """Thread-local native query matching C identifiers."""
    query = getattr(_tls, "ident_query", None)
    if query is None:
        from tree_sitter import Query

        # Reuse the process Language from _get_parser; a second Language()
        # paid the same C binding cost on every cold TLS slot.
        query = Query(_get_parser()[1], "(identifier) @id")
        _tls.ident_query = query
    return query


def _blank_numeric_initializers(source: str) -> str:
    """Blank large pure-numeric ``= { ... }`` initializers while preserving line numbers.

    A pure-numeric initializer (no quotes, no ``#``, and no identifier start
    outside hex/numeric suffixes) cannot contain any C variable use,
    declaration, or definition.
    """
    if "{" not in source or "=" not in source or _INIT_OPEN_RE.search(source) is None:
        return source
    depth = 0
    init_start = -1
    out: list[str] = []
    last = 0
    for match in _BODY_SCAN_RE.finditer(source):
        li = match.lastindex
        if li is None or li == 1:
            continue
        if match.group(2) == "{":
            if depth == 0:
                idx = match.start() - 1
                while idx >= 0 and source[idx] in " \t\r\n":
                    idx -= 1
                init_start = match.end() if idx >= 0 and source[idx] == "=" else -1
            depth += 1
        else:
            if depth <= 0:
                return source
            depth -= 1
            if depth == 0 and init_start >= 0:
                end = match.start()
                if end - init_start > 64:
                    body = source[init_start:end]
                    if (
                        '"' not in body
                        and "'" not in body
                        and "#" not in body
                        and _IDENT_START_RE.search(body) is None
                    ):
                        out.append(source[last:init_start])
                        nl_count = body.count("\n")
                        out.append("1" + ("\n" * nl_count) if nl_count else "1")
                        last = end
                init_start = -1
    if not out:
        return source
    out.append(source[last:])
    return "".join(out)


def find_variable_roles(
    source: str,
    *,
    function_filter: Callable[[int], bool] | None = None,
    variable_filter: Callable[[str, bool], bool] | None = None,
    function_uses: dict[int, set[str]] | None = None,
    global_uses: set[str] | None = None,
    function_lines: dict[str, int] | None = None,
) -> tuple[set[str], set[str], set[str]]:
    """Return file definitions, extern declarations, and syntactic variable uses.

    This is a source inventory, not a preprocessor or linker verdict. Declaration
    names, member names, strings, and locally shadowed names are not uses. A
    tentative file-scope definition owns storage; an initialized extern does too.
    A variable filter scopes individual file declarations and their initializer uses.
    When supplied, function_uses collects each function's uses by starting line
    and global_uses collects the uses outside every function body, which is the
    third result of a walk whose function_filter rejects every function.

    The walk keeps an explicit stack: an expression chain is one tree level per
    operator, so a recursion per level failed on a sum of about a thousand terms.
    """
    from tree_sitter import QueryCursor

    parse_source = _blank_numeric_initializers(source) if len(source) > 1024 else source
    tree, src = _variable_tree(parse_source)
    definitions: set[str] = set()
    declarations: set[str] = set()
    uses: set[str] = set()
    body_depth = 0

    _skip_leaf_kinds = _VARIABLE_ROLE_SKIP_KINDS
    _preproc_branches = PREPROC_BRANCH_TYPES
    _expr_query_kinds = _EXPR_QUERY_KINDS
    _id_cursor = QueryCursor(_ident_query())
    _tuple = tuple
    _type = type
    _BodyEnd_cls = _BodyEnd

    definitions_add = definitions.add
    declarations_add = declarations.add
    uses_add = uses.add
    track_body = function_uses is not None or global_uses is not None
    src_find = src.find
    captures = _id_cursor.captures
    stack: list[Any] = []
    stack_pop = stack.pop
    stack_append = stack.append
    empty_shadows: set[str] = set()

    def _run_stack() -> None:
        nonlocal uses, uses_add, body_depth
        while stack:
            item = stack_pop()
            if _type(item) is not _tuple:
                if _type(item) is _BodyEnd_cls:
                    body_depth -= 1
                    if function_uses is not None:
                        function_uses.setdefault(item.line, set()).update(uses)
                        item.previous_uses.update(uses)
                        uses = item.previous_uses
                        uses_add = uses.add
                else:
                    item.shadows.add(item.name)
                continue
            node, shadows, file_scope = item
            kind = node.type
            if kind == "identifier":
                name = src[node.start_byte : node.end_byte].decode(
                    "utf-8", errors="surrogateescape"
                )
                if name not in shadows:
                    uses_add(name)
                    if global_uses is not None and body_depth == 0:
                        global_uses.add(name)
                continue
            if kind in _skip_leaf_kinds:
                continue
            if kind in _expr_query_kinds and src_find(b"#", node.start_byte, node.end_byte) < 0:
                for id_node in captures(node).get("id", ()):
                    name = src[id_node.start_byte : id_node.end_byte].decode(
                        "utf-8", errors="surrogateescape"
                    )
                    if name not in shadows:
                        uses_add(name)
                        if global_uses is not None and body_depth == 0:
                            global_uses.add(name)
                continue
            if kind == "declaration":
                has_extern = False
                imported = False
                for child in node.named_children:
                    ctype = child.type
                    if (
                        ctype == "storage_class_specifier"
                        and child.end_byte - child.start_byte == 6
                        and src[child.start_byte : child.end_byte] == b"extern"
                    ):
                        has_extern = True
                    elif (
                        ctype == "ms_declspec_modifier"
                        and src_find(b"dllimport", child.start_byte, child.end_byte) >= 0
                    ):
                        imported = True
                steps: list[tuple[Any, set[str], bool] | _Shadow] = []
                for declarator in node.children_by_field_name("declarator"):
                    declarator_name = _variable_name(declarator, src)
                    if not declarator_name or declares_function(declarator):
                        continue
                    name = declarator_name
                    value = declarator.child_by_field_name("value")
                    if file_scope:
                        is_definition = not imported and (not has_extern or value is not None)
                        if variable_filter is not None and not variable_filter(name, is_definition):
                            continue
                        if is_definition:
                            definitions_add(name)
                        else:
                            declarations_add(name)
                    elif not has_extern:
                        steps.append(_Shadow(name, shadows))
                    if value is not None and value.type not in _skip_leaf_kinds:
                        steps.append((value, shadows, False))
                for step in reversed(steps):
                    stack_append(step)
                continue
            if kind in {"compound_statement", "for_statement"}:
                children = node.named_children
                if children:
                    local = shadows.copy() if shadows else set()
                    for child in reversed(children):
                        if child.type not in _skip_leaf_kinds:
                            stack_append((child, local, False))
                continue
            if kind == "function_definition":
                # ``start_point`` carries the row: O(1) per definition, not an
                # O(definitions x bytes) newline recount on the data-scan and
                # dependency-graph paths.
                line = node.start_point[0] + 1
                if function_filter is not None and not function_filter(line):
                    continue
                local = shadows.copy() if shadows else set()
                declarator = node.child_by_field_name("declarator")
                if declarator is not None:
                    if function_lines is not None:
                        fn_name = find_function_name_in_node(declarator, src)
                        if fn_name:
                            function_lines[fn_name] = line
                    parts = [declarator]
                    while parts:
                        part = parts.pop()
                        if part.type == "parameter_declaration":
                            param_name = _variable_name(part.child_by_field_name("declarator"), src)
                            if param_name:
                                local.add(param_name)
                        else:
                            pchildren = part.named_children
                            if pchildren:
                                parts.extend(pchildren)
                body = node.child_by_field_name("body")
                if body is not None:
                    if track_body:
                        stack_append(_BodyEnd_cls(line, uses))
                        if function_uses is not None:
                            uses = set()
                            uses_add = uses.add
                        body_depth += 1
                    stack_append((body, local, False))
                continue
            if kind[0] == "p" and kind.startswith("preproc_"):
                # Raw conditional branches can contain source facts; macro bodies
                # are not C expression references and require preprocessing.
                if kind in _preproc_branches:
                    heads = (
                        node.child_by_field_name("condition"),
                        node.child_by_field_name("name"),
                    )
                    for child in reversed(node.named_children):
                        if child not in heads and child.type not in _skip_leaf_kinds:
                            stack_append((child, shadows, file_scope))
                continue
            children = node.named_children
            if children:
                for child in reversed(children):
                    ctype = child.type
                    if ctype == "identifier":
                        name = src[child.start_byte : child.end_byte].decode(
                            "utf-8", errors="surrogateescape"
                        )
                        if name not in shadows:
                            uses_add(name)
                            if global_uses is not None and body_depth == 0:
                                global_uses.add(name)
                    elif ctype not in _skip_leaf_kinds:
                        stack_append((child, shadows, file_scope))

    for variant_tree, _raw, _regions in _conditional_trees(tree, src):
        root_children = variant_tree.root_node.named_children
        for node in reversed(root_children):
            if node.type not in _skip_leaf_kinds:
                stack_append((node, empty_shadows, True))
        if stack:
            _run_stack()
    return definitions, declarations, uses


# ---------------------------------------------------------------------------
# Plain declaration type extraction (tree-sitter-c)
# ---------------------------------------------------------------------------


def _find_ident_node(node: Any, raw: bytes, target: str) -> Any | None:
    """Return the identifier AST node matching *target* inside *node*."""

    def step(node: Any) -> Generator[Any, Any | None, Any | None]:
        if node.type == "identifier" and node_text(node, raw) == target:
            return node
        for child in node.children:
            found = yield child
            if found is not None:
                return found
        return None

    return walk_tree(node, step)


def type_from_declaration(decl: str, var_name: str) -> str | None:
    """Extract the C type string for *var_name* from a single declaration line.

    Uses ``tree-sitter-c`` to locate *var_name* in the declarator and removes
    only that identifier span while preserving qualifiers, calling conventions,
    pointer-to-array parentheses, and function-pointer suffixes.
    """
    text = decl.strip().rstrip(";").strip()
    if not text or var_name not in text:
        return None
    if text.startswith(("extern ", "extern\t")):
        text = text[6:].lstrip()
    probe = text + ";"
    masked = mask_msvc_syntax(probe)
    tree, raw = parse_c_source(masked)
    orig_raw = probe.encode("utf-8", errors="surrogateescape")
    decl_node = next((c for c in tree.root_node.named_children if c.type == "declaration"), None)
    if decl_node is None:
        return None
    declarator = decl_node.child_by_field_name("declarator")
    if declarator is None:
        return None
    if declarator.type == "init_declarator":
        declarator = declarator.child_by_field_name("declarator")
    if declarator is None:
        return None
    ident = _find_ident_node(declarator, raw, var_name)
    if ident is None:
        return None
    # Splice out the identifier bytes from the original (unmasked) declaration
    # so calling conventions like __cdecl / WINAPI stay intact.
    before = orig_raw[: ident.start_byte].decode("utf-8", errors="surrogateescape").rstrip()
    after = orig_raw[ident.end_byte : -1].decode("utf-8", errors="surrogateescape").lstrip()
    # Collapse redundant whitespace inside empty/parenthesized declarators:
    # - `int (counts[4])` -> `int[4]` (parenthesized non-pointer array)
    # - `char (*row)[4]` -> `char (*)[4]`
    # - `int (*table[4])` -> `int (*[4])`
    # - `int *table[4]` -> `int *[4]`
    if before.endswith("(") and after.startswith(")"):
        # Trivial `(name)` with nothing else inside parens
        before = before[:-1].rstrip()
        after = after[1:].lstrip()
    elif before.endswith("(") and after.startswith("["):
        # Check for `(name[N])` without `*`: unwrap the redundant parens
        close_idx = after.find(")")
        if close_idx != -1:
            before = before[:-1].rstrip()
            after = after[:close_idx].rstrip() + after[close_idx + 1 :].lstrip()
    if not after:
        return before or None
    result = f"{before}{after}" if after.startswith((")", "[", "(")) else f"{before} {after}"
    result = _OPEN_PAREN_WS_RE.sub("(", result)
    result = _WS_CLOSE_PAREN_RE.sub(")", result)
    return result.strip() or None


def _on_directive_line(
    text: str, pos: int, line_start: int, previous_line_start: int, previous_is_directive: bool
) -> bool:
    """Whether *pos* sits on a preprocessor directive line or one of its continuations."""
    while not text[line_start:pos].lstrip(" \t").startswith("#"):
        line_end = line_start - 1
        if line_end > 0 and text[line_end - 1] == "\r":
            line_end -= 1
        if line_end <= 0 or text[line_end - 1] != "\\":
            return False
        pos = line_end
        line_start = text.rfind("\n", 0, pos) + 1
        # Reaching the last checked line through a continuation means the
        # rest of the backward walk would resolve to that line's status.
        if line_start == previous_line_start:
            return previous_is_directive
    return True


def _directive_line_checker(source: str) -> Callable[[int], bool]:
    """Reuse a line's directive status for successive token starts in source order."""
    previous_pos = 0
    previous_line_start = -1
    is_directive = False

    def check(pos: int) -> bool:
        nonlocal previous_pos, previous_line_start, is_directive
        newline = source.rfind("\n", previous_pos, pos)
        if newline >= 0 or previous_pos == 0:
            line_start = newline + 1
            is_directive = _on_directive_line(
                source, pos, line_start, previous_line_start, is_directive
            )
            previous_line_start = line_start
        previous_pos = pos
        return is_directive

    return check


def _mask_cc(source: str) -> str:
    """Hide compiler extensions while retaining AST byte offsets in the original text.

    Directive lines keep their text: a ``#define`` whose whole value was blanked
    has no value token, and the grammar takes the next line as its value.
    """
    has_directive = "#" in source
    if _has_cc_keyword(source):
        if has_directive:
            cc_is_directive = _directive_line_checker(source)
            source = _CC_PATTERN.sub(
                lambda match: (
                    match[0] if cc_is_directive(match.start()) else _blank_cc_match(match)
                ),
                source,
            )
        else:
            source = _CC_PATTERN.sub(_blank_cc_match, source)
    if "__declspec" not in source:
        return source

    declspec_is_directive = _directive_line_checker(source) if has_directive else None

    def blank(text: str, start: int) -> str:
        if declspec_is_directive is not None and declspec_is_directive(start):
            return text
        if text.isascii() and "\n" not in text and "\r" not in text:
            return " " * len(text)
        raw = text.encode("utf-8", errors="surrogateescape")
        return raw.translate(_BLANK_NON_NEWLINE).decode("ascii")

    return _replace_declspecs(source, blank)


_ASM_KEYWORDS = frozenset({"__asm", "_asm"})
_ASM_KEYWORDS_BYTES: frozenset[bytes] = frozenset({b"__asm", b"_asm"})
_CALLING_CONVENTIONS_BYTES: frozenset[bytes] = frozenset(
    cc.encode("ascii") for cc in _CALLING_CONVENTIONS
)


def _closing_braces(tokens: Sequence[tuple[Any, ...]]) -> dict[int, int]:
    """Index of the ``}`` token closing each ``{`` token of *tokens* (kind first), matched once.

    A ``{`` that never closes has no entry.  Scanning forward from each ``__asm {`` instead cost
    a scan to the end per unclosed block.
    """
    closing: dict[int, int] = {}
    opened: list[int] = []
    for k, token in enumerate(tokens):
        if token[0] == "{":
            opened.append(k)
        elif token[0] == "}" and opened:
            closing[opened.pop()] = k
    return closing


_ASM_OUTER_RE = re.compile(
    rb"//[^\n]*+"
    rb"|/\*[^*]*+\*++(?:[^/*][^*]*+\*++)*+/"
    rb'|"(?:[^"\\]++|\\.)*+"'
    rb"|'(?:[^'\\]++|\\.)*+'"
    rb"|#[ \t]*+[^\n\\]*+(?:\\(?:\r\n|[\s\S])[^\n\\]*+)*+"
    rb"|(?<![A-Za-z0-9_$])(__?asm)(?![A-Za-z0-9_$])"
)

_ASM_BLOCK_RE = re.compile(
    rb"(//[^\n]*+|/\*[^*]*+\*++(?:[^/*][^*]*+\*++)*+/)"
    rb'|"(?:[^"\\]++|\\.)*+"'
    rb"|'(?:[^'\\]++|\\.)*+'"
    rb"|([{}])"
)

_ASM_LINE_RE = re.compile(
    rb"(//[^\n]*+|/\*[^*]*+\*++(?:[^/*][^*]*+\*++)*+/)"
    rb'|"(?:[^"\\]++|\\.)*+"'
    rb"|'(?:[^'\\]++|\\.)*+'"
    rb"|(\}|(?<![A-Za-z0-9_$])__?asm(?![A-Za-z0-9_$]))"
)

_ASCII_WS_BYTES = frozenset(b" \t\r\n\f\v")
_ASCII_HWS_BYTES = frozenset(b" \t\r\f\v")


def _emit_asm_segments(
    start: int, end: int, comments: list[tuple[int, int]]
) -> list[tuple[str, int, int, int]]:
    """Split ``[start, end)`` around *comments* into ``(kind, s, e, 0)`` tuples."""
    if not comments:
        return [("asm", start, end, 0)]
    out: list[tuple[str, int, int, int]] = []
    cur = start
    for c_start, c_end in comments:
        if c_start > cur:
            out.append(("asm", cur, c_start, 0))
        out.append(("comment", c_start, c_end, 0))
        cur = c_end
    if cur < end:
        out.append(("asm", cur, end, 0))
    return out


def _msvc_asm_token_groups(masked: str) -> Iterator[list[tuple[str, int, int, int]]]:
    """Yield token groups for MSVC statements, retaining comment tokens.

    A group starts at an ``__asm``/``_asm`` token, so a source whose bytes hold
    neither spelling yields nothing and is not parsed.
    """
    if "_asm" not in masked:
        return
    data = masked.encode("utf-8", errors="surrogateescape")
    n = len(data)
    pos = 0
    ws = _ASCII_WS_BYTES
    hws = _ASCII_HWS_BYTES
    # Populated lazily only when an unclosed '__asm {' reaches EOF: maps every
    # matched '{' offset >= tail_start to its closing '}' end offset, and keeps
    # comments in [tail_start, n) so nested/subsequent blocks stay O(N) total.
    tail_start: int | None = None
    tail_closing: dict[int, int] = {}
    tail_comments: list[tuple[int, int]] = []
    tail_comment_starts: list[int] = []
    while pos < n:
        match = _ASM_OUTER_RE.search(data, pos)
        if match is None:
            return
        if match.group(1) is None:
            pos = match.end()
            continue
        asm_start, asm_end = match.span(1)
        # Skip whitespace to inspect the very next token.
        p = asm_end
        while p < n and data[p] in ws:
            p += 1
        if p >= n:
            return
        ch = data[p]
        if ch == 40:  # '(' — GNU asm expression
            pos = asm_end
            continue
        if ch == 123:  # '{' — braced __asm { ... } block
            if tail_start is not None and p >= tail_start:
                close_end = tail_closing.get(p, -1)
                if close_end < 0:
                    pos = asm_end
                    continue
                lo = bisect_right(tail_comment_starts, p)
                hi = bisect_right(tail_comment_starts, close_end - 1)
                yield _emit_asm_segments(asm_start, close_end, tail_comments[lo:hi])
                pos = close_end
                continue
            opened: list[int] = [p]
            comments: list[tuple[int, int]] = []
            local_closing: dict[int, int] = {}
            close_end = -1
            for bm in _ASM_BLOCK_RE.finditer(data, p + 1):
                if bm.group(1) is not None:
                    comments.append(bm.span(1))
                    continue
                brace = bm.group(2)
                if brace == b"{":
                    opened.append(bm.start(2))
                elif brace == b"}":
                    open_pos = opened.pop()
                    end_pos = bm.end(2)
                    if not opened:
                        close_end = end_pos
                        break
                    local_closing[open_pos] = end_pos
            if close_end < 0:  # unterminated block reached EOF; cache tail once
                tail_start = p
                tail_closing = local_closing
                tail_comments = comments
                tail_comment_starts = [c_start for c_start, _ in comments]
                pos = asm_end
                continue
            yield _emit_asm_segments(asm_start, close_end, comments)
            pos = close_end
            continue
        # One-line __asm statement: consume tokens on the same line until newline,
        # '}', or another __asm/_asm keyword.
        nl = data.find(b"\n", asm_end)
        line_end = nl if nl >= 0 else n
        if p >= line_end:
            # Next token is on a later line: yield only the keyword itself.
            yield [("asm", asm_start, asm_end, 0)]
            pos = asm_end
            continue
        comments = []
        stop = line_end
        for lm in _ASM_LINE_RE.finditer(data, asm_end):
            if lm.start() >= line_end:
                break
            if lm.group(1) is not None:
                c_start, c_end = lm.span(1)
                comments.append((c_start, c_end))
                if c_end > line_end:
                    stop = c_end
                    break
                continue
            if lm.group(2) is not None:
                stop = lm.start(2)
                break
        # Trim trailing horizontal whitespace before stop (unless a comment ends at stop).
        if not comments or comments[-1][1] < stop:
            while stop > asm_end and data[stop - 1] in hws:
                stop -= 1
        yield _emit_asm_segments(asm_start, stop, comments)
        pos = stop


def msvc_asm_spans(source: str) -> list[tuple[int, int]]:
    """Return byte spans of MSVC inline assembly, excluding surrounding C.

    Comments, literals and preprocessor arguments are opaque to the shared
    tree-sitter token scan. Braced blocks and one-line statements include their
    keyword and delimiters; GNU asm expressions are not MSVC statements.
    """
    if not any(keyword in source for keyword in _ASM_KEYWORDS):
        return []
    cached: tuple[tuple[int, int], ...] | None = recall_source_value("msvc_asm_spans_memo", source)
    if cached is not None:
        return list(cached)
    spans = tuple((group[0][1], group[-1][2]) for group in _msvc_asm_token_groups(_mask_cc(source)))
    store_source_value("msvc_asm_spans_memo", source, spans)
    return list(spans)


def mask_msvc_syntax(source: str) -> str:
    """Same-length copy of *source* whose MSVC extensions are blanked for parsing.

    Calling conventions, ``__declspec(...)`` and inline assembly (``__asm {
    ... }`` blocks and one-line ``__asm`` statements) become spaces; newlines
    and comments stay. The C grammar otherwise turns ``Sample* __cdecl f(...)``
    into an expression and ``mov edi, picks`` into a declaration of ``picks``.
    Every byte offset of the result is the offset of the same text in
    *source*, so a tree parsed from it addresses *source* directly.
    """
    if not _has_cc_keyword(source) and "_asm" not in source:
        return source
    cached: str | None = recall_source_value("msvc_mask_memo", source)
    if cached is not None:
        return cached
    masked = _mask_cc(source)
    if any(keyword in masked for keyword in _ASM_KEYWORDS):
        groups = list(_msvc_asm_token_groups(masked))
        store_source_value(
            "msvc_asm_spans_memo",
            source,
            tuple((group[0][1], group[-1][2]) for group in groups),
        )
        data: bytes | None = None
        out: bytearray | None = None
        for group in groups:
            for node_kind, node_start, node_end, _row in group:
                if node_kind != "comment":
                    if out is None:
                        data = masked.encode("utf-8", errors="surrogateescape")
                        out = bytearray(data)
                    assert data is not None
                    out[node_start:node_end] = data[node_start:node_end].translate(
                        _BLANK_NON_NEWLINE
                    )
        if out is not None:
            masked = bytes(out).decode("utf-8", errors="surrogateescape")
    # Definition hashes and the asm-dump lint mask the texts the definition
    # scans already masked; the asm token walk is the cost.
    store_source_value("msvc_mask_memo", source, masked)
    return masked


#: tree-sitter's preprocessor conditional branch nodes (``preproc_elifdef`` is ``#elifdef``
#: and ``#elifndef``).
PREPROC_BRANCH_TYPES: frozenset[str] = frozenset(
    {"preproc_if", "preproc_ifdef", "preproc_elif", "preproc_elifdef", "preproc_else"}
)

#: Nodes whose named children are at file scope when the node is.
FILE_SCOPE_CONTAINERS: frozenset[str] = PREPROC_BRANCH_TYPES | {"translation_unit"}


#: Byte pattern for a declaration semicolon followed only by whitespace,
#: comments, or preprocessor lines before a block opening brace (the shape
#: tree-sitter produces for pointer-returning K&R parameter declarations).
_KR_CANDIDATE_RE = re.compile(
    rb";(?:[ \t\r\n]++|//[^\n]*+|/\*[^*]*+\*++(?:[^/*][^*]*+\*++)*+/|#[^\n\\]*+(?:\\[\s\S][^\n\\]*+)*+)*+\{"
)


def _mask_old_style_bytes(tree: Any, data: bytes) -> bytes | None:
    """Return masked bytes when *tree* has pointer-returning K&R parameter declarations, else None."""
    if b"*" not in data or b"{" not in data or b";" not in data:
        return None
    if not tree.root_node.has_error and _KR_CANDIDATE_RE.search(data) is None:
        return None
    spans = []
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type in FILE_SCOPE_CONTAINERS:
            pending.extend(node.named_children)
        elif node.type == "compound_statement" and node.parent.type in FILE_SCOPE_CONTAINERS:
            end = _pointer_kr_parameters_end(node, data)
            if end is not None:
                spans.append((end, int(node.start_byte)))
    if not spans:
        return None
    out = bytearray(data)
    spans.sort()
    for start, end in spans:
        out[start:end] = data[start:end].translate(_BLANK_NON_NEWLINE)
    if b"/*" in data or b"//" in data:
        # Two-pointer overlap check over sorted spans and sorted comment_nodes:
        # O(comments + spans) instead of O(comments * spans).
        s_idx = 0
        n_spans = len(spans)
        for comment in comment_nodes(tree):
            c_start = comment.start_byte
            c_end = comment.end_byte
            while s_idx < n_spans and spans[s_idx][1] <= c_start:
                s_idx += 1
            if s_idx < n_spans and spans[s_idx][0] < c_end:
                out[c_start:c_end] = data[c_start:c_end]
    return bytes(out)


def mask_old_style_parameters(source: str) -> str:
    """Same-length copy of *source* whose pointer-returning K&R parameter declarations are blanked.

    The grammar parses ``int f(a) int a; {...}`` but turns ``char *f(a) int a; {...}`` into a
    declaration followed by a top-level block. For that shape every byte between the identifier
    list and the block, except newlines and comments, becomes a space, so the definition parses
    with its identifier list as the parameters. Byte offsets are unchanged.
    """
    if "*" not in source or "{" not in source or ";" not in source:
        return source
    tree, data = parse_c_source(source)
    masked = _mask_old_style_bytes(tree, data)
    return source if masked is None else masked.decode("utf-8", errors="surrogateescape")


def mask_va_arg_types(source: str) -> str:
    """Make standard va_arg type operands parseable at unchanged byte offsets.

    The grammar treats va_arg as an ordinary call, whose second argument is an
    expression rather than a type. Validate that operand as a cast type before
    replacing it with zero for structural validation. Other syntax, including
    errors in the first operand or surrounding body, is left to the grammar.
    This is a parser view only; definition hashes must use the original bytes.
    Only grammar-exposed call nodes are normalized; valid nested macro types
    hidden by the grammar may still be rejected.
    """
    if "va_arg" not in source:
        return source
    tree, data = parse_c_source(source)
    masked: bytearray | None = None
    pending = [tree.root_node]
    calls = []
    while pending:
        node = pending.pop()
        if data.find(b"va_arg", node.start_byte, node.end_byte) < 0:
            continue
        pending.extend(node.named_children)
        if node.type == "call_expression":
            calls.append(node)
    # Nested calls in a sizeof/type expression must be normalized before the
    # containing type is probed, using that already-normalized parser view.
    for node in reversed(calls):
        function = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if (
            function is None
            or function.type != "identifier"
            or node_text(function, data) != "va_arg"
        ):
            continue
        if args is None or args.children[-1].type != ")" or args.children[-1].is_missing:
            continue
        commas = [child for child in args.children if child.type == ","]
        if len(commas) != 1:
            continue
        start, end = commas[0].end_byte, args.children[-1].start_byte
        slice_bytes = bytes(masked[start:end]) if masked is not None else data[start:end]
        probe = b"(" + slice_bytes + b")0;"
        cast_tree, _ = parse_c_source(probe)
        statements = cast_tree.root_node.named_children
        if cast_tree.root_node.has_error or len(statements) != 1:
            continue
        expressions = statements[0].named_children
        if (
            len(expressions) != 1
            or expressions[0].type != "cast_expression"
            or expressions[0].end_byte != len(probe) - 1
        ):
            continue
        type_node = expressions[0].child_by_field_name("type")
        if type_node is None:
            continue
        if masked is None:
            masked = bytearray(data)
        masked[start:end] = data[start:end].translate(_BLANK_NON_NEWLINE)
        masked[start + type_node.start_byte - 1] = ord("0")
    if masked is None:
        return source
    return masked.decode("utf-8", errors="surrogateescape")


def prototype_name_span(prototype: str) -> tuple[str, int, int] | None:
    """Return the function identifier and its byte span in a C declarator."""
    tree, source = parse_c_source(_mask_cc(prototype.rstrip(";") + ";"))
    for declaration in tree.root_node.children:
        declarator = declaration.child_by_field_name("declarator")
        if declarator is None:
            continue
        name = find_function_name_in_node(declarator, source)
        if not name:
            continue
        pending = [declarator]
        while pending:
            node = pending.pop()
            if node.type == "identifier" and node_text(node, source) == name:
                return name, int(node.start_byte), int(node.end_byte)
            pending.extend(reversed(node.children))
    return None


def _declarator_identifier(node: Any) -> Any | None:
    """The identifier a (possibly nested) declarator names, or None when abstract."""
    while node is not None:
        if node.type in {"identifier", "field_identifier"}:
            return node
        inner = node.child_by_field_name("declarator")
        if inner is None:
            inner = next((c for c in node.children if c.type.endswith("declarator")), None)
        node = inner
    return None


def prototype_type_key(prototype: str) -> str | None:
    """The types a prototype declares, without its function or parameter names.

    Calling conventions stay, except ``__cdecl``, the C default, which is
    dropped so an explicit and an implied one compare equal; ``(void)``
    becomes ``()``. Keys compare the normalized prototype spellings.
    Returns None when no function declarator parses.
    """
    text = strip_body(prototype).rstrip().rstrip(";") + ";"
    tree, source = parse_c_source(_mask_cc(text))
    raw = text.encode("utf-8", errors="surrogateescape")
    for declaration in tree.root_node.children:
        declarator = declaration.child_by_field_name("declarator")
        if declarator is None:
            continue
        name = find_function_name_in_node(declarator, source)
        if not name:
            continue
        drop: list[tuple[int, int]] = []
        pending = [declarator]
        while pending:
            node = pending.pop()
            if node.type == "function_declarator":
                inner = node.child_by_field_name("declarator")
                # The declarator whose own name is the function: for a
                # function returning a function pointer, the inner one.
                if (
                    inner is not None
                    and inner.type == "identifier"
                    and node_text(inner, source) == name
                ):
                    drop.append((inner.start_byte, inner.end_byte))
                params = node.child_by_field_name("parameters")
                for param in params.children if params is not None else ():
                    if param.type != "parameter_declaration":
                        continue
                    ident = _declarator_identifier(param.child_by_field_name("declarator"))
                    if ident is not None:
                        drop.append((ident.start_byte, ident.end_byte))
            pending.extend(reversed(node.children))
        if not drop:
            return None
        pieces: list[bytes] = []
        cursor = 0
        for start, end in sorted(drop):
            pieces.append(raw[cursor:start] + b" ")
            cursor = end
        pieces.append(raw[cursor:])
        key = b"".join(pieces).decode("utf-8", errors="surrogateescape").rstrip(";")
        key = _CDECL_WORD_RE.sub(" ", key)
        key = " ".join(key.split())
        key = _PUNCT_SPACE_RE.sub(r"\1", key)
        return key.replace("(void)", "()")
    return None


_FN_CONTAINER_TYPES: frozenset[str] = FILE_SCOPE_CONTAINERS | {
    "linkage_specification",
    "declaration_list",
    "ERROR",
    # Error recovery (a C++ class body, an access label) leaves definitions under these.
    "compound_statement",
    "labeled_statement",
}


def function_signatures(source: str, *, line: int | None = None) -> dict[str, str]:
    """``{name: signature}`` for every function definition in *source*.

    The signature is the original text from the definition's start to its
    body (return type, calling convention, name, parameters) with whitespace
    runs folded to one space.  Calling conventions and ``__declspec`` are
    masked for the parse only, so definitions tree-sitter would otherwise
    bury in an ERROR node are found, and the text keeps them.  The first
    definition of a name wins. *line* restricts the result to definitions
    starting at that 1-based line.
    """
    if line is None:
        cached = recall_source_value("function_signatures_memo", source)
        if cached is not None:
            return dict(cached)
    else:
        by_line = recall_source_value("function_signatures_by_line_memo", source)
        if by_line is not None and line in by_line:
            return dict(by_line[line])
    found: dict[str, str] = {}
    # First signature per (line, name), built in this one walk so a later
    # ``line=`` lookup reuses it instead of re-walking the tree per anchor.
    by_line_all: dict[int, dict[str, str]] = {}
    # (name, line) -> first start byte, ordered as find_c_function_definitions orders its memo.
    sites: dict[tuple[str, int], int] = {}
    parse_input = blank_top_level_bodies(source) if len(source) > 512 else None
    trees = list(_function_trees(parse_input if parse_input is not None else source))
    if (
        parse_input is not None
        and parse_input is not source
        and any(tree.root_node.has_error for tree, _, _ in trees)
    ):
        trees = list(_function_trees(source))
        parse_input = None

    def _collect(tree_list: Any) -> None:
        fn_containers = _FN_CONTAINER_TYPES
        find_name = find_function_name_in_node
        found_setdefault = found.setdefault
        sites_setdefault = sites.setdefault
        by_line_get = by_line_all.get
        for tree, parsed, _regions in tree_list:
            pending = [tree.root_node]
            pop = pending.pop
            extend = pending.extend
            while pending:
                node = pop()
                ntype = node.type
                if ntype == "function_definition":
                    start_byte = node.start_byte
                    node_line = node.start_point[0] + 1
                    declarator = node.child_by_field_name("declarator")
                    body = node.child_by_field_name("body")
                    name = find_name(declarator, parsed) if declarator is not None else None
                    if name:
                        sites_setdefault((name, node_line), start_byte)
                        if body is not None:
                            slot = by_line_get(node_line)
                            if slot is None:
                                text = parsed[start_byte : body.start_byte].decode(
                                    "utf-8", "surrogateescape"
                                )
                                signature = " ".join(text.split())
                                by_line_all[node_line] = {name: signature}
                                found_setdefault(name, signature)
                            elif name not in slot:
                                text = parsed[start_byte : body.start_byte].decode(
                                    "utf-8", "surrogateescape"
                                )
                                signature = " ".join(text.split())
                                slot[name] = signature
                                found_setdefault(name, signature)
                    continue
                if ntype in fn_containers:
                    extend(reversed(node.named_children))

    _collect(trees)
    if not found and parse_input is not None and parse_input is not source:
        _collect(_function_trees(source))
    if line is None:
        store_source_value("function_signatures_memo", source, tuple(found.items()))
        store_source_value("function_signatures_by_line_memo", source, by_line_all)
        # Address anchors also need the definition lines from this same walk.
        ordered_items = [
            (node_line, start_byte, name) for (name, node_line), start_byte in sites.items()
        ]
        ordered_items.sort()
        ordered_sites = tuple([(name, node_line) for node_line, _start, name in ordered_items])
        store_source_value("function_definitions_memo", source, ordered_sites)
    elif line in by_line_all:
        # A line-filtered first call has no full memo to seed; remember only
        # this line's slice so repeat lookups for that line skip the walk.
        by_line = recall_source_value("function_signatures_by_line_memo", source) or {}
        if line not in by_line:
            by_line = {**by_line, line: by_line_all[line]}
            store_source_value("function_signatures_by_line_memo", source, by_line)
        return dict(by_line[line])
    return {} if line is not None else found


def replace_function_prototype(source: str, name: str, prototype: str) -> str:
    """Replace one definition's signature through the AST, preserving its body and name.

    Raises ValueError when the signature or the selected definition cannot be
    found. Names sync separately, so the received declarator's identifier is
    replaced by the existing function name before application.
    """
    span = prototype_name_span(prototype)
    if span is None:
        raise ValueError("prototype has no function declarator")
    _remote_name, start, end = span
    encoded = prototype.rstrip().rstrip(";").encode("utf-8", errors="surrogateescape")
    signature = encoded[:start] + name.encode("utf-8", errors="surrogateescape") + encoded[end:]
    tree, parsed = parse_c_source(mask_msvc_syntax(source))
    raw = source.encode("utf-8", errors="surrogateescape")
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type == "function_definition":
            declarator = node.child_by_field_name("declarator")
            body = node.child_by_field_name("body")
            if (
                declarator is not None
                and body is not None
                and find_function_name_in_node(declarator, parsed) == name
            ):
                # Keep everything after the declarator (the line break and
                # indentation before the brace) as the source wrote it.
                updated = raw[: node.start_byte] + signature.rstrip() + raw[declarator.end_byte :]
                return updated.decode("utf-8", errors="surrogateescape")
        elif node.type != "ERROR":
            pending.extend(reversed(node.children))
    raise ValueError(f"no function definition for {name!r}")


@dataclass(frozen=True, slots=True)
class PointerCastLiteral:
    """An integer constant cast straight to a pointer inside a function body: ``(T *) 0x1000``.

    *start* and *end* are byte offsets of the constant in the UTF-8 source.
    """

    function: str
    start: int
    end: int
    value: int


def pointer_cast_literals(source: str) -> list[PointerCastLiteral]:
    """Every ``(T *) <integer constant>`` inside a function definition, in source order.

    Only the definition's own body is searched, so a call site or prototype
    of the same name never matches. Casts to non-pointer types, function
    pointer casts, and parenthesized operands are not reported. A constant
    outside the 32-bit pointer range (``0x100000000``) is not reported:
    the target model truncates it to 0, a different address than written.

    :raises ImportError: tree-sitter is unavailable.
    """
    if "*" not in source or "(" not in source:
        return []
    tree, parsed = parse_c_source(_mask_cc(source))

    query = getattr(_tls, "pointer_cast_literal_query", None)
    if query is None:
        query = Query(
            _get_parser()[1],
            "(cast_expression type: (_ declarator: (abstract_pointer_declarator)) value: (number_literal) @val)",
        )
        _tls.pointer_cast_literal_query = query
    cursor = QueryCursor(query)
    found: list[PointerCastLiteral] = []

    for node in _iter_function_defs(tree.root_node):
        declarator = node.child_by_field_name("declarator")
        body = node.child_by_field_name("body")
        if (
            declarator is None
            or body is None
            or parsed.find(b"*", body.start_byte, body.end_byte) < 0
        ):
            continue
        name = find_function_name_in_node(declarator, parsed)
        if not name:
            continue
        vals = cursor.captures(body).get("val")
        if not vals:
            continue
        if len(vals) > 1:
            vals = sorted(vals, key=lambda item: item.start_byte)
        for value in vals:
            try:
                number = parse_c_integer_literal(node_text(value, parsed))
            except ValueError:
                number = None
            if number is not None and -(1 << 31) <= number < (1 << 32):
                found.append(
                    PointerCastLiteral(name, int(value.start_byte), int(value.end_byte), number)
                )
    return found


# ---------------------------------------------------------------------------
# Complete function-source validation
# ---------------------------------------------------------------------------

# Seeds must be self-contained; any preprocessor line (include, define,
# pragma directives, #line directives, etc.) lets model output change the TU trust boundary.
_PREPROC_RE = re.compile(r"^\s*#", re.MULTILINE)
# Pragma operators (C99 ``_Pragma``, MSVC ``__pragma``) act like ``#pragma``
# without a ``#`` line: an ``optimize``/``pack`` pragma fakes a byte match.
_PRAGMA_OP_RE = re.compile(r"\b(?:_Pragma|__pragma)\s*\(")
# Inline asm (GNU ``asm``/``__asm__``, MSVC ``__asm``/``_asm``/``_emit``,
# Borland ``__emit__`` / ``__emit``) lets model output emit the target bytes verbatim: a
# faked match, not a C seed.
_INLINE_ASM_RE = re.compile(r"\b(?:asm|_asm|__asm|__asm__|_emit|__emit|__emit__)\b")
# Compiler extensions (declspecs, GCC attributes) that alter codegen, section
# placement, or function entry/exit (naked functions) to fake matches.
_COMPILER_EXT_RE = re.compile(r"\b(?:__declspec|_declspec|__attribute__|__attribute)\s*\(")
# Phase 1 trigraphs.  ``??/`` is ``\``, so it must be replaced before line splicing.
_TRIGRAPH_RE = re.compile(r"\?\?([=/\'()!<>-])")
_TRIGRAPH_MAP = {
    "=": "#",
    "/": "\\",
    "'": "^",
    "(": "[",
    ")": "]",
    "!": "|",
    "<": "{",
    ">": "}",
    "-": "~",
}
# C99 digraph for ``#`` when it is the first token on a logical line (a directive).
_DIGRAPH_DIRECTIVE_RE = re.compile(r"(?m)^([ \t]*)%:")


def _trigraph_repl(match: re.Match[str]) -> str:
    """Replace one trigraph; the regex only captures the nine standard spellings."""
    return _TRIGRAPH_MAP[match.group(1)]


def _splice_logical_lines(src: str) -> str:
    """C translation phases 1–2: trigraphs, then backslash-newline deletion.

    Keyword gates must see this text.  A model seed can split ``_Pragma(``,
    ``__declspec(``, ``__attribute__(``, or ``__asm__`` across a line splice
    (or a ``??/`` trigraph) so the raw spelling misses the regex and the
    compiler still sees the operator.
    """
    src = _TRIGRAPH_RE.sub(_trigraph_repl, src)
    return src.replace("\\\n", "")


def _spell_digraph_directives(src: str) -> str:
    """Spell a line-start ``%:`` as ``#`` so the directive gate sees it.

    Digraphs are tokens, not phase-1 characters, so this runs after comment
    stripping.  A ``%:`` buried in a comment is not a directive.
    """
    return _DIGRAPH_DIRECTIVE_RE.sub(r"\1#", src)


def normalize_function_prototype(proto: str) -> str:
    """Collapse insignificant prototype whitespace for equality checks."""
    text = " ".join(proto.split())
    return _PROTO_PUNCT_RE.sub(r"\1", text)


def _code_tokens(code: bytes, root: Any) -> str:
    """Mask AST comments and literals while preserving token and line boundaries."""
    masked = bytearray(code)
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type in {"comment", "string_literal", "char_literal", "system_lib_string"}:
            masked[node.start_byte : node.end_byte] = code[
                node.start_byte : node.end_byte
            ].translate(_BLANK_NON_NEWLINE)
        else:
            pending.extend(node.children)
    return masked.decode("utf-8", errors="replace")


def function_source_error(
    src: str,
    *,
    expect_name: str | None = None,
    expect_proto: str | None = None,
    allow_declarations: bool = False,
) -> str | None:
    """Return a concrete rejection reason, or None for a complete C function.

    No population size budget applies. Require one definition, validate its
    identity/prototype, and reject directives, pragma operators, inline assembly
    and unexpected compiler attributes. Optional declarations support the
    external object declarations and function prototypes emitted by backends.
    Additional file-scope storage definitions require separate ownership review.
    """
    src = src.replace("\r\n", "\n").replace("\r", "\n")
    allowed = {"function_definition", "comment"}
    if allow_declarations:
        allowed.add("declaration")
    try:
        parser_pair = get_ts_parser()
        if parser_pair is None:
            return "C parser is unavailable"
        parser, _ = parser_pair
        logical = _splice_logical_lines(src).encode("utf-8", errors="surrogateescape")
        raw_tree = parser.parse(logical)
        tokens = _spell_digraph_directives(_code_tokens(logical, raw_tree.root_node))
        if _PREPROC_RE.search(tokens):
            return "preprocessor directives are not allowed"
        if _PRAGMA_OP_RE.search(tokens):
            return "pragma operators are not allowed"
        if _INLINE_ASM_RE.search(tokens):
            return "inline assembly is not allowed"
        if _COMPILER_EXT_RE.search(tokens):
            if expect_proto is None or not _COMPILER_EXT_RE.search(expect_proto):
                return "unexpected compiler attributes"
            proto_end = tokens.find("{")
            if proto_end != -1 and _COMPILER_EXT_RE.search(tokens[proto_end:]):
                return "compiler attributes inside the body are not allowed"
        code = strip_cc(src).encode("utf-8", errors="surrogateescape")
        tree = parser.parse(code)
        if tree.root_node.has_error:
            return "C syntax contains parser errors"
        top = list(tree.root_node.children)
        if any(child.type not in allowed for child in top):
            return "unexpected top-level code beside the function"
        if sum(child.type == "function_definition" for child in top) != 1:
            return "expected exactly one function definition"
        for declaration in (child for child in top if child.type == "declaration"):
            extern = any(
                node_text(c, code) == "extern"
                for c in declaration.children
                if c.type == "storage_class_specifier"
            )
            for declarator in declaration.children_by_field_name("declarator"):
                if declarator.type == "init_declarator" or (
                    not extern and not declares_function(declarator)
                ):
                    return "additional storage definitions are not allowed; use extern declarations"
        result = extract_function_name_and_proto(src)
        if result is None:
            return "function signature could not be read"
        name, proto = result
        defined = find_c_function_definitions(src)
        if len(defined) != 1:
            return "expected exactly one function definition"
        if expect_name is not None and not (name == expect_name and defined[0][0] == expect_name):
            return f"expected function {expect_name!r}, got {name!r}"
        if expect_proto is not None and (
            normalize_function_prototype(proto) != normalize_function_prototype(expect_proto)
        ):
            return "function prototype does not match the expected prototype"
    except Exception as exc:  # malformed external text must fail closed
        logger.debug("function source validation failed (%s)", type(exc).__name__)
        return f"C parser failed ({type(exc).__name__})"
    return None
