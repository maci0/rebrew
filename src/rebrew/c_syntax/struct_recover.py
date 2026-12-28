"""struct_recover.py — recover struct definitions from decompiler output.

Decompilers (Kuna, Ghidra, r2ghidra, r2dec) emit member accesses at byte
offsets: ``this->field_8``, ``*(int *)(p + 0x10)``, ``(PlayerInfo *)p``
casts.  Collecting the offset → width evidence per named pointer base type
lets rebrew synthesize struct definitions the project can adopt — the
"recover more structs" workflow (e.g. for guild-rebrew's DieGildeAddOn
types).

Evidence sources parsed from decompiled C:

- ``->field_(0x)?N`` / ``->field_NNNN`` — Ghidra/Kuna-style auto-named
  members; the offset is the member name, the width defaults to 4 bytes
  (dword) because the name carries no width.
- ``*(T *)(p + 0xN)`` and ``*(T *)&p + 0xN`` — explicit casts; the
  width comes from *T* (int/undefined4/pointer → 4, short → 2, char → 1,
  double → 8, ...).  Offsets may be hex (``0x10``) or decimal (``3``) —
  decompilers disagree.
- ``*(T *)&p[10]`` / ``p[0x10]`` — Kuna and Ghidra index pointer params
  as arrays; the byte offset is index × element width of the declared
  base type.  The index is hex (``0x10``) or decimal (``010`` is ten).
- ``(T *)p`` casts and ``T *var`` declarations — they give the BASE TYPE a
  pointer is accessed through.

Named base types yield structs directly.  When a pointer has no usable type
(``int a0`` in Kuna output, Ghidra's ``undefined4 *param_1``) the offset
evidence is NOT lost: it is grouped by variable name as an *anonymous
candidate* (e.g. ``a0``), reported with its layout so the user can name the
type in Ghidra and re-run.  Candidates whose variable name is meaningful
(``pPlayer``, ``this``) get a synthesized type name with the Hungarian
pointer prefix stripped (``Player``); compiler temporaries (``v1``,
``local_8``, ``uVar2``) are noise and dropped.  Synthesized definitions
follow the guild convention::

    typedef struct name_s {
        int field_0;
        char gap_0004[0x10];
        ...
    } name;

The merge step compares against the project's existing structs (via
``rebrew.c_syntax.struct_parser``) and reports only NEW structs / new offsets beyond
the existing layout — never rewrites what is already declared.

Usage:

    rebrew types recover --all                      # every annotated function
    rebrew types recover --functions 0x401000,0x401100 --decompiler kuna
    rebrew types recover --all --output src/common.h  # append new typedefs
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from functools import lru_cache
lazy from collections.abc import Sequence
lazy from pathlib import Path
lazy from typing import Any

import typer
lazy from tree_sitter import Language, Node, Query, QueryCursor, Tree

from rebrew.cli import (
    TargetOption,
    all_items_option,
    console,
    error_exit,
    json_print,
    option_default,
    require_config,
    require_non_negative,
)
from rebrew.decompiler import BACKEND_HELP_CHOICES, complete_backends
from rebrew.errors import RebrewError
lazy from rebrew.c_syntax.parser import (
    mask_msvc_syntax,
    parse_c_source,
    pointer_cast_pointee,
    unwrap_parens,
)
lazy from rebrew.c_syntax.parser import node_text as node_text
lazy from rebrew.c_syntax.types import type_size
lazy from rebrew.utils import (
    atomic_write_text,
    available_cpus,
    context_thread_pool,
    counted,
    error_text,
    fold_ident,
    parse_int_literal,
    read_source_text,
    resolved_path,
    try_parse_int,
)

# ---------------------------------------------------------------------------
# Evidence parsing
# ---------------------------------------------------------------------------

#: Ghidra/Kuna auto-named member suffix (``field_8`` / ``field_0x10`` / ``field_0008``).
_FIELD_OFFSET_RE = re.compile(r"\Afield_0?x?([0-9a-fA-F]+)\Z")

#: Pseudo-types that never name a recoverable struct.
PSEUDO_TYPES = frozenset(
    {
        "undefined",
        "undefined1",
        "undefined2",
        "undefined4",
        "undefined8",
        "byte",
        "word",
        "dword",
        "qword",
        "char",
        "short",
        "int",
        "long",
        "float",
        "double",
        "void",
        "bool",
        "uint",
        "ulong",
        "ushort",
        "uchar",
        "int8",
        "int16",
        "int32",
        "int64",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "size_t",
        "BOOL",
        "DWORD",
        "WORD",
        "BYTE",
        "LONG",
        "wchar_t",
        "UINT",
        "ULONG",
    }
)

#: Cast type → access width in bytes.
TYPE_WIDTHS: dict[str, int] = {
    "char": 1,
    "bool": 1,
    "uchar": 1,
    "unsigned char": 1,
    "byte": 1,
    "uint8": 1,
    "uint8_t": 1,
    "short": 2,
    "wchar_t": 2,
    "ushort": 2,
    "unsigned short": 2,
    "word": 2,
    "uint16": 2,
    "uint16_t": 2,
    "int": 4,
    "uint": 4,
    "unsigned int": 4,
    "long": 4,
    "ulong": 4,
    "unsigned long": 4,
    "undefined4": 4,
    "dword": 4,
    "uint32": 4,
    "uint32_t": 4,
    "int32": 4,
    "int32_t": 4,
    "float": 4,
    "BOOL": 4,
    "DWORD": 4,
    "WORD": 2,
    "BYTE": 1,
    "LONG": 4,
    "UINT": 4,
    "ULONG": 4,
    "double": 8,
    "undefined8": 8,
    "qword": 8,
    "uint64": 8,
    "uint64_t": 8,
    "int64": 8,
    "int64_t": 8,
    "long long": 8,
    "long long int": 8,
    "unsigned long long": 8,
    "long double": 8,
    "short int": 2,
    "long int": 4,
}

#: Fast exact-bytes lookup for common single-star pointer cast type_descriptors
#: (e.g. ``b"short *"``, ``b"int *"``), avoiding AST child traversal + decode + type_width.
_FAST_POINTER_CAST_WIDTH: dict[bytes, int] = {
    f"{k} *".encode("ascii"): v for k, v in TYPE_WIDTHS.items()
} | {f"{k}*".encode("ascii"): v for k, v in TYPE_WIDTHS.items()}

#: Words that make a multi-word spelling a primitive (``long long``,
#: ``unsigned int``) rather than a struct name.
_PRIMITIVE_WORDS = frozenset(
    {"unsigned", "signed", "long", "short", "int", "char", "float", "double", "void", "bool"}
)


@lru_cache(maxsize=512)
def _is_primitive_type(type_name: str) -> bool:
    """True when *type_name* is a primitive, not a recoverable struct base.

    A single word uses :data:`PSEUDO_TYPES`.  ``long long`` and
    ``unsigned int`` are primitive too: the declaration parser keeps those
    words together, and they must not become a struct named ``long long``.
    Memoized: type spellings repeat per variable/access across a file.
    """
    if type_name in PSEUDO_TYPES:
        return True
    words = type_name.split()
    return len(words) > 1 and all(word in _PRIMITIVE_WORDS for word in words)


def _declared_width(type_name: str) -> int | None:
    """Element width of a pointer base, or None when it is not a known primitive.

    ``signed long`` is not its own row; stripping ``signed`` / ``unsigned``
    once reaches ``long`` (4) or ``long long`` (8).
    """
    width = TYPE_WIDTHS.get(type_name)
    if width is not None:
        return width
    rest = type_name.removeprefix("unsigned ").removeprefix("signed ")
    if rest != type_name:
        return TYPE_WIDTHS.get(rest)
    return None


@lru_cache(maxsize=512)
def type_width(cast_type: str) -> int | None:
    """Width of *cast_type* when it is a primitive (None for named structs).

    Delegates to the shared :mod:`rebrew.c_syntax.types` model first (primitives,
    pointers, arrays); the decompiler-alias table below covers spellings
    the model does not know (``uint32_t``, ``undefined4``, Windows types).
    """
    t = cast_type.strip()
    shared = type_size(t)
    if shared is not None:
        return shared
    return TYPE_WIDTHS.get(t)


#: Compiler temporaries, never evidence of a struct base (Kuna ``v1``,
#: Ghidra ``local_8``/``uVar2``, r2ghidra ``var_10h``).
_TEMP_VAR_RE = re.compile(r"^(?:v\d+|(?:local|var)_[0-9a-fA-F_]+h?|[A-Za-z]{1,3}Var\d+)$")

#: Member offsets at or above this are absolute addresses (Kuna folds
#: ``global_base + index`` into ``var + 0xADDR``), not struct members.
_MAX_MEMBER_OFFSET = 0x1000000  # 16 MiB — far above any real x86-32 struct

#: Longest array-index token converted to evidence.  Nine digits already pass
#: ``_MAX_MEMBER_OFFSET`` at every element width; longer runs only reach the
#: literal parser, which raises a bare ``ValueError`` past CPython's
#: conversion limit.
_MAX_INDEX_DIGITS = 8


def parse_member_index(text: str) -> int | None:
    """An array index as evidence, or ``None`` when it cannot be a member offset.

    Hex (``0x10``) and decimal (``16``, ``010``) follow
    :func:`rebrew.utils.parse_int_literal`: a leading zero is ten, matching
    the cast-deref offset parser.  ``int()`` rejected ``0x10``.  A token
    longer than ``_MAX_INDEX_DIGITS`` is not a member index.
    """
    if len(text) > _MAX_INDEX_DIGITS:
        return None
    if text.isascii():
        if text.isdigit():
            return int(text)
        if len(text) > 2 and text[0] == "0" and text[1] in "xX":
            try:
                return int(text, 16)
            except ValueError:
                pass
    try:
        value = parse_int_literal(text)
    except ValueError:
        return None
    if value < 0:
        return None
    return value


def _member_offset_cap(cfg: Any) -> int:
    """Member-offset cap for evidence parsing: image base, else the 16 MiB fallback.

    Offsets at or above the image base are absolute addresses (Kuna folds
    ``global_base + index`` into ``var + 0xADDR``).  When the binary cannot be
    read the base is unknown; the fallback still drops large globals, but a low
    absolute address (e.g. ``0x401000`` under a 4 MiB base) can slip through as
    a member, so the degradation warns instead of failing silently.
    """
    try:
        from rebrew.formats.binary_loader import load_binary

        base = load_binary(cfg.target_binary).image_base
        if base > 0:
            return base
    except (OSError, ValueError) as exc:
        console.print(
            f"[yellow]warning:[/yellow] cannot read {cfg.target_binary} ({error_text(str(exc))}); "
            f"using the {_MAX_MEMBER_OFFSET:#x} member-offset cap; absolute "
            "addresses below it may appear as struct members"
        )
    return _MAX_MEMBER_OFFSET


def _specifier_type_text(node: Any, data: bytes) -> str:
    """Normalized base type text from a declaration / parameter / type_descriptor."""
    parts: list[str] | None = None
    first: str | None = None
    for child in node.named_children:
        kind = child.type
        if kind in {"primitive_type", "type_identifier"}:
            raw = data[child.start_byte : child.end_byte].decode("utf-8", errors="replace")
            piece = (
                raw
                if " " not in raw and "\t" not in raw and "\n" not in raw
                else " ".join(raw.split())
            )
        elif kind == "sized_type_specifier":
            piece = " ".join(
                data[child.start_byte : child.end_byte]
                .decode("utf-8", errors="surrogateescape")
                .split()
            )
        elif kind in ("struct_specifier", "union_specifier", "enum_specifier"):
            tag = child.child_by_field_name("name")
            if tag is None:
                continue
            piece = data[tag.start_byte : tag.end_byte].decode("utf-8", errors="surrogateescape")
        else:
            continue
        if first is None:
            first = piece
        elif parts is None:
            parts = [first, piece]
        else:
            parts.append(piece)
    if parts is not None:
        return " ".join(parts)
    return first or ""


def _pointer_cast_pointee(type_desc: Any, data: bytes) -> tuple[str, int] | None:
    """Return ``(pointee_type, star_count)`` for a pointer ``type_descriptor``."""
    return pointer_cast_pointee(type_desc, data, _specifier_type_text)


def _single_pointer_decl_vars(node: Any, data: bytes) -> list[tuple[str, str]]:
    """Return ``[(base_type, var_name), ...]`` for plain ``T *var`` declarators."""
    base = _specifier_type_text(node, data)
    if not base:
        return []
    out: list[tuple[str, str]] = []
    for decl in node.children_by_field_name("declarator"):
        if decl.type == "init_declarator":
            decl = decl.child_by_field_name("declarator")
        if decl is None or decl.type != "pointer_declarator":
            continue
        inner = decl.child_by_field_name("declarator")
        if inner is not None and inner.type == "identifier":
            out.append(
                (
                    base,
                    data[inner.start_byte : inner.end_byte].decode(
                        "utf-8", errors="surrogateescape"
                    ),
                )
            )
    return out


def _parse_offset_literal(text: str) -> int | None:
    """Parse a non-negative hex or decimal offset literal safely."""
    if text and len(text) <= 20 and text.isascii():
        if text.isdigit():
            return int(text)
        if len(text) > 2 and text[0] == "0" and text[1] in "xX":
            try:
                return int(text, 16)
            except ValueError:
                pass
    stripped = text.strip()
    if not stripped or len(stripped) > 20:
        return None
    try:
        value = parse_int_literal(stripped)
    except ValueError:
        return None
    return value if value >= 0 else None


_decl_query = lru_cache(maxsize=16)(
    lambda language: Query(language, "[(declaration) (parameter_declaration)] @d")
)


def pointer_element_widths(text: str) -> dict[str, int]:
    """Map pointer variables to their element width when the declared base
    type is a primitive (``short *a0`` → 2, ``char *s`` → 1).

    Kuna types struct pointers as primitive arrays (``short *a0``) and
    indexes them (``a0[10]``); the byte offset is index × element width, and
    ``a0 + N`` is N elements, not N bytes.  ``rebrew.c_syntax.name_decomp``
    uses this to rewrite array-index accesses and pointer arithmetic.
    """
    if "*" not in text:
        return {}
    tree, data = parse_c_source(mask_msvc_syntax(text))
    nodes = QueryCursor(_decl_query(tree.language)).captures(tree.root_node).get("d", ())
    if len(nodes) > 1:
        nodes = sorted(nodes, key=lambda n: (n.start_byte, -n.end_byte))
    out: dict[str, int] = {}
    for node in nodes:
        for base, var in _single_pointer_decl_vars(node, data):
            w = _declared_width(base)
            if w is not None:
                out[var] = w
    return out


#: Variable names a type name can be synthesized from: ``this``/``self``/
#: ``it``, Hungarian ``pPlayer``/``lpData``, or camelCase (``playerInfo``).
_SEMANTIC_VAR_RE = re.compile(
    r"^(?:this|self|it|(?:p|lp)[A-Z][A-Za-z0-9_]*|[a-z]+[A-Z][A-Za-z0-9_]*)$"
)

#: Hungarian ``pX`` / ``lpX`` prefix (lookahead requires an uppercase letter).
_HUNGARIAN_PREFIX_RE = re.compile(r"^(?:lp|p)(?=[A-Z])")


def _type_name_from_var(var: str) -> str:
    """Strip a Hungarian pointer prefix (``pX`` / ``lpX``) from *var*."""
    m = _HUNGARIAN_PREFIX_RE.match(var)
    return var[m.end() :] if m else var


@dataclass(slots=True)
class StructEvidence:
    """Offset → (width, count) evidence for one named base type."""

    offsets: dict[int, dict[int, int]] = field(default_factory=dict)  # off → {width: count}


@dataclass(slots=True)
class ParseResult:
    """Evidence parsed from one decompilation.

    ``named`` maps a named base type to its offset evidence; ``anonymous``
    does the same for pointer variables whose type is unknown (keyed by
    variable name — callers merging across functions must re-key by
    ``(function, var)`` first, since bare names repeat across functions).
    """

    named: dict[str, StructEvidence] = field(default_factory=dict)
    anonymous: dict[str, StructEvidence] = field(default_factory=dict)


#: Languages are a closed tree-sitter set; the bound keeps a forged language
#: object from growing the memo without limit in a long-lived process.
_EVIDENCE_QUERY_CACHE_MAX = 16


@lru_cache(maxsize=_EVIDENCE_QUERY_CACHE_MAX)
def _evidence_query(language: Language) -> Query:
    return Query(
        language,
        """
        (declaration) @pass1
        (parameter_declaration) @pass1
        (cast_expression value: (identifier)) @pass1
        (cast_expression value: (parenthesized_expression (identifier))) @pass1
        (cast_expression value: (parenthesized_expression (parenthesized_expression))) @pass1
        (field_expression operator: "->") @pass2
        (pointer_expression operator: "*" argument: [(cast_expression) (parenthesized_expression)]) @pass2
        (binary_expression left: [(pointer_expression) (parenthesized_expression)] operator: "+" right: [(number_literal) (parenthesized_expression)]) @pass2
        (subscript_expression index: [(number_literal) (parenthesized_expression)]) @sub
    """,
    )


_tls = threading.local()
_SKIP_OFFSETS: dict[int, dict[int, int]] = {}
_OFFSET_BYTES_CACHE_MAX = 4096
_OFFSET_BYTES_CACHE: dict[bytes, int | None] = {}


def _evidence_cursor(language: Language) -> QueryCursor:
    cursors: dict[Any, QueryCursor] | None = getattr(_tls, "evidence_cursors", None)
    if cursors is None:
        cursors = {}
        _tls.evidence_cursors = cursors
    cursor = cursors.get(language)
    if cursor is None:
        cursor = QueryCursor(_evidence_query(language))
        cursors[language] = cursor
    return cursor


def _evidence_nodes(tree: Tree) -> dict[str, list[Node]]:
    root = tree.root_node
    if not root.has_error:
        return _evidence_cursor(tree.language).captures(root)

    # Recovery nodes can occur inside broken literals. Preserve the subtree exclusions.
    pass1: list[Node] = []
    pass2: list[Node] = []
    subs: list[Node] = []
    stack = [root]
    while stack:
        node = stack.pop()
        kind = node.type
        if kind in ("comment", "string_literal", "char_literal"):
            continue
        if kind in ("declaration", "parameter_declaration", "cast_expression"):
            pass1.append(node)
        elif kind in ("field_expression", "pointer_expression", "binary_expression"):
            pass2.append(node)
        elif kind == "subscript_expression":
            subs.append(node)
        stack.extend(reversed(node.named_children))
    return {"pass1": pass1, "pass2": pass2, "sub": subs}


def _op_is(node: Any, data: bytes, target: bytes) -> bool:
    """True when *node*'s ``operator`` field matches *target* bytes (no decode)."""
    op = node.child_by_field_name("operator")
    return op is not None and data[op.start_byte : op.end_byte] == target


def _unwrap_paren_fast(node: Any) -> Any:
    """Inline single-child parenthesized_expression unwrap, falling back to unwrap_parens."""
    while node is not None and node.type == "parenthesized_expression":
        if node.named_child_count == 1:
            child = node.named_child(0)
            if child is not None and child.type != "comment":
                node = child
                continue
        return unwrap_parens(node)
    return node


def parse_decomp_for_structs(
    text: str, max_offset: int = _MAX_MEMBER_OFFSET, *, cast_index: bool = True
) -> ParseResult:
    """Parse decompiled C into named + anonymous pointer evidence.

    The base type of a pointer is taken from its declaration/cast when it is
    a *named* type (not a pseudo-type); ``->field_N`` accesses and
    ``*(T *)(var + N)`` cast-derefs contribute offset/width evidence.  A
    type only yields evidence when its pointer appears BOTH in a
    declaration/cast AND with at least one member access — a bare
    declaration with no accesses tells us nothing about layout.

    Pointers with unknown or pseudo types are grouped by variable name into
    ``ParseResult.anonymous`` (compiler temporaries excluded); the caller
    decides what to synthesize from those.  *max_offset* filters out offsets
    that are really absolute addresses (pass the image base when known).
    *cast_index* reads ``((T *)p)[N]`` accesses; :func:`rebrew.c_syntax.name_decomp.apply_known_names`
    turns it off because it applies its own pointer-width gate to that form.
    """
    tree, data = parse_c_source(mask_msvc_syntax(text))
    named: dict[str, StructEvidence] = {}
    anonymous: dict[str, StructEvidence] = {}

    # var → declared/cast base type; a NAMED type always wins over a
    # pseudo-type so ``(PlayerInfo *)raw`` overrides ``void *raw``.
    var_types: dict[str, str] = {}
    # var → element width of its primitive ``T *var`` declaration.  A named-struct
    # pointer keeps byte offsets: the decompilers' ``*(int *)(this + 0x8)`` convention.
    declared_widths: dict[str, int] = {}

    def _set_var_type(var: str, t: str) -> None:
        if _is_primitive_type(t):
            var_types.setdefault(var, t)
        else:
            var_types[var] = t

    caps = _evidence_nodes(tree)
    pass1_nodes = caps.get("pass1", ())
    pass2_nodes = caps.get("pass2", ())
    subscripts = caps.get("sub", ())
    has_error = tree.root_node.has_error

    # Pass 1: collect pointer declarations and pointer casts to establish var_types.
    def _cast_ident_pointee(cast_node: Any) -> tuple[str, tuple[str, int]] | None:
        if cast_node.named_child_count == 2:
            type_desc = cast_node.named_child(0)
            val = cast_node.named_child(1)
        else:
            type_desc = cast_node.child_by_field_name("type")
            val = cast_node.child_by_field_name("value")
        if val is None or type_desc is None:
            return None
        if val.type == "parenthesized_expression":
            val = _unwrap_paren_fast(val)
            if val is None:
                return None
        if val.type != "identifier":
            return None
        cast_info = _pointer_cast_pointee(type_desc, data)
        if cast_info is None:
            return None
        return data[val.start_byte : val.end_byte].decode(
            "utf-8", errors="surrogateescape"
        ), cast_info

    for node in pass1_nodes:
        kind = node.type
        if kind == "cast_expression":
            hit = _cast_ident_pointee(node)
            if hit is not None and hit[1][1] == 1:
                _set_var_type(hit[0], hit[1][0])
        else:
            for base, var in _single_pointer_decl_vars(node, data):
                _set_var_type(var, base)
                if (elem := _declared_width(base)) is not None:
                    declared_widths[var] = elem

    bases_with_pointers = sorted({t for t in var_types.values() if not _is_primitive_type(t)})
    # Cache per-var offset dict directly (or _SKIP_OFFSETS for skipped temporaries).
    # _record returns early for out-of-range offsets, so a cache miss always
    # has a valid offset and can materialize StructEvidence immediately.
    var_offsets_cache: dict[str, dict[int, dict[int, int]]] = {}
    raw_offsets_cache: dict[bytes, dict[int, dict[int, int]]] = {}
    var_elem_width: dict[str, int | None] = {}
    ident_cache: dict[bytes, str] = {}
    num_cache = _OFFSET_BYTES_CACHE
    skip_offsets = _SKIP_OFFSETS

    def _ident(node: Any) -> str:
        raw = data[node.start_byte : node.end_byte]
        cached = ident_cache.get(raw)
        if cached is None:
            cached = raw.decode("utf-8", errors="surrogateescape")
            ident_cache[raw] = cached
        return cached

    def _parse_num_bytes(raw: bytes, max_len: int) -> int | None:
        n = len(raw)
        if n == 0 or n > max_len:
            return None
        cached = num_cache.get(raw)
        if cached is not None:
            return cached
        val: int | None
        if n > 2 and raw[0] == 48 and (raw[1] == 120 or raw[1] == 88):
            try:
                val = int(raw, 16)
            except ValueError:
                val = _parse_offset_literal(raw.decode("utf-8", errors="surrogateescape"))
        elif raw.isdigit():
            val = int(raw)
        else:
            val = _parse_offset_literal(raw.decode("utf-8", errors="surrogateescape"))
        if len(num_cache) < _OFFSET_BYTES_CACHE_MAX:
            num_cache[raw] = val
        return val

    def _bump(container: dict[str, StructEvidence], base: str, offset: int, width: int) -> None:
        if offset < 0 or offset >= max_offset:
            return
        ent = container.get(base)
        if ent is None:
            ent = container[base] = StructEvidence()
        slots = ent.offsets.get(offset)
        if slots is None:
            ent.offsets[offset] = {width: 1}
        else:
            slots[width] = slots.get(width, 0) + 1

    def _record(var: str | None, offset: int, width: int) -> None:
        """Attribute one access: to a named base type, or an anonymous var."""
        if offset < 0 or offset >= max_offset:
            return
        if var:
            offsets_map = var_offsets_cache.get(var)
            if offsets_map is None:
                base = var_types.get(var)
                if base is not None and not _is_primitive_type(base):
                    ent = named.get(base)
                    if ent is None:
                        ent = named[base] = StructEvidence()
                    offsets_map = ent.offsets
                elif not _TEMP_VAR_RE.match(var):
                    ent = anonymous.get(var)
                    if ent is None:
                        ent = anonymous[var] = StructEvidence()
                    offsets_map = ent.offsets
                else:
                    offsets_map = skip_offsets
                var_offsets_cache[var] = offsets_map
            if offsets_map is skip_offsets:
                return
            slots = offsets_map.get(offset)
            if slots is None:
                offsets_map[offset] = {width: 1}
            else:
                slots[width] = slots.get(width, 0) + 1
            return
        # Var-less access (e.g. after a cast): attribute to every named
        # base type known in this function (best approximation).
        for base in bases_with_pointers:
            _bump(named, base, offset, width)

    def _record_raw(raw_var: bytes, offset: int, width: int) -> None:
        """Fast path attributing an access by raw identifier bytes without re-decoding."""
        if offset < 0 or offset >= max_offset:
            return
        offsets_map = raw_offsets_cache.get(raw_var)
        if offsets_map is None:
            var = ident_cache.get(raw_var)
            if var is None:
                var = raw_var.decode("utf-8", errors="surrogateescape")
                ident_cache[raw_var] = var
            offsets_map = var_offsets_cache.get(var)
            if offsets_map is None:
                base = var_types.get(var)
                if base is not None and not _is_primitive_type(base):
                    ent = named.get(base)
                    if ent is None:
                        ent = named[base] = StructEvidence()
                    offsets_map = ent.offsets
                elif not _TEMP_VAR_RE.match(var):
                    ent = anonymous.get(var)
                    if ent is None:
                        ent = anonymous[var] = StructEvidence()
                    offsets_map = ent.offsets
                else:
                    offsets_map = skip_offsets
                var_offsets_cache[var] = offsets_map
            raw_offsets_cache[raw_var] = offsets_map
        if offsets_map is skip_offsets:
            return
        slots = offsets_map.get(offset)
        if slots is None:
            offsets_map[offset] = {width: 1}
        else:
            slots[width] = slots.get(width, 0) + 1

    def _var_elem(var: str) -> int | None:
        if var in var_elem_width:
            return var_elem_width[var]
        t = var_types.get(var, "")
        w = _declared_width(t) if t else None
        var_elem_width[var] = w
        return w

    # Track subscript_expression nodes already consumed by ``*(T *)&var[idx]``
    # so bare ``var[idx]`` does not double-count them.
    consumed_subscripts: set[tuple[int, int]] = set()
    fast_cast_width = _FAST_POINTER_CAST_WIDTH

    # Pass 2: walk expressions in source order to gather member offset / width evidence.
    for node in pass2_nodes:
        kind = node.type

        if kind == "field_expression":
            if has_error and not _op_is(node, data, b"->"):
                continue
            if node.named_child_count == 2:
                arg = node.named_child(0)
                fld = node.named_child(1)
            else:
                arg = node.child_by_field_name("argument")
                fld = node.child_by_field_name("field")
            if fld is None:
                continue
            raw_fld = data[fld.start_byte : fld.end_byte]
            if not raw_fld.startswith(b"field_"):
                continue
            suffix = raw_fld[6:]
            if suffix.startswith(b"0x"):
                hex_part = suffix[2:]
            elif suffix.startswith(b"x"):
                hex_part = suffix[1:]
            else:
                hex_part = suffix
            if hex_part and hex_part.isalnum() and b"_" not in hex_part:
                try:
                    off = int(hex_part, 16)
                except ValueError:
                    continue
            else:
                m = _FIELD_OFFSET_RE.match(raw_fld.decode("utf-8", errors="surrogateescape"))
                if not m:
                    continue
                off = int(m.group(1), 16)
            if arg is not None and arg.type == "parenthesized_expression":
                arg = _unwrap_paren_fast(arg)
            if arg is not None and arg.type == "identifier":
                _record_raw(data[arg.start_byte : arg.end_byte], off, 4)
            else:
                _record(None, off, 4)

        elif kind == "pointer_expression":
            if has_error and not _op_is(node, data, b"*"):
                continue
            cast_node = (
                node.named_child(0)
                if node.named_child_count == 1
                else node.child_by_field_name("argument")
            )
            if cast_node is not None and cast_node.type == "parenthesized_expression":
                cast_node = _unwrap_paren_fast(cast_node)
            if cast_node is None or cast_node.type != "cast_expression":
                continue
            if cast_node.named_child_count == 2:
                type_desc = cast_node.named_child(0)
                val = cast_node.named_child(1)
            else:
                type_desc = cast_node.child_by_field_name("type")
                val = cast_node.child_by_field_name("value")
            if type_desc is None or val is None:
                continue
            width = fast_cast_width.get(data[type_desc.start_byte : type_desc.end_byte])
            if width is None:
                cast_info = _pointer_cast_pointee(type_desc, data)
                if cast_info is None:
                    continue
                width = type_width(cast_info[0])
                if width is None:
                    continue
            if val.type == "parenthesized_expression":
                val = _unwrap_paren_fast(val)
                if val is None:
                    continue

            # ``*(T *)(var + N)`` / ``*(T *)(&var + N)``
            if val.type == "binary_expression":
                if val.named_child_count == 2:
                    left = val.named_child(0)
                    right = val.named_child(1)
                    if left is not None and right is not None:
                        sep = data[left.end_byte : right.start_byte]
                        is_plus = sep == b" + " or sep.strip() == b"+"
                    else:
                        is_plus = False
                else:
                    is_plus = _op_is(val, data, b"+")
                    left = val.child_by_field_name("left") if is_plus else None
                    right = val.child_by_field_name("right") if is_plus else None
                if is_plus:
                    if left is not None and left.type == "parenthesized_expression":
                        left = _unwrap_paren_fast(left)
                    if right is not None and right.type == "parenthesized_expression":
                        right = _unwrap_paren_fast(right)
                    addressed = (
                        left is not None
                        and left.type == "pointer_expression"
                        and (
                            data[left.start_byte] == 38
                            if left.named_child_count == 1
                            else _op_is(left, data, b"&")
                        )
                    )
                    if addressed and left is not None:
                        left = (
                            left.named_child(0)
                            if left.named_child_count == 1
                            else left.child_by_field_name("argument")
                        )
                        if left is not None and left.type == "parenthesized_expression":
                            left = _unwrap_paren_fast(left)
                    if (
                        left is not None
                        and left.type == "identifier"
                        and right is not None
                        and right.type == "number_literal"
                    ):
                        parsed_off = _parse_num_bytes(data[right.start_byte : right.end_byte], 20)
                        if parsed_off is not None:
                            var = _ident(left)
                            # On a declared primitive ``T *var``, ``var + N`` advances N elements.
                            scale = 1 if addressed else declared_widths.get(var, 1)
                            _record(var, parsed_off * scale, width)
                    continue

            # ``*(T *)&var[idx]`` / ``*(T *)var[idx]``
            sub = val
            if sub.type == "pointer_expression" and (
                data[sub.start_byte] == 38
                if sub.named_child_count == 1
                else _op_is(sub, data, b"&")
            ):
                sub = (
                    sub.named_child(0)
                    if sub.named_child_count == 1
                    else sub.child_by_field_name("argument")
                )
                if sub is not None and sub.type == "parenthesized_expression":
                    sub = _unwrap_paren_fast(sub)
            if sub is not None and sub.type == "subscript_expression":
                if sub.named_child_count == 2:
                    sub_arg = sub.named_child(0)
                    sub_idx = sub.named_child(1)
                else:
                    sub_arg = sub.child_by_field_name("argument")
                    sub_idx = sub.child_by_field_name("index")
                if sub_arg is not None and sub_arg.type == "parenthesized_expression":
                    sub_arg = _unwrap_paren_fast(sub_arg)
                if sub_idx is not None and sub_idx.type == "parenthesized_expression":
                    sub_idx = _unwrap_paren_fast(sub_idx)
                if (
                    sub_arg is not None
                    and sub_arg.type == "identifier"
                    and sub_idx is not None
                    and sub_idx.type == "number_literal"
                ):
                    consumed_subscripts.add((sub.start_byte, sub.end_byte))
                    var = _ident(sub_arg)
                    elem = _var_elem(var)
                    if elem is not None:
                        index = _parse_num_bytes(
                            data[sub_idx.start_byte : sub_idx.end_byte], _MAX_INDEX_DIGITS
                        )
                        if index is not None:
                            _record(var, index * elem, width)

        elif kind == "binary_expression":
            # ``*(T *)&p + 0x8``: in C precedence, ``+`` binds outside ``*``.
            if has_error and not _op_is(node, data, b"+"):
                continue
            if node.named_child_count == 2:
                left = node.named_child(0)
                right = node.named_child(1)
            else:
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
            if left is not None and left.type == "parenthesized_expression":
                left = _unwrap_paren_fast(left)
            if right is not None and right.type == "parenthesized_expression":
                right = _unwrap_paren_fast(right)
            if (
                left is not None
                and left.type == "pointer_expression"
                and _op_is(left, data, b"*")
                and right is not None
                and right.type == "number_literal"
            ):
                cast_node = left.child_by_field_name("argument")
                if cast_node is not None and cast_node.type == "parenthesized_expression":
                    cast_node = _unwrap_paren_fast(cast_node)
                if cast_node is not None and cast_node.type == "cast_expression":
                    type_desc = cast_node.child_by_field_name("type")
                    val = cast_node.child_by_field_name("value")
                    if val is not None and val.type == "parenthesized_expression":
                        val = _unwrap_paren_fast(val)
                    if (
                        type_desc is not None
                        and val is not None
                        and val.type == "pointer_expression"
                        and _op_is(val, data, b"&")
                    ):
                        inner_var = val.child_by_field_name("argument")
                        if inner_var is not None and inner_var.type == "parenthesized_expression":
                            inner_var = _unwrap_paren_fast(inner_var)
                        cast_info = _pointer_cast_pointee(type_desc, data)
                        if (
                            inner_var is not None
                            and inner_var.type == "identifier"
                            and cast_info is not None
                        ):
                            width = type_width(cast_info[0])
                            parsed_off = _parse_num_bytes(
                                data[right.start_byte : right.end_byte], 20
                            )
                            if width is not None and parsed_off is not None:
                                _record(_ident(inner_var), parsed_off, width)

    # Pass 3: bare ``var[idx]`` and cast-index ``((T *)var)[idx]``.
    for node in subscripts:
        if consumed_subscripts and (node.start_byte, node.end_byte) in consumed_subscripts:
            continue
        if node.named_child_count == 2:
            sub_arg = node.named_child(0)
            sub_idx = node.named_child(1)
        else:
            sub_arg = node.child_by_field_name("argument")
            sub_idx = node.child_by_field_name("index")
        if sub_arg is not None and sub_arg.type == "parenthesized_expression":
            sub_arg = _unwrap_paren_fast(sub_arg)
        if sub_idx is not None and sub_idx.type == "parenthesized_expression":
            sub_idx = _unwrap_paren_fast(sub_idx)
        if sub_arg is None or sub_idx is None or sub_idx.type != "number_literal":
            continue
        index = _parse_num_bytes(data[sub_idx.start_byte : sub_idx.end_byte], _MAX_INDEX_DIGITS)
        if index is None:
            continue
        # Bare ``var[idx]``
        if sub_arg.type == "identifier":
            var = _ident(sub_arg)
            elem = _var_elem(var)
            if elem is not None:
                _record(var, index * elem, elem)
        # Cast-index ``((T *)var)[idx]``
        elif cast_index and sub_arg.type == "cast_expression":
            hit = _cast_ident_pointee(sub_arg)
            if hit is not None and (width := type_width(hit[1][0])) is not None:
                _record(hit[0], index * width, width)

    return ParseResult(named=named, anonymous=anonymous)


# ---------------------------------------------------------------------------
# Synthesis + merge
# ---------------------------------------------------------------------------

_FIELD_TYPE_FOR: dict[int, str] = {1: "char", 2: "short", 4: "int", 8: "double"}


def majority_width(slots: dict[int, int]) -> int:
    """The most-observed width at an offset (ties → largest).

    ``int(1.5)`` truncates a corrupt float width to 1 and would emit a
    ``char`` field for evidence that never claimed one. Only integral
    positive widths compete.
    """
    best_obs = 0
    best_width = 0
    for raw_width, count in slots.items():
        if type(raw_width) is int:
            width = raw_width
        else:
            parsed_w = try_parse_int(raw_width)
            if parsed_w is None:
                continue
            width = parsed_w
        if width <= 0:
            continue
        if type(count) is int:
            obs = count
        else:
            parsed_c = try_parse_int(count)
            if parsed_c is None:
                continue
            obs = parsed_c
        if obs <= 0:
            continue
        if obs > best_obs or (obs == best_obs and width > best_width):
            best_obs = obs
            best_width = width
    return best_width


def synthesize_struct(name: str, offsets: dict[int, dict[int, int]]) -> str:
    """Render ``typedef struct name_s { ... } name;`` for *offsets*.

    Fields are emitted at their offsets with the majority width; gaps are
    ``char gap_XXXX[0xN];`` padding. Unaligned fields use byte arrays;
    overlapping evidence raises ValueError. The base
    is materialized from offset 0 via a gap when no evidence anchors it —
    never an invented field, which could overlap real evidence.
    """
    all_int = True
    for k in offsets:
        if type(k) is not int:
            all_int = False
            break
    if all_int:
        coerced = offsets
    else:
        coerced = {}
        for raw_off, slots in offsets.items():
            offset = raw_off if type(raw_off) is int else try_parse_int(raw_off)
            if offset is None:
                raise ValueError(f"{name}: non-integral field offset {raw_off!r}")
            if offset in coerced:
                raise ValueError(
                    f"{name}: duplicate field offset 0x{offset:x} after normalizing {raw_off!r}"
                )
            coerced[offset] = slots
    fields: list[str] = []
    f_append = fields.append
    prev_end = 0
    field_type_for = _FIELD_TYPE_FOR
    for offset in sorted(coerced):
        slots = coerced[offset]
        if len(slots) == 1:
            raw_w = next(iter(slots))
            raw_c = slots[raw_w]
            if type(raw_w) is int and type(raw_c) is int and raw_w > 0 and raw_c > 0:
                width = raw_w
            else:
                width = majority_width(slots)
        else:
            width = majority_width(slots)
        if offset < 0 or width <= 0:
            raise ValueError(f"{name}: invalid field evidence at offset {offset}, width {width}")
        if offset < prev_end:
            raise ValueError(f"{name}: overlapping field evidence at offset 0x{offset:x}")
        if offset > prev_end:
            f_append(f"\tchar gap_{prev_end:04X}[0x{offset - prev_end:x}];")
        t = field_type_for.get(width) if offset % width == 0 else None
        if t is None:
            f_append(f"\tchar field_{offset:X}[0x{width:x}];")
        else:
            f_append(f"\t{t} field_{offset:X};")
        prev_end = offset + width
    return f"typedef struct {name}_s {{\n" + "\n".join(fields) + f"\n}} {name};\n"


def _field_line(offset: int, width: int) -> str:
    """Render one field line.  Known widths get typed fields; everything
    else stays an opaque byte array (safe for C89)."""
    # Guard before the modulo: width 0 divides by zero, and a negative
    # offset (corrupt evidence) must not render a typed field either.
    if width <= 0 or offset < 0:
        return f"\tchar field_{offset:X}[0x{width:x}];"
    t = _FIELD_TYPE_FOR.get(width) if offset % width == 0 else None
    if t is None:
        return f"\tchar field_{offset:X}[0x{width:x}];"
    return f"\t{t} field_{offset:X};"


def existing_structs(sources: list[Path]) -> dict[str, str]:
    """Map existing struct name → raw definition text across *sources*.

    A repeated path (e.g. ``--output`` appended after the tree scan already
    listed it) is parsed once: ``dict.update`` would make later duplicates
    win, so first-seen wins here only for exact-path repeats whose parse is
    deterministic — the result is identical.
    """
    from rebrew.c_syntax.struct_parser import extract_named_structs_from_file

    out: dict[str, str] = {}
    seen: set[Path] = set()
    for src in sources:
        if src in seen:
            continue
        seen.add(src)
        try:
            out.update(extract_named_structs_from_file(src, strict=True))
        except OSError as exc:
            raise ValueError(f"cannot read struct source {src}: {exc}") from exc
    return out


def recover_structs(
    decompilations: list[tuple[int, str, str]],
    existing: dict[str, str] | None = None,
    max_offset: int = _MAX_MEMBER_OFFSET,
) -> list[dict[str, Any]]:
    """Aggregate evidence across decompilations and report recoverable structs.

    *decompilations* is ``[(va, symbol, decompiled_c), ...]``.  Returns a
    list of result dicts — one per named base type with offset evidence, plus
    one per anonymous pointer variable (``"anonymous": True``):

    - named: ``{"name", "anonymous": False, "new", "definition", "offsets",
      "evidence", "functions"}``; *new* = False when the project already
      declares a struct with that name (the definition is still offered, with
      only the new offsets called out when the existing layout is a prefix).
    - anonymous: ``{"name" (synthesized or the var), "anonymous": True,
      "semantic", "var", "va", "new", "definition", "offsets", "evidence",
      "functions"}``; *semantic* = True when the variable name was meaningful
      enough to derive a type name from.  Anonymous evidence is keyed by
      ``(va, var)`` — bare variable names (``a0``) repeat across functions and
      must never merge into one layout.
    """
    merged_named: dict[str, StructEvidence] = {}
    merged_anon: dict[tuple[int, str], tuple[StructEvidence, set[int]]] = {}
    for idx, (_va, _symbol, text) in enumerate(decompilations):
        parsed = parse_decomp_for_structs(text, max_offset=max_offset)
        for base, ev in parsed.named.items():
            if base not in merged_named:
                merged_named[base] = StructEvidence()
            for off, slots in ev.offsets.items():
                merged_named[base].offsets.setdefault(off, {})
                for w, c in slots.items():
                    merged_named[base].offsets[off][w] = (
                        merged_named[base].offsets[off].get(w, 0) + c
                    )
        for var, ev in parsed.anonymous.items():
            ent, funcs = merged_anon.setdefault((_va, var), (StructEvidence(), set()))
            for off, slots in ev.offsets.items():
                ent.offsets.setdefault(off, {})
                for w, c in slots.items():
                    ent.offsets[off][w] = ent.offsets[off].get(w, 0) + c
            funcs.add(idx)

    existing = existing or {}
    results: list[dict[str, Any]] = []
    for name, ev in sorted(merged_named.items()):
        if not ev.offsets:
            continue
        definition = synthesize_struct(name, ev.offsets)
        results.append(
            {
                "name": name,
                "anonymous": False,
                "new": existing.get(name) is None,
                "definition": definition,
                "offsets": [f"0x{o:x}" for o in sorted(ev.offsets)],
                "evidence": sum(sum(s.values()) for s in ev.offsets.values()),
            }
        )
    for (fn_va, var), (ev, funcs) in sorted(merged_anon.items()):
        if not ev.offsets:
            continue
        semantic = bool(_SEMANTIC_VAR_RE.match(var))
        type_name = _type_name_from_var(var) if semantic else var
        definition = synthesize_struct(type_name, ev.offsets)
        results.append(
            {
                "name": type_name,
                "anonymous": True,
                "semantic": semantic,
                "var": var,
                "va": fn_va,
                "new": existing.get(type_name) is None,
                "definition": definition,
                "offsets": [f"0x{o:x}" for o in sorted(ev.offsets)],
                "evidence": sum(sum(s.values()) for s in ev.offsets.values()),
                "functions": len(funcs),
            }
        )
    results.sort(key=lambda r: (r["new"], r["name"]))
    return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew types recover --functions 0x10009310\n\n"
    "  rebrew types recover --functions 0x10009310,0x10009400\n\n"
    "  rebrew types recover --all --output src/recovered_types.h --json\n\n"
    "[dim]Preview recovered typedefs by default. --output appends new definitions to a header; --dry-run previews that write.[/dim]"
)

app = typer.Typer(
    help="Recover struct definitions from decompiler output.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


def _collect_functions(
    cfg: Any,
    functions: str | None,
    all_funcs: bool,
    filter_substr: str | None,
    *,
    scanned: Sequence[Path] | None = None,
) -> list[tuple[int, str]]:
    """Resolve the function set to decompile: explicit VAs, --all, or filtered.

    Raises ``ValueError`` for an unparseable VA, an empty selection, or
    conflicting selectors; the CLI turns either into ``error_exit``.

    *scanned* is a :func:`rebrew.source.discovery.scan_files` result for the
    same tree; :func:`recover_project_structs` shares one walk with the
    existing-struct scan that follows.
    """
    from rebrew.config import target_module
    from rebrew.source.discovery import iter_sources

    if functions and (all_funcs or filter_substr):
        others: list[str] = []
        if all_funcs:
            others.append("--all")
        if filter_substr:
            others.append("--filter")
        raise ValueError(
            "--functions cannot be combined with " + " or ".join(others) + "; pass one selector"
        )

    if functions:
        out: list[tuple[int, str]] = []
        for tok in functions.split(","):
            tok = tok.strip()
            if not tok:
                continue
            try:
                va = parse_int_literal(tok, base=16)
            except ValueError:
                raise ValueError(f"Invalid hex VA: {tok!r}") from None
            out.append((va, f"0x{va:x}"))
        return out

    target_module_name = target_module(cfg)
    seen: set[int] = set()
    out = []
    metadata_dir = cfg.metadata_dir
    project_root = getattr(cfg, "root", None)
    from rebrew.metadata.bindings import iter_source_bindings
    from rebrew.metadata.functions import load_metadata

    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    # Fold the filter once, not per annotation: the loop below runs over
    # every source binding in the project.
    folded_filter = fold_ident(filter_substr) if filter_substr else ""
    for _src, annos in iter_source_bindings(
        list(iter_sources(cfg.reversed_dir, cfg, scanned=scanned)),
        target=target_module_name,
        metadata_dir=metadata_dir,
        project_root=project_root,
        function_entries=function_entries,
        inventory_only=True,
        include_evidence=False,
    ):
        for a in annos:
            if a.kind not in ("FUNCTION", "STUB", "LIBRARY"):
                continue
            if folded_filter and folded_filter not in fold_ident(a.name or ""):
                continue
            if a.va in seen:
                continue
            seen.add(a.va)
            out.append((a.va, a.name or f"0x{a.va:x}"))
    if all_funcs is False and not functions and not out:
        raise ValueError("pass --functions VA,VA, --all, or --filter SUBSTR to select functions")
    return sorted(out)


class NoDecompilationError(RebrewError, RuntimeError):
    """The selected decompiler backend produced no output for any function."""


def recover_project_structs(
    cfg: Any,
    *,
    decompiler: str,
    functions: str | None = None,
    all_funcs: bool = False,
    filter_substr: str | None = None,
    limit: int | None = None,
    output: Path | None = None,
    dry_run: bool = False,
    json_output: bool = False,
) -> dict[str, Any]:
    """Decompile the selected functions and recover struct definitions.

    The same pipeline the ``rebrew types recover`` callback runs: resolve
    the function set (*functions* / *all_funcs* / *filter_substr*, capped by
    *limit*), decompile each via *decompiler*, aggregate the member-offset
    evidence against the project's existing structs, and — with *output* and
    without *dry_run* — append the new definitions to that file.  Returns the
    object the CLI prints under ``--json`` (``decompiled`` / ``skipped`` /
    ``structs`` / ``applied``), or ``{"functions": 0, "structs": []}`` when
    the selection is empty.  When *json_output* is false the human progress
    and "no functions selected" lines are printed like the CLI.

    Raises:
        ValueError: A VA in *functions* is unparseable, or no functions were
            selected (pass ``all_funcs=True`` to accept an empty set).
        NoDecompilationError: No backend returned code for any selected
            function (the CLI exits ``EXIT_ERROR`` with the same message).

    """
    # One scandir feeds function selection (--all/--filter) and the existing-
    # struct inventory that follows decompilation.
    from rebrew.source.discovery import iter_library_headers, iter_sources, scan_files

    tree = scan_files(cfg.reversed_dir)
    funcs = _collect_functions(cfg, functions, all_funcs, filter_substr, scanned=tree)
    if limit is not None:
        if limit < 0:
            raise ValueError("limit must be non-negative")
        funcs = funcs[:limit]
    if not funcs:
        if not json_output:
            console.print("[dim]No functions selected.[/dim]")
        return {"functions": 0, "structs": []}

    from rebrew.decompiler import fetch_decompilation

    decompilations: list[tuple[int, str, str]] = []
    skipped = 0
    if not json_output:
        console.print(
            f"[bold]Decompiling {counted(len(funcs), 'function')} via {decompiler}...[/bold]"
        )

    def _fetch_one(item: tuple[int, str]) -> tuple[int, str, str | None]:
        va, name = item
        code, _backend = fetch_decompilation(
            decompiler,
            cfg.target_binary,
            va,
            cfg.root,
            program_path=getattr(cfg, "ghidra_program_path", ""),
        )
        return va, name, code

    # One subprocess (or MCP round-trip) per function makes --all pay the
    # backend latency serially N times. Fan out bounded by CPU count and
    # merge in selection order so the result is timing-independent. The
    # rizin backend's shared project is read-only per call
    # (``r2 -p`` under a borrow) and its ``aaa`` run is singleflighted in
    # ``_re_cached_project``, so concurrent fetches share one analysis;
    # falls back to inline fetches for 0/1 functions or patched backends
    # whose thread-safety is unknown (tests stub ``fetch_decompilation``).
    workers = min(len(funcs), max(1, available_cpus())) if len(funcs) > 1 else 1
    stock_backend = getattr(fetch_decompilation, "__module__", "") == "rebrew.decompiler"
    if workers > 1 and stock_backend:
        with context_thread_pool(workers) as pool:
            fetched = list(pool.map(_fetch_one, funcs))
    else:
        fetched = [_fetch_one(item) for item in funcs]
    for va, name, code in fetched:
        if not code:
            skipped += 1
            continue
        decompilations.append((va, name, code))

    if not decompilations:
        raise NoDecompilationError(
            f"no decompilation obtained via '{decompiler}' ({counted(skipped, 'function')} skipped): "
            "install the backend (kuna: github.com/Noelo-Lab/kuna; r2ghidra needs the "
            "ghidra plugin in rizin)"
        )

    # Existing project structs for the merge report, library headers included:
    # name_decomp.py scans them, so recover_structs must too or its "new"
    # structs duplicate existing ones.
    sources = list(iter_sources(cfg.reversed_dir, cfg, scanned=tree))
    sources += list(iter_library_headers(cfg.reversed_dir, cfg, scanned=tree))
    # ``--output`` may point outside the source tree; without scanning it,
    # a second run would re-append the same typedefs (duplicate definitions).
    # Resolve every source once (resolved_path memoizes on lstat identity);
    # the old per-element resolve() re-walked each path, and the belt below
    # re-resolved the whole list again — O(sources) resolves, twice.
    resolved_sources = {resolved_path(p) for p in sources}
    output_in_sources = False
    if output is not None and output.exists():
        output_key = resolved_path(output)
        # ``output`` may be a symlink spelling of a scanned file; Path equality
        # against the resolved set covers that without a per-element resolve.
        output_in_sources = output_key in resolved_sources or output in sources
        if not output_in_sources:
            sources.append(output)
            resolved_sources.add(output_key)
    existing = existing_structs(sources)
    # Offsets ≥ the image base are absolute addresses (Kuna folds
    # global_base + index into ``var + 0xADDR``), never member offsets.
    results = recover_structs(decompilations, existing=existing, max_offset=_member_offset_cap(cfg))

    # Anonymous candidates need a user-chosen name first, never auto-output.
    new_structs = [r for r in results if r["new"] and not r["anonymous"]]
    applied = str(output) if output and new_structs and not dry_run else None
    if output and new_structs and not dry_run:
        # Belt: skip names already present in the output target (partial writes).
        # ``existing`` already covers output when the scan above appended it
        # (or listed it); only an unscanned output needs its own parse.
        if output.exists() and output_in_sources:
            already = existing
        else:
            already = existing_structs([output]) if output.exists() else {}
        to_write = [r for r in new_structs if r["name"] not in already]
        if to_write:
            block = "\n\n".join(r["definition"] for r in to_write)
            # Rewrite atomically: a crash or full disk mid-append leaves a
            # half-written typedef the dedup above then skips forever as
            # present. Use the detected encoding, not utf-8: the target may be
            # Shift-JIS or CP1252, and a legacy comment byte would raise
            # UnicodeDecodeError instead of appending the typedef.
            previous, encoding = read_source_text(output) if output.is_file() else ("", "utf-8")
            atomic_write_text(output, previous + "\n" + block, encoding=encoding)
            console.print(f"Appended {counted(len(to_write), 'struct')} to {output}")
            applied = str(output)
        else:
            applied = None

    return {
        "decompiled": len(decompilations),
        "skipped": skipped,
        "structs": results,
        "applied": applied,
    }


@app.callback(invoke_without_command=True)
def main(
    functions: str | None = typer.Option(
        None,
        "--functions",
        help="Comma-separated VAs to decompile. Excludes --all and --filter",
    ),
    all_funcs: bool = all_items_option("function bound in metadata"),
    filter_substr: str | None = typer.Option(
        None,
        "--filter",
        help="Only functions whose name contains SUBSTR. Excludes --functions",
    ),
    decompiler: str = typer.Option(
        "kuna",
        "--decompiler",
        help=f"Decompiler backend: {BACKEND_HELP_CHOICES}",
        autocompletion=complete_backends,
    ),
    limit: int | None = typer.Option(
        None, "--limit", help="Cap functions decompiled (default: unlimited; 0 = none)"
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Append recovered definitions to this header. --dry-run requires --output.",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Recover struct definitions by decompiling functions and aggregating their member-access offsets per named pointer type."""
    if option_default(dry_run, False) and option_default(output, None) is None:
        error_exit("--dry-run requires --output", json_mode=option_default(json_output, False))
    limit = option_default(limit, None)
    if limit is not None:
        limit = require_non_negative(limit, "--limit", json_mode=json_output)
    cfg = require_config(target=target, json_mode=json_output)

    try:
        payload = recover_project_structs(
            cfg,
            decompiler=decompiler,
            functions=functions,
            all_funcs=all_funcs,
            filter_substr=filter_substr,
            limit=limit,
            output=output,
            dry_run=dry_run,
            json_output=json_output,
        )
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)
    except NoDecompilationError as exc:
        error_exit(str(exc), json_mode=json_output)

    if json_output:
        json_print(payload)
        return

    if "functions" in payload:
        return  # recover_project_structs printed the "No functions selected." note

    results = payload["structs"]
    new_structs = [r for r in results if r["new"] and not r["anonymous"]]
    console.print(
        f"\n[bold]{counted(len(results), 'recoverable struct')}[/bold] "
        f"(from {counted(payload['decompiled'], 'decompiled function')}, {payload['skipped']} skipped):\n"
    )
    for r in results:
        if r["anonymous"]:
            hint = (
                "synthesized from var name; rename in Ghidra to stabilize"
                if r["semantic"]
                else "unnamed pointer; name the type in Ghidra, then re-run to synthesize"
            )
            console.print(
                f"[yellow]ANON[/yellow] {r['name']} (var {r['var']}): "
                f"{counted(len(r['offsets']), 'offset')}, {r['evidence']} evidence, "
                f"{counted(r['functions'], 'function')}"
            )
            console.print(f"[dim]  {hint}[/dim]")
            console.print(r["definition"])
            continue
        tag = "NEW" if r["new"] else "[dim]existing[/dim]"
        console.print(
            f"{tag} {r['name']}: {counted(len(r['offsets']), 'offset')}, {r['evidence']} evidence"
        )
        console.print(r["definition"])
    if dry_run and new_structs:
        console.print(
            f"[dim]Dry run: would append {counted(len(new_structs), 'new struct')} to {output}[/dim]"
        )
    if not new_structs and results and not any(r["anonymous"] for r in results):
        console.print(
            "[dim]No new structs: the project declares the recovered layouts already.[/dim]"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
