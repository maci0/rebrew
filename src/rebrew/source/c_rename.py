"""c_rename.py - Syntax-aware occurrences of a C name for ``rebrew source rename``.

Every whole-word occurrence of a name is classified by the tree-sitter node
that holds it, so a rename rewrites only the namespace it targets:

- ordinary identifiers (functions, globals, typedef names),
- type names (typedef names and struct/union/enum tags),
- the members of one struct or union, resolved through declarations, casts,
  subscripts, member chains and ``offsetof``.

String and character literals are never rewritten. Comments are rewritten
only on request. Macro bodies are raw text to the parser; an occurrence there
counts as code unless it sits in a literal or follows ``->`` / ``.``.

All offsets are UTF-8 byte offsets into the source, as tree-sitter reports
them.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Generator, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
lazy import bisect
lazy from typing import Any

from rebrew.errors import RebrewError
lazy from rebrew.c_syntax.conditionals import (
    conditional_fragments,
    inactive_spans,
    structural_variants,
)
lazy from rebrew.c_syntax.parser import (
    PREPROC_BRANCH_TYPES,
    find_function_name_in_node,
    function_definition_bounded,
    mask_msvc_syntax,
    parse_c_source,
    recovered_trees,
    walk_tree,
)

# ---------------------------------------------------------------------------
# Occurrence roles
# ---------------------------------------------------------------------------

#: An ordinary identifier in code (call, reference, declarator).
ROLE_IDENT = "ident"
#: A ``type_identifier`` outside a struct/union/enum tag position.
ROLE_TYPENAME = "typename"
#: A struct/union/enum tag (``struct NAME``).
ROLE_TAG = "tag"
#: A member name (``field_identifier``).
ROLE_MEMBER = "member"
#: A goto label.
ROLE_LABEL = "label"
#: Inside a string or character literal.
ROLE_LITERAL = "literal"
#: Inside a comment.
ROLE_COMMENT = "comment"
#: The name of a ``#define``.
ROLE_MACRO_NAME = "macro_name"
#: A macro parameter, or a body occurrence of one.
ROLE_MACRO_PARAM = "macro_param"
#: Code inside a macro body.
ROLE_MACRO = "macro"
#: A member access (``->NAME`` / ``.NAME``) inside a macro body.
ROLE_MACRO_MEMBER = "macro_member"
#: A token span tree-sitter did not split as one name (``$SG123``).
ROLE_CODE = "code"

#: Roles an ordinary (function / global) rename rewrites.
ORDINARY_ROLES = frozenset({ROLE_IDENT, ROLE_TYPENAME, ROLE_MACRO, ROLE_CODE})

_LITERAL_TYPES = frozenset(
    {"string_literal", "char_literal", "system_lib_string", "concatenated_string"}
)
_TAG_PARENTS = frozenset({"struct_specifier", "union_specifier", "enum_specifier"})
_RECORD_SPECIFIERS = frozenset({"struct_specifier", "union_specifier"})
_DECLARATOR_WRAPPERS = frozenset(
    {
        "pointer_declarator",
        "array_declarator",
        "function_declarator",
        "parenthesized_declarator",
        "init_declarator",
        "attributed_declarator",
    }
)
_DECLARATION_OWNERS = frozenset(
    {"declaration", "parameter_declaration", "function_definition", "type_definition"}
)
#: The bytes ``\s`` matches in a bytes pattern.
_WHITESPACE = b" \t\n\r\f\v"
_NAMED_MEMBER_ACCESS_RE = re.compile(rb"([A-Za-z_][A-Za-z0-9_]*)\s*(?:->|\.)\s*$")
#: Bytes that count as word characters for whole-word name matches.
#: Digits are included so ``123foo`` is not a match for ``foo``. Shared with
#: the rename token index so both boundaries stay identical.
WORD_BYTES = rb"A-Za-z0-9_$\x80-\xff"
#: Bounded so a long-lived process that renames many names cannot grow the
#: pattern cache without limit; a miss only recompiles one pattern.
_NAME_REGEX_CACHE_MAX = 1024

#: MSVC ``@N`` suffix. Vectorcall is ``name@@N`` and fastcall is ``@name@N``;
#: stripping one ``@N`` is not enough to rebuild either spelling. ASCII
#: digits only: MSVC writes ``[0-9]`` and ``\d`` would also strip a
#: Unicode-digit tail that is not a decoration.
_AT_DECORATION_RE = re.compile(r"@[0-9]+$")


@lru_cache(maxsize=_NAME_REGEX_CACHE_MAX)
def name_regex(name: str) -> re.Pattern[bytes]:
    """Whole-word byte pattern for *name*; ``$`` and non-ASCII bytes are word bytes.

    Cached: a rename scans every source once per name, and the earlier
    per-call compile repeated the same escaped pattern for each file.
    """
    escaped = re.escape(name.encode("utf-8", errors="surrogateescape"))
    return re.compile(rb"(?<![" + WORD_BYTES + rb"])" + escaped + rb"(?![" + WORD_BYTES + rb"])")


def redecorated_symbol(old_sym: str, new_name: str, *, underscore: bool | None = None) -> str:
    """Keep MSVC decoration when the C name changes.

    ``_old@12`` stays ``_new@12``. ``old@@12`` stays ``new@@12``.
    ``@old@4`` stays ``@new@4``.

    ``underscore=True`` is the cdecl ``_`` the rename JSON reports. Leaving it
    None copies whether *old_sym* already had one.
    """
    suffix = _AT_DECORATION_RE.search(old_sym)
    tail = suffix.group(0) if suffix else ""
    body = old_sym[: suffix.start()] if suffix else old_sym
    if body.endswith("@"):
        return f"{new_name}@{tail}"
    if body.startswith("@") and not body.startswith("@@"):
        return f"@{new_name}{tail}"
    if underscore is None:
        underscore = old_sym.startswith("_")
    return f"{'_' if underscore else ''}{new_name}{tail}"


@lru_cache(maxsize=8192)
def c_name_from_symbol(symbol: str) -> str:
    """C identifier inside an MSVC decorated symbol.

    ``_foo`` and ``_foo@8`` are ``foo``. ``foo@@12`` is ``foo``.
    ``@foo@4`` is ``foo``. One leading underscore is the cdecl
    decoration; ``__foo`` is the function ``_foo``.

    Symbol spellings repeat whole-tree (reloc passes probe each name and
    its bare form, and ``build_name_to_va`` re-derives bare names for
    every key on the ambiguous path), so memoize the pure fold. The
    cache is case-sensitive: ``_Foo`` and ``_foo`` are distinct keys
    with distinct results. Exceptions are not cached by ``lru_cache``.
    """
    name = symbol[1:] if symbol.startswith("_") else symbol
    name = _AT_DECORATION_RE.sub("", name)
    if name.endswith("@"):
        name = name[:-1]
    elif name.startswith("@") and not name.startswith("@@"):
        name = name[1:]
    return name


@dataclass(frozen=True, slots=True)
class Occurrence:
    """One whole-word occurrence of a name and the role the parser gives it."""

    start: int
    end: int
    line: int
    column: int
    role: str


@dataclass(slots=True)
class ParsedSource:
    """A source text with its tree, parsed once per rename."""

    text: str
    data: bytes
    tree: Any
    #: Byte offset of every line start, built lazily on first ``line_col`` call.
    _line_starts: list[int] | None = field(init=False, repr=False, compare=False, default=None)
    #: Each macro body's comment and literal ranges (:func:`_opaque_spans`), by the body's byte
    #: range: a body holding a name many times (an X-macro table) is parsed once per rename.
    _macro_bodies: dict[tuple[int, int], tuple[_Spans, _Spans]] = field(
        init=False, repr=False, compare=False, default_factory=dict
    )
    #: Cached ``_declaration_tokens`` lookups scoped to this immutable parse.
    _decl_cache: dict[tuple[int, str, str, int | None, bool], list[tuple[int, str | None]]] = field(
        init=False, repr=False, compare=False, default_factory=dict
    )
    _structural_views: tuple[tuple[bytes, Any], ...] | None = field(
        init=False, repr=False, compare=False, default=None
    )

    @classmethod
    def parse(cls, text: str) -> ParsedSource:
        """Parse *text* with MSVC extensions blanked; offsets address *text* itself."""
        tree, _masked = parse_c_source(mask_msvc_syntax(text))
        return cls(text=text, data=text.encode("utf-8", errors="surrogateescape"), tree=tree)

    def node_text(self, node: Any) -> str:
        """Source slice for *node*, decoded as surrounding text (offsets are bytes)."""
        return self.data[node.start_byte : node.end_byte].decode("utf-8", errors="surrogateescape")

    def line_col(self, offset: int) -> tuple[int, int]:
        """1-based ``(line, column)`` for byte *offset*; column counts characters."""
        starts = self._line_starts
        if starts is None:
            starts = [0]
            data = self.data
            pos = data.find(b"\n")
            while pos >= 0:
                starts.append(pos + 1)
                pos = data.find(b"\n", pos + 1)
            self._line_starts = starts
        index = bisect.bisect_right(starts, offset) - 1
        line_start = starts[index]
        return index + 1, len(self.data[line_start:offset].decode("utf-8", errors="replace")) + 1


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


def _ancestors(node: Any) -> Iterator[Any]:
    while node is not None:
        yield node
        node = node.parent


def _is_field(parent: Any, field_name: str, node: Any) -> bool:
    child = parent.child_by_field_name(field_name)
    return child is not None and child.start_byte == node.start_byte and child.type == node.type


#: Sorted, disjoint ``(start, end)`` byte ranges.
type _Spans = list[tuple[int, int]]


def _opaque_spans(body: bytes) -> tuple[_Spans, _Spans]:
    """A macro body's comments and its outermost literals, parsed as C, in byte order.

    An occurrence's nearest comment-or-literal ancestor is a comment exactly when a comment
    contains it (a comment is a leaf, so nothing nests inside it), else a literal exactly when
    an outermost literal does.  Looked up per occurrence instead of walking its ancestors, which
    an expression chain makes one level per operator.
    """
    tree, _ = parse_c_source(mask_msvc_syntax(body.decode("utf-8", errors="surrogateescape")))
    comments: _Spans = []
    literals: _Spans = []
    stack: list[tuple[Any, bool]] = [(tree.root_node, False)]
    while stack:
        node, in_literal = stack.pop()
        if node.type == "comment":
            comments.append((node.start_byte, node.end_byte))
            continue
        literal = node.type in _LITERAL_TYPES
        if literal and not in_literal:
            literals.append((node.start_byte, node.end_byte))
        stack.extend((child, in_literal or literal) for child in reversed(node.children))
    return comments, literals


def _within(spans: _Spans, start: int, end: int) -> bool:
    """True when one of *spans* contains ``[start, end)``."""
    at = bisect.bisect_right(spans, start, key=lambda span: span[0]) - 1
    return at >= 0 and spans[at][1] >= end


def _macro_role(src: ParsedSource, arg: Any, start: int, end: int, name: str) -> str:
    """Role of an occurrence inside a ``preproc_arg`` (raw macro body text)."""
    definition = arg.parent
    if definition is not None and definition.type == "preproc_function_def":
        params = definition.child_by_field_name("parameters")
        if params is not None and any(
            child.type == "identifier" and src.node_text(child) == name for child in params.children
        ):
            return ROLE_MACRO_PARAM
    body = src.data[arg.start_byte : arg.end_byte]
    key = (arg.start_byte, arg.end_byte)
    if key not in src._macro_bodies:
        src._macro_bodies[key] = _opaque_spans(body)
    comments, literals = src._macro_bodies[key]
    rel_start, rel_end = start - arg.start_byte, end - arg.start_byte
    if _within(comments, rel_start, rel_end):
        return ROLE_COMMENT
    if _within(literals, rel_start, rel_end):
        return ROLE_LITERAL
    # ``->`` or ``.`` then only whitespace before the occurrence, found by stepping back over
    # the whitespace rather than searching the body's whole prefix once per occurrence.
    before = rel_start
    while before and body[before - 1] in _WHITESPACE:
        before -= 1
    if body[before - 1 : before] == b"." or body[max(0, before - 2) : before] == b"->":
        return ROLE_MACRO_MEMBER
    return ROLE_MACRO


def classify(src: ParsedSource, start: int, end: int, name: str) -> str:
    """Role of the occurrence of *name* at bytes ``[start, end)``."""
    node = src.tree.root_node.descendant_for_byte_range(start, end)
    for ancestor in _ancestors(node):
        if ancestor.type == "comment":
            return ROLE_COMMENT
        if ancestor.type in _LITERAL_TYPES:
            return ROLE_LITERAL
        if ancestor.type == "preproc_arg":
            return _macro_role(src, ancestor, start, end, name)
    if node is None or node.start_byte != start or node.end_byte != end:
        return ROLE_CODE
    parent = node.parent
    parent_type = parent.type if parent is not None else ""
    if node.type == "identifier":
        if parent_type in ("preproc_def", "preproc_function_def") and _is_field(
            parent, "name", node
        ):
            return ROLE_MACRO_NAME
        if parent_type == "preproc_params":
            return ROLE_MACRO_PARAM
        return ROLE_IDENT
    if node.type == "type_identifier":
        return ROLE_TAG if parent_type in _TAG_PARENTS else ROLE_TYPENAME
    if node.type == "field_identifier":
        return ROLE_MEMBER
    if node.type == "statement_identifier":
        return ROLE_LABEL
    return ROLE_CODE


def occurrences(src: ParsedSource, name: str) -> list[Occurrence]:
    """Every whole-word occurrence of *name* in *src*, classified."""
    if not name or name.encode("utf-8", errors="surrogateescape") not in src.data:
        return []
    out: list[Occurrence] = []
    for match in name_regex(name).finditer(src.data):
        start, end = match.span()
        line, column = src.line_col(start)
        out.append(Occurrence(start, end, line, column, classify(src, start, end, name)))
    return out


def rewrite(src: ParsedSource, spans: list[tuple[int, int]], new_name: str) -> str:
    """*src* text with every byte span in *spans* replaced by *new_name*."""
    replacement = new_name.encode("utf-8", errors="surrogateescape")
    out: list[bytes] = []
    pos = 0
    for start, end in sorted(spans):
        out.append(src.data[pos:start])
        out.append(replacement)
        pos = end
    out.append(src.data[pos:])
    return b"".join(out).decode("utf-8", errors="surrogateescape")


# ---------------------------------------------------------------------------
# Declarations
# ---------------------------------------------------------------------------


def _next_declarator(node: Any) -> Any:
    if node.type == "parenthesized_declarator":
        return next((c for c in node.named_children if c.type != "comment"), None)
    return node.child_by_field_name("declarator") if node.type in _DECLARATOR_WRAPPERS else None


def declarator_name(node: Any, src: ParsedSource) -> str | None:
    """Name a declarator declares, descending through pointer/array/function wrappers."""
    while node is not None:
        if node.type == "function_declarator":
            return find_function_name_in_node(node, src.data)
        if node.type in ("identifier", "field_identifier", "type_identifier"):
            return src.node_text(node)
        node = _next_declarator(node)
    return None


def _declares_function(node: Any) -> bool:
    """True when the wrapper nearest the name declares a function, not a pointer."""
    function = False
    while node is not None:
        if node.type == "function_declarator":
            function = True
        elif node.type in ("pointer_declarator", "array_declarator"):
            function = False
        node = _next_declarator(node)
    return function


def _storage_classes(node: Any, src: ParsedSource) -> set[str]:
    return {src.node_text(c) for c in node.children if c.type == "storage_class_specifier"}


def _at_file_scope(node: Any) -> bool:
    parent = node.parent
    while parent is not None:
        if parent.type in ("function_definition", "compound_statement", "struct_specifier"):
            return False
        if parent.type == "translation_unit":
            return True
        parent = parent.parent
    return False


def is_declarator(node: Any) -> bool:
    """True when *node* is the name a declaration, parameter or definition declares."""
    child = node
    parent = node.parent
    while parent is not None and parent.type in _DECLARATOR_WRAPPERS:
        if not _is_field(parent, "declarator", child):
            return False
        child, parent = parent, parent.parent
    return (
        parent is not None
        and parent.type in _DECLARATION_OWNERS
        and _is_field(parent, "declarator", child)
    )


@dataclass(frozen=True, slots=True)
class Definition:
    """A file-scope definition of an ordinary name."""

    kind: str  # "function" or "variable"
    static: bool
    line: int
    definitely_inactive: bool = False


def _walk(node: Any) -> Iterator[Any]:
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        if current.named_child_count:
            stack.extend(reversed(current.named_children))


def _definitely_inactive(src: ParsedSource, node: Any) -> bool:
    """Recognize literal-zero branches; retain unknown or malformed conditions."""
    while node.parent is not None:
        parent = node.parent
        if parent.type in {"preproc_if", "preproc_elif"} and not parent.has_error:
            condition = parent.child_by_field_name("condition")
            if (
                condition is not None
                and condition.type == "number_literal"
                and src.node_text(condition) == "0"
                and node != parent.child_by_field_name("alternative")
            ):
                return True
        node = parent
    return False


_NON_FILE_SCOPE_CONTAINERS = frozenset(
    {"function_definition", "compound_statement", "struct_specifier"}
)


def _structural_sources(src: ParsedSource) -> tuple[tuple[bytes, Any], ...]:
    """Cache same-coordinate parses of the structural branch alternatives."""
    if src._structural_views is None:
        parser_bytes = src.tree.root_node.text or b""
        fragments, _ = conditional_fragments(parser_bytes)
        src._structural_views = (
            tuple(
                (view, parse_c_source(view)[0])
                for view in structural_variants(parser_bytes, fragments)
            )
            if fragments
            else ()
        )
    return src._structural_views


def _scan_file_definitions(
    src: ParsedSource, target_name: str | None = None, *, recovered: bool = False
) -> list[tuple[str, Definition]]:
    found: list[tuple[str, Definition]] = []
    if target_name is not None and (
        target_name.encode("utf-8", errors="surrogateescape") not in src.data
        or not name_regex(target_name).search(src.data)
    ):
        return found
    stack = [src.tree.root_node]
    while stack:
        node = stack.pop()
        ntype = node.type
        if ntype == "function_definition":
            decl_name = declarator_name(node.child_by_field_name("declarator"), src)
            if (
                decl_name
                and (target_name is None or decl_name == target_name)
                and (not recovered or function_definition_bounded(node))
            ):
                found.append(
                    (
                        decl_name,
                        Definition(
                            "function",
                            "static" in _storage_classes(node, src),
                            src.line_col(node.start_byte)[0],
                            definitely_inactive=_definitely_inactive(src, node),
                        ),
                    )
                )
            continue
        if ntype == "declaration":
            if _at_file_scope(node):
                storage = _storage_classes(node, src)
                is_static = "static" in storage
                is_extern = "extern" in storage
                line_no: int | None = None
                inactive: bool | None = None
                for declarator in node.children_by_field_name("declarator"):
                    if (is_extern and declarator.type != "init_declarator") or _declares_function(
                        declarator
                    ):
                        continue
                    decl_name = declarator_name(declarator, src)
                    if decl_name and (target_name is None or decl_name == target_name):
                        if line_no is None:
                            line_no = src.line_col(node.start_byte)[0]
                        if inactive is None:
                            inactive = _definitely_inactive(src, node)
                        found.append(
                            (decl_name, Definition("variable", is_static, line_no, inactive))
                        )
            continue
        if ntype in _NON_FILE_SCOPE_CONTAINERS:
            continue
        if node.named_child_count:
            stack.extend(reversed(node.named_children))
    return found


def _projected_function_definitions(
    src: ParsedSource, target_name: str | None
) -> Iterator[tuple[str, Definition]]:
    views = _structural_sources(src)
    for view, tree in views:
        yield from _scan_file_definitions(ParsedSource(src.text, src.data, tree), target_name)
        # A branch can split an expression without changing brace depth. A projected
        # tree can still misparse that body and nest later file-scope definitions.
        for recovered, _, _ in recovered_trees(tree, view):
            yield from _scan_file_definitions(
                ParsedSource(src.text, src.data, recovered), target_name, recovered=True
            )


def _iter_file_definitions(
    src: ParsedSource, target_name: str | None = None
) -> list[tuple[str, Definition]]:
    found = _scan_file_definitions(src, target_name)
    if not src.tree.root_node.has_error:
        return found
    if target_name is not None and not name_regex(target_name).search(src.data):
        return found
    seen = {(name, entry.line) for name, entry in found}
    inactive_lines: set[int] | None = None
    for name, entry in _projected_function_definitions(src, target_name):
        key = (name, entry.line)
        if entry.kind != "function" or key in seen:
            continue
        if inactive_lines is None:
            inactive_lines = {
                line
                for start, end in inactive_spans(src.data, {}, ())
                for line in range(src.line_col(start)[0], src.line_col(end)[0])
            }
        if entry.line in inactive_lines:
            entry = Definition(entry.kind, entry.static, entry.line, definitely_inactive=True)
        found.append((name, entry))
        seen.add(key)
    return found


def definitions(src: ParsedSource, name: str) -> list[Definition]:
    """File-scope function and variable definitions of *name* in *src*.

    ``extern`` declarations and prototypes are declarations, not definitions.
    """
    return [defn for _, defn in _iter_file_definitions(src, target_name=name)]


def all_definitions_by_name(src: ParsedSource) -> dict[str, list[Definition]]:
    """Index all file-scope function and variable definitions in *src* by name in one AST pass."""
    by_name: dict[str, list[Definition]] = {}
    for decl_name, defn in _iter_file_definitions(src):
        by_name.setdefault(decl_name, []).append(defn)
    return by_name


def declares_ordinary(src: ParsedSource, name: str) -> list[int]:
    """Lines where *name* is declared as a function, variable or parameter."""
    lines: list[int] = []
    for occ in occurrences(src, name):
        if occ.role != ROLE_IDENT:
            continue
        node = src.tree.root_node.descendant_for_byte_range(occ.start, occ.end)
        if is_declarator(node):
            owner = node.parent
            while owner is not None and owner.type in _DECLARATOR_WRAPPERS:
                owner = owner.parent
            if owner is not None and owner.type != "type_definition":
                lines.append(occ.line)
    return lines


def non_external_function_declarations(src: ParsedSource, name: str) -> list[int]:
    """Lines declaring *name* as anything except an external function, at any scope."""
    if not name or name.encode("utf-8", errors="surrogateescape") not in src.data:
        return []
    return [
        src.line_col(declarator.start_byte)[0]
        for node in _walk(src.tree.root_node)
        if node.type in ("declaration", "parameter_declaration", "type_definition")
        for declarator in node.children_by_field_name("declarator")
        if declarator_name(declarator, src) == name
        and (
            node.type == "type_definition"
            or not _declares_function(declarator)
            or "static" in _storage_classes(node, src)
        )
    ]


def _declarator_name_span(declarator: Any, src: ParsedSource, name: str) -> tuple[int, int] | None:
    """Byte span of the identifier *declarator* declares, ignoring parameters."""
    if declarator is None:
        return None
    stack = [declarator]
    while stack:
        node = stack.pop()
        if node.type == "parameter_list":
            continue
        if node.type == "identifier" and src.node_text(node) == name:
            return node.start_byte, node.end_byte
        if node.named_child_count:
            stack.extend(node.named_children)
    return None


def _has_parameter(declarator: Any, src: ParsedSource, name: str) -> bool:
    if declarator is None:
        return False
    stack = [declarator]
    while stack:
        part = stack.pop()
        if part.type == "parameter_declaration":
            parameter = declarator_name(part.child_by_field_name("declarator"), src)
            if parameter == name:
                return True
        elif part.named_child_count:
            stack.extend(part.named_children)
    return False


_NON_REF_LEAF_TYPES = frozenset(
    {"identifier", "type_identifier", "field_identifier", "statement_identifier"}
)


def _iter_function_ref_matches(
    src: ParsedSource,
    name: str,
    name_bytes: bytes,
    matches: list[tuple[int, int]],
) -> list[tuple[int, int, str]]:
    """Classify and filter *matches* in one match-indexed pass over *src*'s AST.

    Every node that can emit a match or shadow *name* contains at least one
    byte match in *matches*, so subtrees without matches are skipped entirely.
    Iterative (never recursive) so deep expression chains cannot hit Python's
    recursion limit.
    """
    n_matches = len(matches)
    data = src.data
    name_len = len(name_bytes)
    out: list[tuple[int, int, str]] = []
    out_append = out.append
    scopes: list[bool] = [False]
    root = src.tree.root_node
    cursor = root.walk()
    reset_cursor = cursor.reset
    goto_byte = cursor.goto_first_child_for_byte
    goto_parent = cursor.goto_parent
    literal_types = _LITERAL_TYPES
    non_ref_leaves = _NON_REF_LEAF_TYPES
    preproc_branch_types = PREPROC_BRANCH_TYPES
    bisect_left = bisect.bisect_left
    stack: list[tuple[Any, int, int, int, bool]] = [(root, 0, n_matches, 0, True)]

    def _consume_non_binding(node: Any, lo: int, hi: int) -> None:
        """Emit only ROLE_MACRO / ROLE_CODE matches inside *node* (no binding spans)."""
        sub: list[tuple[Any, int, int]] = [(node, lo, hi)]
        while sub:
            cur_node, cur_lo, cur_hi = sub.pop()
            if cur_lo >= cur_hi:
                continue
            ctype = cur_node.type
            if ctype == "comment" or ctype in literal_types:
                continue
            if ctype == "preproc_arg":
                for idx in range(cur_lo, cur_hi):
                    ms, me = matches[idx]
                    if _macro_role(src, cur_node, ms, me, name) == ROLE_MACRO:
                        out_append((ms, me, ROLE_MACRO))
                continue
            if cur_node.child_count == 0:
                cs = cur_node.start_byte
                ce = cur_node.end_byte
                for idx in range(cur_lo, cur_hi):
                    ms, me = matches[idx]
                    if cs != ms or ce != me or ctype not in non_ref_leaves:
                        out_append((ms, me, ROLE_CODE))
                continue
            reset_cursor(cur_node)
            idx = cur_lo
            pending: list[tuple[Any, int, int]] = []
            while idx < cur_hi:
                ms, me = matches[idx]
                c_idx = goto_byte(ms)
                if c_idx is None:
                    out_append((ms, me, ROLE_CODE))
                    idx += 1
                    continue
                child = cursor.node
                c_end = child.end_byte
                if ms < child.start_byte or c_end < me:
                    out_append((ms, me, ROLE_CODE))
                    idx += 1
                else:
                    end_i = idx + 1
                    while end_i < cur_hi and matches[end_i][1] <= c_end:
                        end_i += 1
                    pending.append((child, idx, end_i))
                    idx = end_i
                goto_parent()
            if pending:
                sub.extend(reversed(pending))

    def _collect_children(
        node: Any, lo: int, hi: int, scope_idx: int
    ) -> list[tuple[Any, int, int, int, bool]]:
        """Map matches[lo:hi] to overlapping children of *node* using TreeCursor binary search."""
        reset_cursor(node)
        pending: list[tuple[Any, int, int, int, bool]] = []
        idx = lo
        while idx < hi:
            ms, me = matches[idx]
            c_idx = goto_byte(ms)
            if c_idx is None:
                out_append((ms, me, ROLE_CODE))
                idx += 1
                continue
            child = cursor.node
            c_end = child.end_byte
            if ms < child.start_byte or c_end < me:
                out_append((ms, me, ROLE_CODE))
                idx += 1
            else:
                end_i = idx + 1
                while end_i < hi and matches[end_i][1] <= c_end:
                    end_i += 1
                pending.append((child, idx, end_i, scope_idx, True))
                idx = end_i
            goto_parent()
        return pending

    def _slice_matches(start: int, end: int, lo: int, hi: int) -> tuple[int, int]:
        """Return the sub-range of matches[lo:hi] contained in [start, end)."""
        if hi - lo == 1:
            ms, me = matches[lo]
            return (lo, hi) if start <= ms and me <= end else (lo, lo)
        a = bisect_left(matches, (start, 0), lo, hi)
        b = a
        while b < hi and matches[b][1] <= end:
            b += 1
        return a, b

    def _handle_declaration(node: Any, lo: int, hi: int, scope_idx: int) -> None:
        """Handle a declaration node containing at least one match in [lo, hi)."""
        storage = _storage_classes(node, src)
        is_static = "static" in storage
        is_extern = "extern" in storage
        shadowed = scopes[scope_idx]
        declarators = node.children_by_field_name("declarator")
        decl_ranges: list[tuple[int, int]] = []
        for declarator in declarators:
            d_start = declarator.start_byte
            d_end = declarator.end_byte
            decl_ranges.append((d_start, d_end))
            d_lo, d_hi = _slice_matches(d_start, d_end, lo, hi)
            value = declarator.child_by_field_name("value")
            v_lo = v_hi = 0
            if value is not None:
                v_lo, v_hi = _slice_matches(value.start_byte, value.end_byte, d_lo, d_hi)
            if d_lo < d_hi:
                declared = declarator_name(declarator, src)
                if _declares_function(declarator):
                    if declared == name and not is_static:
                        span = _declarator_name_span(declarator, src, name)
                        if span is not None:
                            s_a, s_b = span
                            s_lo, s_hi = _slice_matches(s_a, s_b, d_lo, d_hi)
                            for m_idx in range(s_lo, s_hi):
                                if matches[m_idx] == span:
                                    out_append((s_a, s_b, ROLE_IDENT))
                elif declared == name and not is_extern:
                    shadowed = True
                if value is not None:
                    if d_lo < v_lo:
                        _consume_non_binding(declarator, d_lo, v_lo)
                    if v_hi < d_hi:
                        _consume_non_binding(declarator, v_hi, d_hi)
                else:
                    _consume_non_binding(declarator, d_lo, d_hi)
            if value is not None and v_lo < v_hi:
                v_idx = len(scopes)
                scopes.append(shadowed)
                stack.append((value, v_lo, v_hi, v_idx, True))
        scopes[scope_idx] = shadowed
        cur = lo
        for d_start, d_end in decl_ranges:
            d_lo, d_hi = _slice_matches(d_start, d_end, cur, hi)
            if cur < d_lo:
                _consume_non_binding(node, cur, d_lo)
            cur = max(cur, d_hi)
        if cur < hi:
            _consume_non_binding(node, cur, hi)

    def _descend_single(node: Any, lo: int, scope_idx: int) -> None:
        """Fast allocation-free descent when exactly one match lies inside *node*."""
        ms, me = matches[lo]
        shadowed = scopes[scope_idx]
        reset_cursor(node)
        while True:
            cur_node = cursor.node
            ntype = cur_node.type
            if ntype == "identifier":
                cs = cur_node.start_byte
                ce = cur_node.end_byte
                if cs == ms and ce == me and me - ms == name_len and data[ms:me] == name_bytes:
                    if not shadowed:
                        out_append((ms, me, ROLE_IDENT))
                elif cs != ms or ce != me:
                    out_append((ms, me, ROLE_CODE))
                return
            if ntype == "comment" or ntype in literal_types:
                return
            if ntype == "preproc_arg":
                if _macro_role(src, cur_node, ms, me, name) == ROLE_MACRO:
                    out_append((ms, me, ROLE_MACRO))
                return
            if ntype == "declaration":
                _handle_declaration(cur_node, lo, lo + 1, scope_idx)
                return
            if ntype == "function_definition":
                c_idx = goto_byte(ms)
                if c_idx is None:
                    return
                if cursor.field_name == "body":
                    child = cursor.node
                    if ms < child.start_byte or child.end_byte < me:
                        out_append((ms, me, ROLE_CODE))
                        return
                    continue
                declarator = cur_node.child_by_field_name("declarator")
                if (
                    declarator is not None
                    and declarator.start_byte <= ms
                    and me <= declarator.end_byte
                ):
                    if _has_parameter(declarator, src, name):
                        shadowed = True
                    if declarator_name(declarator, src) == name:
                        span = _declarator_name_span(declarator, src, name)
                        if span is not None and span == (ms, me):
                            out_append((ms, me, ROLE_IDENT))
                            return
                    _consume_non_binding(declarator, lo, lo + 1)
                    return
                body = cur_node.child_by_field_name("body")
                if body is not None and body.start_byte <= ms and me <= body.end_byte:
                    reset_cursor(body)
                    continue
                return
            if ntype[0] == "p" and ntype.startswith("preproc_"):
                if ntype in preproc_branch_types:
                    cond = cur_node.child_by_field_name("condition")
                    pname = cur_node.child_by_field_name("name")
                    if (cond is not None and cond.start_byte <= ms and me <= cond.end_byte) or (
                        pname is not None and pname.start_byte <= ms and me <= pname.end_byte
                    ):
                        _consume_non_binding(cur_node, lo, lo + 1)
                        return
                else:
                    _consume_non_binding(cur_node, lo, lo + 1)
                    return
            c_idx = goto_byte(ms)
            if c_idx is None:
                cs = cur_node.start_byte
                ce = cur_node.end_byte
                if cs != ms or ce != me or ntype not in non_ref_leaves:
                    out_append((ms, me, ROLE_CODE))
                return
            child = cursor.node
            if ms < child.start_byte or child.end_byte < me:
                out_append((ms, me, ROLE_CODE))
                return

    while stack:
        node, lo, hi, scope_idx, allow_binding = stack.pop()
        if lo >= hi:
            continue
        if not allow_binding:
            _consume_non_binding(node, lo, hi)
            continue
        if hi - lo == 1:
            _descend_single(node, lo, scope_idx)
            continue
        ntype = node.type
        if ntype == "comment" or ntype in literal_types:
            continue
        if ntype == "preproc_arg":
            for idx in range(lo, hi):
                ms, me = matches[idx]
                if _macro_role(src, node, ms, me, name) == ROLE_MACRO:
                    out_append((ms, me, ROLE_MACRO))
            continue
        if ntype == "function_definition":
            local_idx = len(scopes)
            scopes.append(scopes[scope_idx])
            declarator = node.child_by_field_name("declarator")
            body = node.child_by_field_name("body")
            if declarator is not None:
                d_lo, d_hi = _slice_matches(declarator.start_byte, declarator.end_byte, lo, hi)
                if d_lo < d_hi:
                    if _has_parameter(declarator, src, name):
                        scopes[local_idx] = True
                    if declarator_name(declarator, src) == name:
                        span = _declarator_name_span(declarator, src, name)
                        if span is not None:
                            s_a, s_b = span
                            s_lo, s_hi = _slice_matches(s_a, s_b, d_lo, d_hi)
                            for m_idx in range(s_lo, s_hi):
                                if matches[m_idx] == span:
                                    out_append((s_a, s_b, ROLE_IDENT))
                    _consume_non_binding(declarator, d_lo, d_hi)
            if body is not None:
                b_lo, b_hi = _slice_matches(body.start_byte, body.end_byte, lo, hi)
                if b_lo < b_hi:
                    stack.append((body, b_lo, b_hi, local_idx, True))
            continue
        if ntype in {"compound_statement", "for_statement"}:
            local_idx = len(scopes)
            scopes.append(scopes[scope_idx])
            pending = _collect_children(node, lo, hi, local_idx)
            if pending:
                stack.extend(reversed(pending))
            continue
        if ntype == "declaration":
            _handle_declaration(node, lo, hi, scope_idx)
            continue
        if ntype[0] == "p" and ntype.startswith("preproc_"):
            if ntype in preproc_branch_types:
                cond = node.child_by_field_name("condition")
                pname = node.child_by_field_name("name")
                blocked_ids: set[tuple[int, int]] = set()
                if cond is not None:
                    blocked_ids.add((cond.start_byte, cond.end_byte))
                if pname is not None:
                    blocked_ids.add((pname.start_byte, pname.end_byte))
                children = _collect_children(node, lo, hi, scope_idx)
                for child, c_lo, c_hi, c_scope, _ in reversed(children):
                    is_blocked = (child.start_byte, child.end_byte) in blocked_ids
                    stack.append((child, c_lo, c_hi, c_scope, not is_blocked))
            else:
                _consume_non_binding(node, lo, hi)
            continue
        if ntype == "identifier":
            cs = node.start_byte
            ce = node.end_byte
            for idx in range(lo, hi):
                ms, me = matches[idx]
                if cs != ms or ce != me:
                    out_append((ms, me, ROLE_CODE))
            continue
        if node.child_count == 0:
            cs = node.start_byte
            ce = node.end_byte
            for idx in range(lo, hi):
                ms, me = matches[idx]
                if cs != ms or ce != me or ntype not in non_ref_leaves:
                    out_append((ms, me, ROLE_CODE))
            continue
        pending = _collect_children(node, lo, hi, scope_idx)
        if pending:
            stack.extend(reversed(pending))
    return out


def _recover_conditional_references(
    src: ParsedSource,
    name: str,
    name_bytes: bytes,
    matches: list[tuple[int, int]],
    hits: list[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    """Recover references obscured by conditional declarations that split braces."""
    found = {(start, end) for start, end, _ in hits}
    candidates = {
        (start, end)
        for start, end in matches
        if (start, end) not in found
        and classify(src, start, end, name) in (ROLE_TYPENAME, ROLE_MEMBER)
    }
    if not candidates:
        return []
    seen: set[tuple[int, int]] = set()
    for view, tree in _structural_sources(src):
        visible = [(start, end) for start, end in matches if view[start:end] == name_bytes]
        eligible = candidates.intersection(visible)
        if not eligible:
            continue
        projected = ParsedSource(src.text, src.data, tree)
        references = {
            (start, end)
            for start, end, role in _iter_function_ref_matches(projected, name, name_bytes, visible)
            if role == ROLE_IDENT
        }
        # An alternate branch can introduce a declaration that shadows the function.
        candidates.difference_update(eligible - references)
        seen.update(eligible)
    return [(start, end, ROLE_IDENT) for start, end in candidates & seen]


def _self_wrapping_macro_names(
    src: ParsedSource, name: bytes, hits: list[tuple[int, int, str]]
) -> set[tuple[int, int, str]]:
    """Keep a macro name with its self-reference in the body."""
    names: set[tuple[int, int, str]] = set()
    root = src.tree.root_node
    for start, end, role in hits:
        if role != ROLE_MACRO:
            continue
        value = root.descendant_for_byte_range(start, end)
        definition = value.parent
        if (
            value.type != "preproc_arg"
            or definition is None
            or definition.type not in {"preproc_def", "preproc_function_def"}
        ):
            continue
        macro = definition.child_by_field_name("name")
        if macro is not None and src.data[macro.start_byte : macro.end_byte] == name:
            names.add((macro.start_byte, macro.end_byte, ROLE_MACRO))
    return names


def _preceding_header_alias_nodes(src: ParsedSource, directive: Any) -> Iterator[Any]:
    """Find earlier nodes in the undef's branch and a preceding matching guard."""
    preceding = directive.prev_named_sibling
    while preceding is not None:
        yield preceding
        preceding = preceding.prev_named_sibling

    guard = directive.parent
    if guard is None or guard.type not in {"preproc_if", "preproc_ifdef"}:
        return
    preceding = guard.prev_named_sibling
    while preceding is not None and preceding.type in {"comment", "preproc_include"}:
        yield preceding
        preceding = preceding.prev_named_sibling
    if preceding is None or preceding.type != guard.type:
        return

    condition_field = "condition" if guard.type == "preproc_if" else "name"
    condition = guard.child_by_field_name(condition_field)
    prior_condition = preceding.child_by_field_name(condition_field)
    if (
        condition is None
        or prior_condition is None
        or guard.children[0].type != preceding.children[0].type
        or src.node_text(condition) != src.node_text(prior_condition)
    ):
        return
    alternative = preceding.child_by_field_name("alternative")
    for child in reversed(preceding.named_children):
        if alternative is not None and child.start_byte >= alternative.start_byte:
            continue
        if child.type in PREPROC_BRANCH_TYPES:
            break
        yield child


def _temporary_header_alias_names(
    src: ParsedSource, name: str, hits: list[tuple[int, int, str]]
) -> set[tuple[int, int, str]]:
    """Keep a temporary include alias paired with its undef and function definition."""
    root = src.tree.root_node
    aliases: set[tuple[int, int, str]] = set()
    undefinitions = []
    last_definition = -1
    for start, end, role in hits:
        node = root.descendant_for_byte_range(start, end)
        if role == ROLE_IDENT:
            for ancestor in _ancestors(node):
                if ancestor.type == "function_definition":
                    declarator = ancestor.child_by_field_name("declarator")
                    if declarator is not None and _declarator_name_span(declarator, src, name) == (
                        start,
                        end,
                    ):
                        last_definition = max(last_definition, start)
                    break
        if role == ROLE_MACRO and node.type == "preproc_arg":
            directive = node.parent
            if directive is not None and directive.type == "preproc_call":
                keyword = directive.child_by_field_name("directive")
                if keyword is not None and src.node_text(keyword) == "#undef":
                    undefinitions.append(directive)
    previous_undefinition = -1
    for directive in sorted(undefinitions, key=lambda item: item.start_byte):
        if directive.end_byte >= last_definition:
            break
        included = False
        for preceding in _preceding_header_alias_nodes(src, directive):
            if preceding.start_byte <= previous_undefinition:
                break
            if preceding.type == "preproc_include":
                included = True
            if preceding.type in {"preproc_def", "preproc_function_def"}:
                macro = preceding.child_by_field_name("name")
                if macro is not None and src.node_text(macro) == name:
                    value = preceding.child_by_field_name("value")
                    if (
                        included
                        and preceding.type == "preproc_def"
                        and value is not None
                        and src.node_text(value).strip().isidentifier()
                    ):
                        aliases.add((macro.start_byte, macro.end_byte, ROLE_MACRO))
                    break
        previous_undefinition = directive.start_byte
    return aliases


def function_reference_occurrences(src: ParsedSource, name: str) -> list[Occurrence]:
    """Uses and declarations of the external function *name*.

    Comments, string literals, and bindings shadowed by a variable or parameter
    are not references. Macro bodies and tokens the grammar did not split,
    including MSVC assembly operands preserved at their original offsets, stay
    references because their target is unknown.
    """
    name_bytes = name.encode("utf-8", errors="surrogateescape") if name else b""
    data = src.data
    if not name_bytes or name_bytes not in data:
        return []
    matches = [m.span() for m in name_regex(name).finditer(data)]
    if not matches:
        return []
    hits = _iter_function_ref_matches(src, name, name_bytes, matches)
    if len(hits) < len(matches) and src.tree.root_node.has_error:
        hits.extend(_recover_conditional_references(src, name, name_bytes, matches, hits))
    if len(hits) < len(matches):
        hits.extend(_self_wrapping_macro_names(src, name_bytes, hits))
        hits.extend(_temporary_header_alias_names(src, name, hits))
    if not hits:
        return []
    hits.sort()
    out: list[Occurrence] = []
    out_append = out.append
    count_nl = data.count
    rfind_nl = data.rfind
    is_ascii = data.isascii()
    prev_pos = 0
    line_no = 1
    line_start = 0
    last_key: tuple[int, int] | None = None
    for start, end, role in hits:
        key = (start, end)
        if key == last_key:
            continue
        last_key = key
        nl_count = count_nl(b"\n", prev_pos, start)
        if nl_count:
            line_no += nl_count
            line_start = rfind_nl(b"\n", prev_pos, start) + 1
        prev_pos = start
        if is_ascii:
            col = start - line_start + 1
        else:
            seg = data[line_start:start]
            col = (len(seg) if seg.isascii() else len(seg.decode("utf-8", errors="replace"))) + 1
        out_append(Occurrence(start, end, line_no, col, role))
    return out


# ---------------------------------------------------------------------------
# Types and struct members
# ---------------------------------------------------------------------------


def type_token(type_node: Any, src: ParsedSource, anon_key: Callable[[Any], str]) -> str | None:
    """Canonical token for a declaration's type specifier.

    ``tag:NAME`` for a struct/union/enum tag, ``typedef:NAME`` for a typedef
    name, the anonymous record's key for ``struct { ... }``, else ``None``.
    """
    if type_node is None:
        return None
    if type_node.type in _TAG_PARENTS:
        tag = type_node.child_by_field_name("name")
        if tag is not None:
            return f"tag:{src.node_text(tag)}"
        return anon_key(type_node) if type_node.type in _RECORD_SPECIFIERS else None
    if type_node.type == "type_identifier":
        return f"typedef:{src.node_text(type_node)}"
    return None


@dataclass(slots=True)
class TypeIndex:
    """Struct/union definitions and typedefs of a project, for member resolution."""

    #: Record key -> member name -> member type token.
    members: dict[str, dict[str, str | None]] = field(default_factory=dict)
    #: Typedef name -> token of its underlying type (first definition seen).
    typedefs: dict[str, str | None] = field(default_factory=dict)
    #: (path, typedef name) -> token, for files that define their own copy.
    local_typedefs: dict[tuple[str, str], str | None] = field(default_factory=dict)
    #: Tags and typedef names that name a type anywhere.
    type_names: set[str] = field(default_factory=set)
    #: Typedef names (ordinary namespace).
    typedef_names: set[str] = field(default_factory=set)
    #: Record key -> (path, line) of each definition.
    sites: dict[str, list[tuple[str, int]]] = field(default_factory=dict)

    def resolve(self, token: str | None, path: str | None = None) -> str | None:
        """Record key a token names, following typedef chains.

        A typedef defined in *path* itself wins over another file's
        definition of the same name.
        """
        seen: set[str] = set()
        while token is not None and token.startswith("typedef:"):
            alias = token.split(":", 1)[1]
            if alias in seen:
                return None
            seen.add(alias)
            if path is not None and (path, alias) in self.local_typedefs:
                token = self.local_typedefs[path, alias]
            elif alias in self.typedefs:
                token = self.typedefs[alias]
            else:
                return None
        return token

    def keys_named(self, name: str) -> set[str]:
        """Record keys *name* denotes, as a tag or as a typedef name."""
        keys = set()
        if f"tag:{name}" in self.members:
            keys.add(f"tag:{name}")
        resolved = self.resolve(f"typedef:{name}")
        if resolved is not None and resolved in self.members:
            keys.add(resolved)
        return keys

    def add_source(self, path: str, src: ParsedSource) -> None:
        """Index tag, typedef, and record-member names from one parsed source."""

        def anon_key(node: Any) -> str:
            return f"anon:{path}:{node.start_byte}"

        for node in _walk(src.tree.root_node):
            if node.type in _TAG_PARENTS:
                tag = node.child_by_field_name("name")
                if tag is not None:
                    self.type_names.add(src.node_text(tag))
            if node.type in _RECORD_SPECIFIERS and node.child_by_field_name("body") is not None:
                key = type_token(node, src, anon_key)
                if key is None:
                    continue
                members = self.members.setdefault(key, {})
                self.sites.setdefault(key, []).append((path, src.line_col(node.start_byte)[0]))
                body = node.child_by_field_name("body")
                for decl in body.named_children:
                    if decl.type != "field_declaration":
                        continue
                    token = type_token(decl.child_by_field_name("type"), src, anon_key)
                    for declarator in decl.children_by_field_name("declarator"):
                        member = declarator_name(declarator, src)
                        if member:
                            members[member] = token
            elif node.type == "type_definition":
                token = type_token(node.child_by_field_name("type"), src, anon_key)
                for declarator in node.children_by_field_name("declarator"):
                    alias = declarator_name(declarator, src)
                    if alias:
                        self.typedefs.setdefault(alias, token)
                        self.local_typedefs.setdefault((path, alias), token)
                        self.type_names.add(alias)
                        self.typedef_names.add(alias)


#: Global lookup: the record key a file-scope name's declarations agree on, or None.
GlobalLookup = Callable[[str], str | None]


def _declaration_tokens(
    scope: Any,
    name: str,
    src: ParsedSource,
    anon_key: Callable[[Any], str],
    *,
    before: int | None = None,
    file_scope: bool = False,
    path: str = "",
) -> list[tuple[int, str | None]]:
    """``(offset, type token)`` of each declaration of *name* under *scope*."""
    cache_key = (scope.id, path, name, before, file_scope)
    cached = src._decl_cache.get(cache_key)
    if cached is not None:
        return cached
    found: list[tuple[int, str | None]] = []
    name_bytes = name.encode("utf-8", errors="surrogateescape")
    if name_bytes not in src.data[scope.start_byte : scope.end_byte]:
        src._decl_cache[cache_key] = found
        return found
    stack = [scope]
    while stack:
        node = stack.pop()
        if before is not None and node.start_byte > before:
            continue
        ntype = node.type
        if ntype in ("declaration", "parameter_declaration"):
            if not file_scope or _at_file_scope(node):
                for declarator in node.children_by_field_name("declarator"):
                    if declarator_name(declarator, src) == name:
                        found.append(
                            (
                                node.start_byte,
                                type_token(node.child_by_field_name("type"), src, anon_key),
                            )
                        )
            if file_scope:
                continue
        elif file_scope and ntype in _NON_FILE_SCOPE_CONTAINERS:
            continue
        if node.named_child_count:
            stack.extend(reversed(node.named_children))
    src._decl_cache[cache_key] = found
    return found


def _identifier_record(
    ident: Any, path: str, src: ParsedSource, index: TypeIndex, lookup: GlobalLookup
) -> str | None:
    """Record key of a named variable: function scope, file scope, then project scope.

    A function body the grammar misparsed (MSVC syntax) can sit outside its
    ``function_definition``; then every declaration of the name in the file
    is consulted, and it resolves only when they all agree.
    """

    def anon_key(n: Any) -> str:
        return f"anon:{path}:{n.start_byte}"

    name = src.node_text(ident)
    function = next((a for a in _ancestors(ident) if a.type == "function_definition"), None)
    if function is not None:
        local = _declaration_tokens(
            function, name, src, anon_key, before=ident.start_byte, path=path
        )
        if local:
            return index.resolve(max(local, key=lambda item: item[0])[1], path)
    root = src.tree.root_node
    file_level = _declaration_tokens(root, name, src, anon_key, file_scope=True, path=path)
    if file_level:
        return index.resolve(max(file_level, key=lambda item: item[0])[1], path)
    anywhere = {
        index.resolve(token, path)
        for _off, token in _declaration_tokens(root, name, src, anon_key, path=path)
    }
    if len(anywhere) == 1:
        return next(iter(anywhere))
    if anywhere:
        return None
    return lookup(name)


def expression_record(
    node: Any,
    path: str,
    src: ParsedSource,
    index: TypeIndex,
    lookup: GlobalLookup,
) -> str | None:
    """Record key of the struct/union an expression evaluates to (or points to)."""

    def step(node: Any) -> Generator[Any, str | None, str | None]:

        def anon_key(n: Any) -> str:
            return f"anon:{path}:{n.start_byte}"

        if node is None:
            return None
        kind = node.type
        if kind == "parenthesized_expression":
            inner = next((c for c in node.named_children if c.type != "comment"), None)
            return (yield inner)
        if kind == "cast_expression":
            descriptor = node.child_by_field_name("type")
            if descriptor is None:
                return None
            return index.resolve(
                type_token(descriptor.child_by_field_name("type"), src, anon_key), path
            )
        if kind in ("subscript_expression", "pointer_expression"):
            return (yield node.child_by_field_name("argument"))
        if kind == "field_expression":
            owner = yield node.child_by_field_name("argument")
            member = node.child_by_field_name("field")
            if owner is None or member is None or owner not in index.members:
                return None
            return index.resolve(index.members[owner].get(src.node_text(member)), path)
        if kind == "call_expression":
            callee = node.child_by_field_name("function")
            if callee is None or callee.type != "identifier":
                return None
            return lookup(src.node_text(callee))
        if kind == "identifier":
            return _identifier_record(node, path, src, index, lookup)
        return None

    return walk_tree(node, step)


@dataclass(frozen=True, slots=True)
class MemberSite:
    """A member occurrence and its resolution against the renamed record."""

    occurrence: Occurrence
    #: ``"rename"`` (the record), ``"other"`` (another record) or ``"unresolved"``.
    verdict: str
    context: str


def member_sites(
    src: ParsedSource,
    path: str,
    member: str,
    targets: set[str],
    index: TypeIndex,
    lookup: GlobalLookup,
    *,
    unique: bool,
) -> list[MemberSite]:
    """Every member occurrence of *member*, resolved against record keys *targets*.

    *unique* means no other record declares *member*: every member access is
    then the renamed one and needs no resolution.
    """

    def anon_key(n: Any) -> str:
        return f"anon:{path}:{n.start_byte}"

    def verdict_for(key: str | None) -> str:
        if key in targets:
            return "rename"
        if unique:
            return "rename"
        return "other" if key is not None else "unresolved"

    sites: list[MemberSite] = []
    for occ in occurrences(src, member):
        if occ.role == ROLE_MACRO_MEMBER:
            # ``g_root.count`` in a macro body: the base is a file-scope name.
            base = _NAMED_MEMBER_ACCESS_RE.search(src.data[max(0, occ.start - 128) : occ.start])
            key = lookup(base.group(1).decode("utf-8", "replace")) if base else None
            sites.append(MemberSite(occ, verdict_for(key), "macro"))
            continue
        if occ.role != ROLE_MEMBER:
            continue
        node = src.tree.root_node.descendant_for_byte_range(occ.start, occ.end)
        context = node.parent.type if node.parent is not None else ""
        owner = node.parent
        while owner is not None and owner.type in _DECLARATOR_WRAPPERS:
            owner = owner.parent
        if owner is not None and owner.type == "field_declaration":
            record = owner.parent.parent if owner.parent is not None else None
            key = (
                type_token(record, src, anon_key)
                if record is not None and record.type in _RECORD_SPECIFIERS
                else None
            )
            # A declaration is never resolved by uniqueness: it IS the record.
            sites.append(MemberSite(occ, "rename" if key in targets else "other", "declaration"))
            continue
        if context == "field_expression":
            key = expression_record(
                node.parent.child_by_field_name("argument"), path, src, index, lookup
            )
            sites.append(MemberSite(occ, verdict_for(key), context))
            continue
        if context == "offsetof_expression":
            descriptor = node.parent.child_by_field_name("type")
            key = (
                index.resolve(
                    type_token(descriptor.child_by_field_name("type"), src, anon_key), path
                )
                if descriptor is not None
                else None
            )
            sites.append(MemberSite(occ, verdict_for(key), context))
            continue
        if context == "field_designator":
            sites.append(
                MemberSite(occ, verdict_for(_designated_record(node, path, src, index)), context)
            )
            continue
        sites.append(MemberSite(occ, "rename" if unique else "unresolved", context))
    return sites


def _designated_record(node: Any, path: str, src: ParsedSource, index: TypeIndex) -> str | None:
    """Record a ``.member =`` designator initializes, for a direct declaration."""

    def anon_key(n: Any) -> str:
        return f"anon:{path}:{n.start_byte}"

    depth = 0
    current = node
    while current is not None and current.type != "init_declarator":
        if current.type == "initializer_list":
            depth += 1
        current = current.parent
    if current is None or current.parent is None or current.parent.type != "declaration":
        return None
    is_array = current.child_by_field_name("declarator") is not None and (
        current.child_by_field_name("declarator").type == "array_declarator"
    )
    if depth != (2 if is_array else 1):
        return None
    return index.resolve(
        type_token(current.parent.child_by_field_name("type"), src, anon_key), path
    )


def file_scope_type(src: ParsedSource, path: str, name: str) -> list[str | None]:
    """Type tokens of every file-scope declaration or definition of *name*."""
    if not name or name.encode("utf-8", errors="surrogateescape") not in src.data:
        return []

    def anon_key(n: Any) -> str:
        return f"anon:{path}:{n.start_byte}"

    tokens: list[str | None] = []
    stack = [src.tree.root_node]
    while stack:
        node = stack.pop()
        ntype = node.type
        if ntype == "function_definition":
            if declarator_name(node.child_by_field_name("declarator"), src) == name:
                tokens.append(type_token(node.child_by_field_name("type"), src, anon_key))
            continue
        if ntype == "declaration":
            if _at_file_scope(node):
                for declarator in node.children_by_field_name("declarator"):
                    if declarator_name(declarator, src) == name:
                        tokens.append(type_token(node.child_by_field_name("type"), src, anon_key))
            continue
        if ntype in _NON_FILE_SCOPE_CONTAINERS:
            continue
        if node.named_child_count:
            stack.extend(reversed(node.named_children))
    return tokens


class IdentifierRenameRefused(RebrewError, ValueError):
    """An identifier rename does not apply to the source; the message says why."""


def rename_identifier(src: ParsedSource, old_name: str, new_name: str) -> tuple[str, list[int]]:
    """Rename every ordinary occurrence of *old_name* in one C text.

    Identifiers, type names and macro-body code (:data:`ORDINARY_ROLES`) are
    rewritten; comments, literals, members, labels and tags stay. Refused when
    *old_name* has no such occurrence, or when *new_name* already names
    something ordinary or a macro. Returns the new text and the UTF-8 byte
    offsets in *src* where *old_name* was replaced, ascending.
    """
    spans = [(o.start, o.end) for o in occurrences(src, old_name) if o.role in ORDINARY_ROLES]
    if not spans:
        raise IdentifierRenameRefused("old name is not an identifier in the source")
    if any(o.role in ORDINARY_ROLES | {ROLE_MACRO_NAME} for o in occurrences(src, new_name)):
        raise IdentifierRenameRefused("new name is already used in the source")
    if _captured_by_macro_parameter(src, spans, new_name):
        raise IdentifierRenameRefused(
            "new name is a macro parameter whose macro body uses the old name"
        )
    return rewrite(src, spans, new_name), [start for start, _end in spans]


def _captured_by_macro_parameter(
    src: ParsedSource, spans: list[tuple[int, int]], new_name: str
) -> bool:
    """Whether a span lies in the body of a function-like macro with a parameter *new_name*.

    The renamed use would then read the parameter, changing every expansion.
    """
    if (
        not spans
        or b"define" not in src.data
        or new_name.encode("utf-8", errors="surrogateescape") not in src.data
    ):
        return False
    pending = [src.tree.root_node]
    while pending:
        node = pending.pop()
        if node.type != "preproc_function_def":
            if node.named_child_count:
                pending.extend(node.named_children)
            continue
        params, body = node.child_by_field_name("parameters"), node.child_by_field_name("value")
        if (
            params is not None
            and body is not None
            and any(
                child.type == "identifier" and src.node_text(child) == new_name
                for child in params.named_children
            )
            and any(body.start_byte <= start < body.end_byte for start, _end in spans)
        ):
            return True
    return False


def rename_function_source(source: str, new_name: str) -> str:
    """Rename one complete function and its references without capturing a name.

    Comments/literals and other namespaces stay intact. Refuse shadowing or a
    destination already used by the source, including an implicit external call.
    """
    from rebrew.c_syntax.parser import extract_function_name_and_proto, function_source_error

    reason = function_source_error(source, allow_declarations=True)
    if reason is not None:
        raise ValueError(reason)
    signature = extract_function_name_and_proto(source)
    assert signature is not None
    old_name = signature[0]
    if old_name == new_name:
        return source
    parsed = ParsedSource.parse(source)
    if non_external_function_declarations(parsed, old_name) or any(
        occurrence.role in ORDINARY_ROLES for occurrence in occurrences(parsed, new_name)
    ):
        raise ValueError("renaming the function would capture an existing name")
    spans = [(o.start, o.end) for o in occurrences(parsed, old_name) if o.role == ROLE_IDENT]
    result = rewrite(parsed, spans, new_name)
    reason = function_source_error(result, expect_name=new_name, allow_declarations=True)
    if reason is not None:
        raise ValueError(reason)
    return result
