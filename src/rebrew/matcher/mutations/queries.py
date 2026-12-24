"""queries.py — the shared tree-sitter query library for GA mutations.

The lazily compiled queries the mutation operators run against the seed's C
AST.  ``LazyQuery`` defers compilation so a run that never mutates does not pay
for the tree-sitter queries at import.
"""

from __future__ import annotations

import re
import threading
lazy from typing import Any

lazy import tree_sitter as ts

from rebrew.matcher.ast_engine import C_LANGUAGE

_PRED_EQ_RE = re.compile(r'\(#eq\?\s+@\w+\s+"([^"\\]+)"\)')
_PRED_MATCH_ALT_RE = re.compile(r'\(#match\?\s+@\w+\s+"\^\(([A-Za-z0-9_| ]+)\)\$"\)')
_NODE_HEAD_RE = re.compile(r"\(([a-z_]+)\b")
_NODE_REQUIRED_TOKENS: dict[str, bytes] = {
    "for_statement": b"for",
    "while_statement": b"while",
    "do_statement": b"do",
    "switch_statement": b"switch",
    "case_statement": b":",
    "goto_statement": b"goto",
    "return_statement": b"return",
    "if_statement": b"if",
    "else_clause": b"else",
    "conditional_expression": b"?",
    "sizeof_expression": b"sizeof",
    "subscript_expression": b"[",
    "labeled_statement": b":",
    "break_statement": b"break",
    "continue_statement": b"continue",
    "pointer_declarator": b"*",
    "ms_call_modifier": b"__",
    "assignment_expression": b"=",
    "init_declarator": b"=",
    "call_expression": b"(",
    "cast_expression": b"(",
}


def _matching_paren_is_optional(s: str, open_idx: int) -> bool:
    """True when the ``(...)`` starting at *open_idx* is suffixed with ``?`` or ``*``."""
    depth = 0
    in_str = False
    esc = False
    n = len(s)
    j = open_idx
    while j < n:
        c = s[j]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1 < n and s[j + 1] in "?*"
        j += 1
    return True


def _split_top_level_branches(inner: str) -> list[str]:
    """Split a top-level ``[ (a ...) (b ...) ]`` body into balanced parenthesized branches."""
    branches: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == ";":
            while i < n and inner[i] != "\n":
                i += 1
            continue
        if ch != "(":
            i += 1
            continue
        start = i
        depth = 0
        in_str = False
        esc = False
        while i < n:
            c = inner[i]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
        branches.append(inner[start:i])
    return branches


def _extract_required_tokens(source: str) -> tuple[bytes, ...]:
    """Extract literal byte tokens guaranteed to appear in any C source matching *source*."""
    s = source.strip()
    if s.startswith("[") and s.endswith("]"):
        branches = _split_top_level_branches(s[1:-1])
        if not branches:
            return ()
        common: set[bytes] | None = None
        for branch in branches:
            btoks = set(_extract_required_tokens(branch))
            common = btoks if common is None else common & btoks
            if not common:
                return ()
        if not common:
            return ()
        return tuple(sorted(common, key=lambda x: (-len(x), x)))
    if not s.startswith("("):
        return ()
    pdepth = 0
    bdepth = 0
    opt_depth = -1
    in_pred_depth = -1
    top_patterns = 0
    tokens: list[bytes] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == ";":
            while i < n and s[i] != "\n":
                i += 1
            continue
        if ch == '"':
            j = i + 1
            buf: list[str] = []
            while j < n:
                c = s[j]
                if c == "\\" and j + 1 < n:
                    buf.append(s[j + 1])
                    j += 2
                    continue
                if c == '"':
                    break
                buf.append(c)
                j += 1
            tok = "".join(buf)
            k = j + 1
            optional = k < n and s[k] in "?*"
            if bdepth == 0 and opt_depth < 0 and in_pred_depth < 0 and not optional and tok:
                raw = tok.encode("ascii", errors="ignore")
                if raw:
                    tokens.append(raw)
            i = j + 1
            continue
        if ch == "(":
            if pdepth == 0 and bdepth == 0:
                top_patterns += 1
                if top_patterns > 1:
                    return ()
            pdepth += 1
            if opt_depth < 0 and _matching_paren_is_optional(s, i):
                opt_depth = pdepth
            elif i + 1 < n and s[i + 1] == "#":
                in_pred_depth = pdepth
                if bdepth == 0 and opt_depth < 0:
                    m = _PRED_EQ_RE.match(s, i)
                    if m is not None:
                        raw = m.group(1).encode("ascii", errors="ignore")
                        if raw:
                            tokens.append(raw)
            elif bdepth == 0 and opt_depth < 0 and in_pred_depth < 0:
                m = _NODE_HEAD_RE.match(s, i)
                if m is not None:
                    req = _NODE_REQUIRED_TOKENS.get(m.group(1))
                    if req is not None:
                        tokens.append(req)
            i += 1
            continue
        if ch == ")":
            if pdepth == in_pred_depth:
                in_pred_depth = -1
            if pdepth == opt_depth:
                opt_depth = -1
            pdepth -= 1
            i += 1
            continue
        if ch == "[":
            bdepth += 1
        elif ch == "]":
            bdepth -= 1
        i += 1
    if not tokens:
        return ()
    return tuple(sorted(set(tokens), key=lambda x: (-len(x), x)))


def _extract_any_of_groups(source: str) -> tuple[tuple[bytes, ...], ...]:
    """Extract required disjunction groups (each group requires at least one token in source).

    Recognizes non-optional literal alternations like ``["==" "!="]`` and
    anchored literal ``(#match? @cap "^(BYTE|WORD|char)$")`` predicates inside
    single-pattern queries.
    """
    s = source.strip()
    if not s.startswith("("):
        return ()
    pdepth = 0
    bdepth = 0
    opt_depth = -1
    in_pred_depth = -1
    top_patterns = 0
    groups: list[tuple[bytes, ...]] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == ";":
            while i < n and s[i] != "\n":
                i += 1
            continue
        if ch == '"':
            i += 1
            while i < n:
                if s[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if s[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            if pdepth == 0 and bdepth == 0:
                top_patterns += 1
                if top_patterns > 1:
                    return ()
            pdepth += 1
            if opt_depth < 0 and _matching_paren_is_optional(s, i):
                opt_depth = pdepth
            elif i + 1 < n and s[i + 1] == "#":
                in_pred_depth = pdepth
                if bdepth == 0 and opt_depth < 0:
                    m = _PRED_MATCH_ALT_RE.match(s, i)
                    if m is not None:
                        alts = tuple(
                            sorted(
                                {
                                    part.strip().encode("ascii")
                                    for part in m.group(1).split("|")
                                    if part.strip()
                                }
                            )
                        )
                        if alts:
                            groups.append(alts)
            i += 1
            continue
        if ch == ")":
            if pdepth == in_pred_depth:
                in_pred_depth = -1
            if pdepth == opt_depth:
                opt_depth = -1
            pdepth -= 1
            i += 1
            continue
        if ch == "[":
            if bdepth == 0 and opt_depth < 0 and in_pred_depth < 0:
                # Try parsing a pure string-literal alternation: ``["a" "b" ...]``.
                j = i + 1
                lits: list[bytes] = []
                only_lits = True
                while j < n and s[j] != "]":
                    c = s[j]
                    if c in " \t\r\n":
                        j += 1
                        continue
                    if c != '"':
                        only_lits = False
                        break
                    k = j + 1
                    buf: list[str] = []
                    while k < n:
                        sc = s[k]
                        if sc == "\\" and k + 1 < n:
                            buf.append(s[k + 1])
                            k += 2
                            continue
                        if sc == '"':
                            break
                        buf.append(sc)
                        k += 1
                    tok = "".join(buf).encode("ascii", errors="ignore")
                    if not tok:
                        only_lits = False
                        break
                    lits.append(tok)
                    j = k + 1
                if only_lits and lits and j < n and s[j] == "]":
                    optional = j + 1 < n and s[j + 1] in "?*"
                    if not optional:
                        groups.append(tuple(sorted(set(lits), key=lambda x: (len(x), x))))
                    i = j + 1
                    continue
            bdepth += 1
        elif ch == "]":
            bdepth -= 1
        i += 1
    return tuple(groups)


_COMPILED_QUERIES: dict[tuple[ts.Language, str], Any] = {}
_COMPILED_QUERIES_LOCK = threading.Lock()


class LazyQuery:
    """Defer tree-sitter query compilation until first use.

    This GA-only module defines 84 queries; compiling them at import cost
    ~50ms of EVERY CLI invocation (status/todo/cfg/--help never use them).

    Module-level instances are shared across ``match batch -j N`` stub
    workers; every read and the first-use compile take :attr:`_lock` so two
    threads cannot both observe ``_query is None`` and race the assignment
    (tree-sitter's ``Query`` constructor can release the GIL), and so a
    free-threaded reader cannot observe the published reference before the
    query body is visible (same shape as :func:`rebrew.utils.numpy_module`).
    """

    __slots__ = ("_any_of", "_lang", "_lock", "_query", "_required", "_source")

    def __init__(self, lang: ts.Language, source: str) -> None:
        self._lang = lang
        self._source = source
        self._query: ts.Query | None = None
        self._required: tuple[bytes, ...] = _extract_required_tokens(source)
        self._any_of: tuple[tuple[bytes, ...], ...] = _extract_any_of_groups(source)
        self._lock = threading.Lock()

    def may_match(self, source: bytes) -> bool:
        """Fast byte prefilter; False guarantees this query cannot match *source*."""
        req = self._required
        if req:
            if len(req) == 1:
                if req[0] not in source:
                    return False
            else:
                for tok in req:
                    if tok not in source:
                        return False
        any_of = self._any_of
        if any_of:
            for group in any_of:
                for tok in group:
                    if tok in source:
                        break
                else:
                    return False
        return True

    def get(self) -> Any:
        """Return the compiled query, compiling on first use.

        Typed ``Any`` because the tree-sitter type stubs do not declare
        ``captures``/``matches`` on ``Query`` even though
        they exist at runtime.

        The unlocked ``if self._query is not None: return`` warm path is
        intentionally absent: under free-threading that load can observe the
        reference before the ``Query`` body is visible. The lock release that
        publishes is the barrier every waiter needs; after the first compile
        the critical section is one load.
        """
        with self._lock:
            query = self._query
            if query is None:
                key = (self._lang, self._source)
                with _COMPILED_QUERIES_LOCK:
                    query = _COMPILED_QUERIES.get(key)
                    if query is None:
                        query = ts.Query(self._lang, self._source)
                        _COMPILED_QUERIES[key] = query
                self._query = query
            return query


def _q(source: str) -> LazyQuery:
    return LazyQuery(C_LANGUAGE, source)


QUERY_EQ_ZERO = _q(
    '(binary_expression left: (identifier) @left ["==" "!="] @op right: (number_literal) @right (#eq? @right "0")) @expr'
)
QUERY_FLIP_LT_GE = _q(
    '(binary_expression left: (identifier) @left "<" right: (identifier) @right) @expr'
)
QUERY_IDENTIFIER = _q("(identifier) @expr")
QUERY_SWAP_EQ = _q(
    '(binary_expression left: (identifier) @left "==" right: (identifier) @right) @expr'
)
QUERY_SWAP_NE = _q(
    '(binary_expression left: (identifier) @left "!=" right: (identifier) @right) @expr'
)
QUERY_REASSOCIATE = _q(
    '(binary_expression left: (parenthesized_expression (binary_expression left: (_) @a "+" right: (_) @b)) "+" right: (_) @c) @expr'
)
QUERY_SWAP_OR = _q('(binary_expression left: (_) @left "||" right: (_) @right) @expr')
QUERY_SWAP_AND = _q('(binary_expression left: (_) @left "&&" right: (_) @right) @expr')
QUERY_DOUBLE_NOT = _q(
    '(unary_expression operator: "!" argument: (unary_expression operator: "!" argument: (identifier) @ident)) @expr'
)
QUERY_GOTO_RET_FALSE = _q(
    '(goto_statement (statement_identifier) @lbl (#eq? @lbl "ret_false")) @expr'
)
QUERY_IF_ELSE = _q(
    "(if_statement condition: (parenthesized_expression) @cond consequence: (_) @cons alternative: (else_clause (_) @alt)) @expr"
)
QUERY_RHS_IDENT = _q(
    "[ (assignment_expression right: (identifier) @expr) (init_declarator value: (identifier) @expr) (return_statement (identifier) @expr) (argument_list (identifier) @expr) ]"
)
QUERY_REMOVE_CAST = _q(
    '(cast_expression type: (type_descriptor) @type value: (_) @val (#match? @type "^(DWORD|int|BOOL|unsigned int)$")) @expr'
)
QUERY_DECLARATION = _q("(declaration) @expr")
# Anchor the complete zero literal so a nonzero value such as 0x100 cannot match.
_RE_C_ZERO_LITERAL = r"^0[xX]?0*[uUlL]*$"
QUERY_IF_FALSE_BITAND = LazyQuery(
    C_LANGUAGE,
    f"""
    [
      (if_statement
          condition: (parenthesized_expression (unary_expression operator: "!" argument: (_) @cond))
          consequence: (expression_statement (assignment_expression left: (identifier) @var right: (number_literal) @false_val (#match? @false_val "{_RE_C_ZERO_LITERAL}")))) @expr

      (if_statement
          condition: (parenthesized_expression (unary_expression operator: "!" argument: (_) @cond))
          consequence: (compound_statement (expression_statement (assignment_expression left: (identifier) @var right: (number_literal) @false_val (#match? @false_val "{_RE_C_ZERO_LITERAL}"))))) @expr
    ]
""",
)
QUERY_ELSE_IF = _q(
    "(if_statement condition: (parenthesized_expression) @cond1 consequence: (_) @cons1 alternative: (else_clause (if_statement condition: (parenthesized_expression) @cond2 consequence: (_) @cons2 alternative: (else_clause (_) @tail)? ) ) ) @expr"
)
QUERY_BITAND = _q(
    '(expression_statement (assignment_expression left: (identifier) @var operator: "&=" right: (_) @expr) ) @stmt'
)
QUERY_CALL_ASSIGN = _q(
    "(expression_statement (assignment_expression left: (identifier) @var right: (call_expression) @call) ) @expr"
)
QUERY_TEMP_VAR = _q(
    "(compound_statement (expression_statement (assignment_expression left: (identifier) @tmp right: (_) @stmt)) @stmt1 . (expression_statement (assignment_expression left: (identifier) @var right: (identifier) @tmp2 (#eq? @tmp @tmp2))) @stmt2 )"
)
QUERY_ADJACENT_DECL = _q("(compound_statement (declaration) @d1 . (declaration) @d2 )")
QUERY_SPLIT_DECL = _q(
    "(declaration type: (_) @type declarator: (init_declarator declarator: (identifier) @var value: (_) @expr ) ) @stmt"
)
QUERY_MERGE_DECL = _q(
    "(compound_statement (declaration type: (_) @type declarator: (identifier) @decl) @d1 . (expression_statement (assignment_expression left: (identifier) @var right: (_) @init_expr (#eq? @decl @var))) @d2 )"
)
QUERY_WHILE = _q(
    "(while_statement condition: (parenthesized_expression) @cond body: (compound_statement) @body ) @stmt"
)
QUERY_DO_WHILE = _q(
    "(do_statement body: (compound_statement) @body condition: (parenthesized_expression) @cond ) @stmt"
)
QUERY_EARLY_RETURN = _q(
    '(if_statement condition: (parenthesized_expression (unary_expression operator: "!" argument: (_) @expr)) consequence: [ (return_statement (number_literal) @ret_val (#match? @ret_val "^0$")) (compound_statement (return_statement (number_literal) @ret_val (#match? @ret_val "^0$"))) ] ) @stmt'
)
QUERY_ACCUM = _q(
    '(expression_statement (assignment_expression left: (identifier) @var operator: "&=" right: (_) @expr (#match? @var "^(ret|retcode|result)$")) ) @stmt'
)
QUERY_INT_PARAM = _q(
    '(parameter_declaration type: (primitive_type) @type declarator: (identifier) @var (#eq? @type "int")) @expr'
)
QUERY_CONST_ADD_FOLD = _q(
    '(compound_statement (expression_statement (assignment_expression left: (identifier) @v1 operator: "=" right: (binary_expression left: (identifier) @v2 operator: "+" right: (number_literal) @n1 (#eq? @v1 @v2)))) @stmt1 . (expression_statement (assignment_expression left: (identifier) @v3 operator: "=" right: (binary_expression left: (identifier) @v4 operator: "+" right: (number_literal) @n2 (#eq? @v3 @v4) (#eq? @v1 @v3)))) @stmt2 )'
)
QUERY_NUMBER_LITERAL = _q("(number_literal) @lit")
#: Pointer-cast dereference (``*(T*)p``), the per-access qualifier site. MSVC6
#: keys memory-operand folding and store ordering off the access qualifier, so
#: a cast-qualified lvalue is a lever separate from `mut_toggle_volatile`'s
#: declaration-level ``volatile``.
QUERY_VOLATILE_ACCESS = _q(
    "(pointer_expression argument: (cast_expression (type_descriptor) @ty)) @expr"
)
QUERY_CONST_ADD_UNFOLD = _q(
    '(expression_statement (assignment_expression left: (identifier) @v1 operator: "=" right: (binary_expression left: (identifier) @v2 operator: "+" right: (number_literal) @n (#eq? @v1 @v2))) ) @stmt'
)
QUERY_ARRAY_INDEX = _q("(subscript_expression argument: (_) @arr index: (_) @idx) @expr")
QUERY_PTR_ARROW = _q(
    '(field_expression argument: (_) @ptr "->" field: (field_identifier) @field) @expr'
)
QUERY_RETURN_TYPE = _q("(function_definition type: (primitive_type) @expr declarator: (_))")
QUERY_PTR_PARAM = _q(
    "(parameter_declaration type: (primitive_type) @type declarator: (pointer_declarator declarator: (identifier) @var)) @stmt"
)
QUERY_NESTED_IF_P3 = _q(
    "(if_statement condition: (parenthesized_expression) @cond1 consequence: (compound_statement (if_statement condition: (parenthesized_expression) @cond2 consequence: (_) @body) @inner_if) @outer_body) @stmt"
)
QUERY_COMBINE_PTR_ARITH = _q(
    '(compound_statement (expression_statement (assignment_expression left: (identifier) @v1 right: (binary_expression left: (identifier) @v2 operator: "+" right: (number_literal) @n1))) @stmt1 (expression_statement (assignment_expression left: (identifier) @v3 right: (binary_expression left: (identifier) @v4 operator: "+" right: (number_literal) @n2))) @stmt2 (#eq? @v1 @v2) (#eq? @v2 @v3) (#eq? @v3 @v4) )'
)
QUERY_SPLIT_PTR_ARITH = _q(
    '(expression_statement (assignment_expression left: (identifier) @v1 right: (binary_expression left: (identifier) @v2 operator: "+" right: (number_literal) @n1))) @stmt (#eq? @v1 @v2)'
)
QUERY_PARAM_ORDER = _q(
    "(function_definition declarator: (function_declarator parameters: (parameter_list) @expr))"
)
QUERY_CALL_CONV = _q("(function_definition (ms_call_modifier) @expr)")
QUERY_NO_CALL_CONV = _q(
    "(function_definition type: (_) @expr declarator: (function_declarator declarator: (identifier)))"
)
# The type node is captured as ``@expr``, not ``@stmt``: ``apply_query_once``
# splices over ``stmt``/``expr``, and capturing the ``function_definition``
# replaced the whole body with `int __cdecl` (in
# ``mut_toggle_calling_convention``'s insertion branch).
QUERY_SIZED_CHAR_TYPE = _q(
    '(sized_type_specifier type: (primitive_type) @base (#eq? @base "char")) @expr'
)
QUERY_BARE_CHAR_TYPE = _q('(primitive_type) @expr (#eq? @expr "char")')
QUERY_CMP_BOUNDARY = _q(
    '(binary_expression left: (_) @left operator: [">" ">=" "<" "<="] @op right: (number_literal) @num) @expr'
)
# ``mut_return_to_goto`` rewrites to ``goto ret_false;`` with a ``return 0;``
# label tail, so only the exact zero literal matches (a non-zero ``0x…``
# would change the return value).
QUERY_RETURN_FALSE = LazyQuery(
    C_LANGUAGE,
    f"""
    (return_statement
        (number_literal) @val
        (#match? @val "{_RE_C_ZERO_LITERAL}")) @expr
""",
)
# ---------------------------------------------------------------------------
# Queries for structural and code-layout mutations
# ---------------------------------------------------------------------------
QUERY_FOR_LOOP = _q(
    "(for_statement initializer: (_)? @init condition: (_)? @cond update: (_)? @update body: (compound_statement) @body ) @stmt"
)
#: The anchors limit a block to one statement: the conversion replaces the whole ``if``.
QUERY_IF_ASSIGN_ELSE = _q(
    '(if_statement condition: (parenthesized_expression) @cond consequence: [ (expression_statement (assignment_expression left: (identifier) @var1 operator: "=" right: (_) @val1)) (compound_statement . (expression_statement (assignment_expression left: (identifier) @var1 operator: "=" right: (_) @val1)) .) ] alternative: (else_clause [ (expression_statement (assignment_expression left: (identifier) @var2 operator: "=" right: (_) @val2)) (compound_statement . (expression_statement (assignment_expression left: (identifier) @var2 operator: "=" right: (_) @val2)) .) ]) ) @expr'
)
QUERY_TERNARY = _q(
    "(expression_statement (assignment_expression left: (identifier) @var right: (conditional_expression condition: (_) @cond consequence: (_) @val_true alternative: (_) @val_false ) ) ) @expr"
)
QUERY_ADJACENT_EXPR_STMTS = _q(
    "(compound_statement (expression_statement) @s1 . (expression_statement) @s2 )"
)
QUERY_COMPOUND_ASSIGN = _q(
    '(expression_statement (assignment_expression left: (identifier) @var operator: ["+=" "-=" "*=" "|=" "&=" "^="] @op right: (_) @rhs ) ) @expr'
)
QUERY_EXPANDED_COMPOUND = _q(
    '(expression_statement (assignment_expression left: (identifier) @var operator: "=" right: (binary_expression left: (identifier) @var2 operator: ["+" "-" "*" "|" "&" "^"] @op right: (_) @rhs ) ) ) @expr'
)
QUERY_DEMORGAN_NOT_AND = _q(
    '(unary_expression operator: "!" argument: (parenthesized_expression (binary_expression left: (_) @a operator: "&&" right: (_) @b ) ) ) @expr'
)
QUERY_DEMORGAN_NOT_OR = _q(
    '(unary_expression operator: "!" argument: (parenthesized_expression (binary_expression left: (_) @a operator: "||" right: (_) @b ) ) ) @expr'
)
QUERY_POST_INCREMENT = _q('(update_expression argument: (identifier) @var operator: "++") @expr')
QUERY_POST_DECREMENT = _q('(update_expression argument: (identifier) @var operator: "--") @expr')
QUERY_ASSIGN_ZERO = _q(
    '(expression_statement (assignment_expression left: (identifier) @var operator: "=" right: (number_literal) @val (#eq? @val "0") ) ) @expr'
)
QUERY_XOR_SELF = _q(
    '(expression_statement (assignment_expression left: (identifier) @var operator: "^=" right: (identifier) @var2 (#eq? @var @var2) ) ) @expr'
)
QUERY_FOR_COUNT_UP = _q(
    '(for_statement initializer: (assignment_expression left: (identifier) @var right: (number_literal) @zero (#eq? @zero "0") ) condition: (binary_expression left: (identifier) @var2 operator: "<" right: (_) @limit (#eq? @var @var2) ) update: (update_expression argument: (identifier) @var3 operator: "++" (#eq? @var @var3) ) body: (compound_statement) @body ) @stmt'
)
QUERY_IF_BODY_RETURN = _q(
    "(if_statement condition: (parenthesized_expression) @cond consequence: (compound_statement) @if_body alternative: (else_clause (compound_statement) @else_body ) ) @expr"
)
QUERY_IF_STMT = _q("(if_statement) @if_stmt")
QUERY_BIN_COND_IF = _q(
    "(if_statement condition: (parenthesized_expression (binary_expression left: (_) @left right: (_) @right) @bin) consequence: (_) @body) @stmt"
)
QUERY_WHILE_LOOP = _q(
    "(while_statement condition: (parenthesized_expression) @cond body: (_) @body) @stmt"
)
QUERY_DEREF_PTR_ADD = _q(
    '(pointer_expression operator: "*" argument: (parenthesized_expression (binary_expression left: (_) @ptr operator: "+" right: (_) @idx) ) ) @expr'
)
QUERY_SUBSCRIPT_SCALED = _q(
    '(subscript_expression argument: (_) @arr index: (binary_expression left: (_) @idx_left operator: "*" right: (_) @idx_right) ) @expr'
)
QUERY_BYTE_TYPE_DECL = _q(
    '(declaration type: (primitive_type) @type declarator: (init_declarator declarator: (identifier) @var value: (_) @init ) (#match? @type "^(char|BYTE|unsigned char|signed char)$") ) @stmt'
)
QUERY_BYTE_CAST = _q(
    '(cast_expression type: (type_descriptor) @type value: (_) @val (#match? @type "^(WORD|BYTE|unsigned short|unsigned char)$") ) @expr'
)
QUERY_REGISTER_DECL = _q('(declaration (storage_class_specifier) @sc (#eq? @sc "register") ) @stmt')
#: Shared tree-sitter query: a function's entire body block.
QUERY_BODY = "(function_definition body: (compound_statement) @body)"
QUERY_INJECT_DUMMY_VAR = LazyQuery(C_LANGUAGE, QUERY_BODY)
QUERY_INJECT_DUMMY_ARRAY = LazyQuery(C_LANGUAGE, QUERY_BODY)
QUERY_SCOPE_VARIABLE = _q(
    "(function_definition body: (compound_statement (declaration type: (_) @type declarator: (_) @decl) @d1 . (expression_statement) @next_stmt ))"
)
QUERY_ADD_VOLATILE_INTERMEDIATE = _q(
    '(expression_statement (assignment_expression left: (identifier) @var operator: "=" right: (binary_expression) @rhs ) ) @stmt'
)
QUERY_TERNARY_ARG_TO_IF_ELSE_CALL = _q(
    "(expression_statement (call_expression function: (_) @fn arguments: (argument_list (conditional_expression condition: (_) @cond consequence: (_) @val_true alternative: (_) @val_false) @ternary) ) @call ) @stmt"
)
QUERY_SINK_COMMON_TAIL = _q(
    "(compound_statement (if_statement condition: (parenthesized_expression) @cond consequence: (compound_statement) @if_body alternative: (else_clause (compound_statement) @else_body) ) @if_stmt . [ (expression_statement) (return_statement) ] @next_stmt )"
)
QUERY_LOCAL_DECL = _q("(declaration type: (_) @type declarator: (_) @decl) @stmt")
#: Statements only: inserting `if (0) {}` ahead of a *declaration* puts a
#: statement before the block's declarations, which C89 (and MSVC6) rejects.
QUERY_INSERT_NOOP_BLOCK = _q(
    "(compound_statement [(expression_statement) (return_statement)] @stmt)"
)
QUERY_INTRODUCE_LOCAL_ALIAS = _q(
    "(expression_statement (assignment_expression right: (identifier) @var)) @stmt"
)
QUERY_REORDER_DECLARATIONS = _q("(compound_statement (declaration) @d1 (declaration) @d2)")
QUERY_HOIST_RETURN = _q("(return_statement (_) @val) @stmt")
QUERY_NEGATE_CONDITION = _q("(if_statement condition: (parenthesized_expression) @cond) @stmt")
# --- Lever queries: C shapes a real 2002 MSVC6 build keys its codegen off ---
#: Every conditional, so the caller can keep the equal-arm ones.  Narrowed in
#: Python because "both arms are the same constant" is a text comparison.
QUERY_CONDITIONAL = _q("(conditional_expression) @cond")
#: A negated comparison, ``-(a != b)``: MSVC6 compiles it to the setne form
#: where the ternary spelling gets the fused ``sbb`` (7 bytes shorter).
QUERY_NEGATED_COMPARISON = _q(
    "(unary_expression argument: (parenthesized_expression (binary_expression) @cmp)) @un"
)
#: An initialized declaration, the shape a pointer walk into a local copy takes.
QUERY_INIT_DECLARATION = _q(
    "(declaration (init_declarator declarator: (_) @declarator value: (_) @init) @decl) @stmt"
)
#: A byte-typed local (with or without an initializer): the value a dead
#: parameter slot can home instead of spilling a fresh dword.
QUERY_BYTE_LOCAL_DECL = _q(
    "(declaration type: [(primitive_type) (sized_type_specifier)] @type declarator: [ (identifier) @name (init_declarator declarator: (identifier) @name value: (_) @init ) ] ) @stmt"
)
#: A call through a plain function name: the site whose caller-side prototype
#: view a function-pointer cast can change.
QUERY_PLAIN_CALL = _q(
    "(call_expression function: (identifier) @fn arguments: (argument_list) @args) @call"
)
