"""basic.py — the core mutation operators.

The general-purpose C mutation set: operator/operand swaps,
comparison rewrites, declaration and statement reordering, loop/branch
reshaping, and expression-level rewrites.
"""

from __future__ import annotations

import re
from functools import lru_cache
lazy import logging
lazy import random
lazy from collections.abc import Callable
lazy from typing import Any

lazy import tree_sitter as ts
lazy from rapidfuzz.distance import LCSseq

lazy from rebrew.matcher.ast_engine import decode_source, encode_source, parse_c_ast, replace_node
lazy from rebrew.matcher.mutations.queries import (
    QUERY_ACCUM,
    QUERY_ADJACENT_DECL,
    QUERY_ADJACENT_EXPR_STMTS,
    QUERY_ARRAY_INDEX,
    QUERY_BARE_CHAR_TYPE,
    QUERY_BITAND,
    QUERY_CALL_ASSIGN,
    QUERY_CALL_CONV,
    QUERY_CMP_BOUNDARY,
    QUERY_COMBINE_PTR_ARITH,
    QUERY_COMPOUND_ASSIGN,
    QUERY_CONST_ADD_FOLD,
    QUERY_CONST_ADD_UNFOLD,
    QUERY_DECLARATION,
    QUERY_DEMORGAN_NOT_AND,
    QUERY_DEMORGAN_NOT_OR,
    QUERY_DO_WHILE,
    QUERY_DOUBLE_NOT,
    QUERY_EARLY_RETURN,
    QUERY_ELSE_IF,
    QUERY_EQ_ZERO,
    QUERY_EXPANDED_COMPOUND,
    QUERY_FLIP_LT_GE,
    QUERY_FOR_COUNT_UP,
    QUERY_FOR_LOOP,
    QUERY_GOTO_RET_FALSE,
    QUERY_HOIST_RETURN,
    QUERY_IDENTIFIER,
    QUERY_IF_ASSIGN_ELSE,
    QUERY_IF_BODY_RETURN,
    QUERY_IF_ELSE,
    QUERY_IF_FALSE_BITAND,
    QUERY_INSERT_NOOP_BLOCK,
    QUERY_INT_PARAM,
    QUERY_INTRODUCE_LOCAL_ALIAS,
    QUERY_MERGE_DECL,
    QUERY_NEGATE_CONDITION,
    QUERY_NO_CALL_CONV,
    QUERY_NUMBER_LITERAL,
    QUERY_PARAM_ORDER,
    QUERY_POST_DECREMENT,
    QUERY_POST_INCREMENT,
    QUERY_PTR_ARROW,
    QUERY_PTR_PARAM,
    QUERY_REASSOCIATE,
    QUERY_REMOVE_CAST,
    QUERY_REORDER_DECLARATIONS,
    QUERY_RETURN_FALSE,
    QUERY_RETURN_TYPE,
    QUERY_RHS_IDENT,
    QUERY_SIZED_CHAR_TYPE,
    QUERY_SPLIT_DECL,
    QUERY_SPLIT_PTR_ARITH,
    QUERY_SWAP_AND,
    QUERY_SWAP_EQ,
    QUERY_SWAP_NE,
    QUERY_SWAP_OR,
    QUERY_TEMP_VAR,
    QUERY_TERNARY,
    QUERY_VOLATILE_ACCESS,
    QUERY_WHILE,
    QUERY_XOR_SELF,
    LazyQuery,
)
lazy from rebrew.matcher.mutations.runtime import (
    RE_FUNC_PRAGMA,
    RE_GUARD_CLAUSE,
    RE_RET_FALSE_LABEL,
    RE_RET_FALSE_LABEL_NL,
    RE_SINK_RETURN,
    apply_query_once,
    brace_block,
    cap_bytes,
    capture,
    commute_operands,
    decode_changed,
    find_function_body_insert_pos,
    first_caps,
    operand_bytes,
    pick_match,
    query_cursor,
    statement_region_start,
    toggle_zero_assignment,
)
lazy from rebrew.matcher.mutations.runtime import (
    hoist_and_replace as _hoist_and_replace,
)
lazy from rebrew.utils import parse_c_integer_literal, split_source_lines


def _query_mut(
    s: str, rng: random.Random, query: LazyQuery, repl: Callable[[bytes, dict[str, ts.Node]], bytes]
) -> str | None:
    """Encode *s*, apply *query* once via *repl*, and decode if changed."""
    b_source = encode_source(s)
    return decode_changed(apply_query_once(b_source, query, lambda c: repl(b_source, c), rng), s)


def mut_flip_eq_zero(s: str, rng: random.Random) -> str | None:
    """Rewrite x == 0 / x != 0 into boolean-not forms."""
    return _query_mut(
        s,
        rng,
        QUERY_EQ_ZERO,
        lambda b, c: (b"!" if cap_bytes(b, c, "op") == b"==" else b"!!") + cap_bytes(b, c, "left"),
    )


def mut_flip_lt_ge(s: str, rng: random.Random) -> str | None:
    """Rewrite ``a < b`` into the equivalent negated ``!(a >= b)`` form."""
    return _query_mut(
        s,
        rng,
        QUERY_FLIP_LT_GE,
        lambda b, c: b"!(" + cap_bytes(b, c, "left") + b" >= " + cap_bytes(b, c, "right") + b")",
    )


def mut_add_redundant_parens(s: str, rng: random.Random) -> str | None:
    """Wrap a random identifier in redundant parentheses.

    AST makes this safe vs wrapping keywords like 'return'.  The declared name
    of a function definition is skipped: wrapping it (`int (f)(int x) { ... }`)
    is legal C, but `quick_validate`'s cheap function-start gate rejects it, so
    the mutant could never reach the compiler.
    """
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)
    cursor = query_cursor(QUERY_IDENTIFIER)
    candidates: list[ts.Node] = []
    for _pattern_index, captures in cursor.matches(tree.root_node):
        node = capture(first_caps(captures), "expr")
        if node is None or node.parent is None:
            continue
        if node.parent.type == "function_declarator":
            continue
        candidates.append(node)
    if not candidates:
        return None
    node = rng.choice(candidates)
    return decode_source(
        replace_node(b_source, node, b"(" + b_source[node.start_byte : node.end_byte] + b")")
    )


def mut_swap_eq_operands(s: str, rng: random.Random) -> str | None:
    """Swap A == b to b == a."""
    return commute_operands(s, rng, QUERY_SWAP_EQ, b"==")


def mut_swap_ne_operands(s: str, rng: random.Random) -> str | None:
    """Swap A != b to b != a."""
    return commute_operands(s, rng, QUERY_SWAP_NE, b"!=")


def mut_reassociate_add(s: str, rng: random.Random) -> str | None:
    """Reassociate ``(a + b) + c`` into ``a + (b + c)``."""
    return _query_mut(
        s,
        rng,
        QUERY_REASSOCIATE,
        lambda b, c: (
            cap_bytes(b, c, "a")
            + b" + ("
            + cap_bytes(b, c, "b")
            + b" + "
            + cap_bytes(b, c, "c")
            + b")"
        ),
    )


def mut_swap_or_operands(s: str, rng: random.Random) -> str | None:
    """Swap A || b to b || a (changes short-circuit order, affects codegen)."""
    return commute_operands(s, rng, QUERY_SWAP_OR, b"||")


def mut_swap_and_operands(s: str, rng: random.Random) -> str | None:
    """Swap A && b to b && a."""
    return commute_operands(s, rng, QUERY_SWAP_AND, b"&&")


def mut_toggle_bool_not(s: str, rng: random.Random) -> str | None:
    """Remove one ``!!identifier`` sequence."""
    return _query_mut(s, rng, QUERY_DOUBLE_NOT, lambda b, c: cap_bytes(b, c, "ident"))


def mut_return_to_goto(s: str, rng: random.Random) -> str | None:
    """Replace 'return FALSE;' or 'return 0;' with 'goto ret_false;' and add label."""
    if "ret_false:" in s:
        return None  # already has the label

    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_RETURN_FALSE, rng)
    if caps is None:
        return None

    ret_node = caps["expr"]

    goto_pos = ret_node.start_byte
    result = b_source[:goto_pos] + b"goto ret_false;" + b_source[ret_node.end_byte :]

    # Anchor the label to a FALSE-returning statement AFTER the goto. A raw
    # regex can match inside literals/comments (missing label: compile error)
    # or before a later `return 1;` (wrong error-path value).
    label_pos = None
    tree2 = parse_c_ast(result)
    cursor2 = query_cursor(QUERY_RETURN_FALSE)
    for m2 in cursor2.matches(tree2.root_node):
        caps2 = first_caps(m2[1])
        node = caps2["expr"]
        if node.start_byte > goto_pos:
            label_pos = node.start_byte
            break

    if label_pos is not None:
        result = result[:label_pos] + b"ret_false:\n" + result[label_pos:]
    else:
        # Fallback: before the enclosing function's closing brace (labels are
        # function-scoped; a bare rfind("}") could hit a sibling function).
        fn = tree2.root_node.descendant_for_byte_range(goto_pos, goto_pos)
        while fn is not None and fn.type != "function_definition":
            fn = fn.parent
        if fn is None:
            return None
        body = fn.child_by_field_name("body")
        if body is None:
            return None
        brace_pos = body.end_byte - 1
        result = result[:brace_pos] + b"ret_false:\n    return 0;\n" + result[brace_pos:]

    return decode_source(result)


def mut_goto_to_return(s: str, rng: random.Random) -> str | None:
    """Reverse: replace 'goto ret_false;' with 'return 0;'."""
    b_source = encode_source(s)

    res = apply_query_once(b_source, QUERY_GOTO_RET_FALSE, lambda _captures: b"return 0;", rng)
    if not res:
        return None

    result = decode_source(res)

    if "goto ret_false" not in result:
        result = RE_RET_FALSE_LABEL_NL.sub("", result)
        result = RE_RET_FALSE_LABEL.sub("", result)

    return result


def mut_swap_if_else(s: str, rng: random.Random) -> str | None:
    """Swap if/else bodies and negate the condition."""
    b_source = encode_source(s)

    def _repl(captures: dict[str, ts.Node]) -> bytes:
        cond_node = captures["cond"]
        cons_node = captures["cons"]
        alt_node = captures["alt"]  # this is the statement inside `else_clause`

        cond = b_source[cond_node.start_byte : cond_node.end_byte]
        cons = b_source[cons_node.start_byte : cons_node.end_byte]
        alt = b_source[alt_node.start_byte : alt_node.end_byte]

        cond_inner = cond[1:-1] if cond.startswith(b"(") and cond.endswith(b")") else cond

        negated_cond = b"!(" + cond_inner + b")"

        # Brace both arms: a bare `else if` lacking its own else re-binds the
        # final else to the inner if (dangling else), flipping outcomes.
        return b"if (" + negated_cond + b") " + brace_block(alt) + b" else " + brace_block(cons)

    return decode_changed(apply_query_once(b_source, QUERY_IF_ELSE, _repl, rng), s)


def mut_add_cast(s: str, rng: random.Random) -> str | None:
    """Wrap an expression in (int) or (unsigned int) cast."""
    b_source = encode_source(s)
    casts = [b"(int)", b"(unsigned int)"]
    cast = rng.choice(casts)

    def _repl(captures: dict[str, ts.Node]) -> bytes:
        ident_node = captures["expr"]
        ident = b_source[ident_node.start_byte : ident_node.end_byte]

        # Don't cast type keywords. Although tree-sitter distinguishes
        # identifiers from keywords, it's safer to have a small blocklist.
        if ident in (
            b"BOOL",
            b"int",
            b"DWORD",
            b"HANDLE",
            b"LPVOID",
            b"void",
            b"return",
            b"if",
            b"else",
            b"while",
            b"for",
            b"goto",
            b"volatile",
        ):
            return ident

        return cast + ident

    return decode_changed(apply_query_once(b_source, QUERY_RHS_IDENT, _repl, rng), s)


def mut_remove_cast(s: str, rng: random.Random) -> str | None:
    """Remove a (TYPE) cast."""
    return _query_mut(s, rng, QUERY_REMOVE_CAST, lambda b, c: cap_bytes(b, c, "val"))


def mut_toggle_volatile(s: str, rng: random.Random) -> str | None:
    """Add or remove 'volatile' on a local variable declaration."""
    return _query_mut(
        s,
        rng,
        QUERY_DECLARATION,
        lambda b, c: (
            d.replace(b"volatile ", b"")
            if b"volatile " in (d := cap_bytes(b, c, "expr")) and rng.random() < 0.5
            else (b"volatile " + d if b"volatile" not in d else d)
        ),
    )


def mut_volatile_access(s: str, rng: random.Random) -> str | None:
    """Add or remove ``volatile`` on a pointer-cast dereference.

    Declaration-level ``volatile`` (:func:`mut_toggle_volatile`) qualifies
    every access to the variable; MSVC6 keys the memory-operand fold and the
    store ordering off the qualifier on the *access*, so a qualified lvalue is
    a lever of its own.  ``*(float*)p = x;`` becomes ``*(volatile float*)p =
    x;`` (the store stops sinking past the computation producing ``x``), and a
    load cast gains or loses the same qualifier.

    Only an existing cast is requalified, so no pointee type has to be
    invented.
    """
    return _query_mut(
        s,
        rng,
        QUERY_VOLATILE_ACCESS,
        lambda b, c: (
            cap_bytes(b, c, "expr").replace(b"volatile ", b"", 1)
            if b"volatile" in (ty := cap_bytes(b, c, "ty"))
            else cap_bytes(b, c, "expr").replace(ty, b"volatile " + ty, 1)
        ),
    )


def mut_add_register_keyword(s: str, rng: random.Random) -> str | None:
    """Add 'register' keyword to a local variable declaration."""
    return _query_mut(
        s,
        rng,
        QUERY_DECLARATION,
        lambda b, c: b"register " + d if b"register" not in (d := cap_bytes(b, c, "expr")) else d,
    )


def mut_remove_register_keyword(s: str, rng: random.Random) -> str | None:
    """Remove 'register' keyword from a local variable declaration."""
    return _query_mut(
        s,
        rng,
        QUERY_DECLARATION,
        lambda b, c: (
            d.replace(b"register ", b"") if b"register " in (d := cap_bytes(b, c, "expr")) else d
        ),
    )


def mut_if_false_to_bitand(s: str, rng: random.Random) -> str | None:
    """Convert 'if (!expr) var = FALSE;' to 'var &= expr;'."""
    return _query_mut(
        s,
        rng,
        QUERY_IF_FALSE_BITAND,
        lambda b, c: cap_bytes(b, c, "var") + b" &= " + cap_bytes(b, c, "cond") + b";",
    )


def mut_reorder_elseif(s: str, rng: random.Random) -> str | None:
    """Swap two branches in an else-if chain.

    ``if (a) A else if (b) B else C`` → ``if ((b) && !(a)) { B } else if (a) { A } else C``.
    The second branch must be guarded with ``!(a)`` (a plain swap runs B when
    both hold, changing the result) and any trailing ``else`` must be
    preserved (a bare swap silently dropped it).  Both conditions keep their
    parentheses (``b || c`` would bind to ``&&``) and both branches are
    braced (an inner ``if`` in B would take the ``else``).
    """
    b_source = encode_source(s)

    def _repl(captures: dict[str, ts.Node]) -> bytes:
        cond1 = cap_bytes(b_source, captures, "cond1")
        cons1 = cap_bytes(b_source, captures, "cons1")
        cond2 = cap_bytes(b_source, captures, "cond2")
        cons2 = cap_bytes(b_source, captures, "cons2")

        replacement = (
            b"if ("
            + cond2
            + b" && !"
            + cond1
            + b") "
            + brace_block(cons2)
            + b" else if "
            + cond1
            + b" "
            + brace_block(cons1)
        )
        tail = captures.get("tail")
        if tail is not None:
            tail_text = b_source[tail.start_byte : tail.end_byte]
            replacement += b" else " + tail_text
        return replacement

    return decode_changed(apply_query_once(b_source, QUERY_ELSE_IF, _repl, rng), s)


def mut_bitand_to_if_false(s: str, rng: random.Random) -> str | None:
    """Reverse of mut_if_false_to_bitand: convert 'var &= expr;' to 'if (!expr) var = 0;'."""
    return _query_mut(
        s,
        rng,
        QUERY_BITAND,
        lambda b, c: (
            b"if (!("
            + cap_bytes(b, c, "expr")
            + b"))\n            "
            + cap_bytes(b, c, "var")
            + b" = 0;"
        ),
    )


def mut_introduce_temp_for_call(s: str, rng: random.Random) -> str | None:
    """Introduce a temp variable for a function call result.

    C89-safe: hoists 'BOOL tmp;' to the top of the function body.
    """
    b_source = encode_source(s)
    single_captures = pick_match(b_source, QUERY_CALL_ASSIGN, rng)
    if single_captures is None:
        return None

    target_node = capture(single_captures, "expr")
    if not target_node:
        return None

    var = cap_bytes(b_source, single_captures, "var")
    call = cap_bytes(b_source, single_captures, "call")

    inline_repl = b"tmp = " + call + b";\n    " + var + b" = tmp;"

    if _RE_HAS_TMP.search(b_source):
        res = replace_node(b_source, target_node, inline_repl)
        return decode_source(res) if res else None

    result = _hoist_and_replace(
        b_source,
        find_function_body_insert_pos(b_source, target_node.start_byte),
        b"\n    BOOL tmp;",
        target_node.start_byte,
        target_node.end_byte,
        inline_repl,
    )
    return decode_source(result) if result is not None else None


def mut_remove_temp_var(s: str, rng: random.Random) -> str | None:
    """Remove a temp variable usage: 'tmp = expr; var = tmp;' -> 'var = expr;'."""
    b_source = encode_source(s)
    captures = pick_match(b_source, QUERY_TEMP_VAR, rng)
    if captures is None:
        return None

    stmt1 = captures["stmt1"]
    stmt2 = captures["stmt2"]

    var = cap_bytes(b_source, captures, "var")
    expr = cap_bytes(b_source, captures, "stmt")

    replacement = var + b" = " + expr + b";"

    res = b_source[: stmt1.start_byte] + replacement + b_source[stmt2.end_byte :]
    return decode_source(res)


def mut_toggle_signedness(s: str, rng: random.Random) -> str | None:
    """Toggle signed/unsigned on a local variable declaration."""
    b_source = encode_source(s)

    def _repl(captures: dict[str, ts.Node]) -> bytes:
        decl = cap_bytes(b_source, captures, "expr")
        if b"unsigned " in decl:
            return decl.replace(b"unsigned ", b"")
        return b"unsigned " + decl

    return decode_changed(apply_query_once(b_source, QUERY_DECLARATION, _repl, rng), s)


def _swap_decl_pair(s: str, query: ts.Query | LazyQuery, rng: random.Random) -> str | None:
    """Swap the two declarations captured as ``d1``/``d2`` by *query*."""
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)
    matches = query_cursor(query).matches(tree.root_node)
    if not matches:
        return None

    captures = first_caps(rng.choice(matches)[1])
    d1 = captures["d1"]
    d2 = captures["d2"]
    d1_text = b_source[d1.start_byte : d1.end_byte]
    d2_text = b_source[d2.start_byte : d2.end_byte]
    mid_text = b_source[d1.end_byte : d2.start_byte]
    swapped = d2_text + mid_text + d1_text
    return decode_source(b_source[: d1.start_byte] + swapped + b_source[d2.end_byte :])


def mut_swap_adjacent_declarations(s: str, rng: random.Random) -> str | None:
    """Swap two adjacent variable declarations."""
    return _swap_decl_pair(s, QUERY_ADJACENT_DECL, rng)


def mut_split_declaration_init(s: str, rng: random.Random) -> str | None:
    """Split ``TYPE var = expr;`` into ``TYPE var;`` plus ``var = expr;``.

    The assignment is a statement, so it belongs after the block's last
    declaration.  Leaving it beside the declaration put a statement ahead of
    any later declaration in the same block, which C89 (and MSVC6) rejects.
    """
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)

    valid: list[tuple[ts.Node, int, bytes, bytes, bytes]] = []
    for match in query_cursor(QUERY_SPLIT_DECL).matches(tree.root_node):
        caps = first_caps(match[1])
        declaration = caps.get("stmt")
        if declaration is None:
            continue
        block = declaration.parent
        if block is None:
            continue
        valid.append(
            (
                declaration,
                statement_region_start(block),
                b_source[caps["type"].start_byte : caps["type"].end_byte],
                b_source[caps["var"].start_byte : caps["var"].end_byte],
                b_source[caps["expr"].start_byte : caps["expr"].end_byte],
            )
        )

    if not valid:
        return None

    declaration, insert_at, type_, var, expr = rng.choice(valid)
    # Insert first: the insertion point is at or after the declaration's end,
    # so the declaration's own offsets stay valid for the replacement.
    out = b_source[:insert_at] + b"\n    " + var + b" = " + expr + b";" + b_source[insert_at:]
    out = out[: declaration.start_byte] + type_ + b" " + var + b";" + out[declaration.end_byte :]
    return decode_source(out)


def mut_merge_declaration_init(s: str, rng: random.Random) -> str | None:
    """Merge 'TYPE var; ... var = expr;' into 'TYPE var = expr;'."""
    b_source = encode_source(s)
    captures = pick_match(b_source, QUERY_MERGE_DECL, rng)
    if captures is None:
        return None

    d1 = captures["d1"]
    d2 = captures["d2"]

    type_ = cap_bytes(b_source, captures, "type")
    var = cap_bytes(b_source, captures, "var")
    expr = cap_bytes(b_source, captures, "init_expr")

    replacement = type_ + b" " + var + b" = " + expr + b";"
    res = b_source[: d1.start_byte] + replacement + b_source[d2.end_byte :]
    return decode_source(res)


def mut_while_to_dowhile(s: str, rng: random.Random) -> str | None:
    """Convert 'while (cond) { body }' to 'if (cond) { do { body } while (cond); }'."""
    return _query_mut(
        s,
        rng,
        QUERY_WHILE,
        lambda b, c: (
            b"if "
            + (cond := cap_bytes(b, c, "cond"))
            + b" {\n    do "
            + cap_bytes(b, c, "body")
            + b" while "
            + cond
            + b";\n    }"
        ),
    )


def mut_dowhile_to_while(s: str, rng: random.Random) -> str | None:
    """Convert 'do { body } while (cond);' to 'while (cond) { body }'."""
    return _query_mut(
        s,
        rng,
        QUERY_DO_WHILE,
        lambda b, c: b"while " + cap_bytes(b, c, "cond") + b" " + cap_bytes(b, c, "body"),
    )


def mut_early_return_to_accum(s: str, rng: random.Random) -> str | None:
    """Convert 'if (!expr) return 0;' to 'ret &= expr;' accumulator pattern."""
    b_source = encode_source(s)
    if not any(
        tok in b_source
        for tok in (
            b"ret;",
            b"retcode;",
            b"ret\n",
            b"retcode\n",
            b"ret=",
            b"retcode=",
            b"ret =",
            b"retcode =",
        )
    ):
        return None
    var = b"retcode" if b"retcode" in b_source else b"ret"
    return _query_mut(
        s, rng, QUERY_EARLY_RETURN, lambda b, c: var + b" &= " + cap_bytes(b, c, "expr") + b";"
    )


def mut_accum_to_early_return(s: str, rng: random.Random) -> str | None:
    """Convert 'ret &= expr;' to 'if (!expr) return 0;'."""
    return _query_mut(
        s,
        rng,
        QUERY_ACCUM,
        lambda b, c: b"if (!(" + cap_bytes(b, c, "expr") + b"))\n        return 0;",
    )


def _retarget_param(s: str, rng: random.Random, query: LazyQuery, new_type: bytes) -> str | None:
    return _query_mut(s, rng, query, lambda b, c: new_type + cap_bytes(b, c, "var"))


def mut_pointer_to_int_param(s: str, rng: random.Random) -> str | None:
    """Change a pointer parameter to int or vice versa."""
    return _retarget_param(s, rng, QUERY_PTR_PARAM, b"int ")


def mut_int_to_pointer_param(s: str, rng: random.Random) -> str | None:
    """Change an int parameter to char* (for pointer-based access)."""
    return _retarget_param(s, rng, QUERY_INT_PARAM, b"char *")


def mut_duplicate_loop_body(s: str, rng: random.Random) -> str | None:
    """Duplicate loop body (manual loop unrolling by 2x)."""
    b_source = encode_source(s)

    def _repl(captures: dict[str, ts.Node]) -> bytes:
        cond = cap_bytes(b_source, captures, "cond")
        body = cap_bytes(b_source, captures, "body")

        inner = body[1:-1].strip()
        if not inner:
            raise ValueError
        return b"while " + cond + b" {\n    " + inner + b"\n    " + inner + b"\n}"

    try:
        res = apply_query_once(b_source, QUERY_WHILE, _repl, rng)
        return decode_source(res) if res else None
    except ValueError:
        return None


def _fold_add_pair(
    s: str,
    rng: random.Random,
    query: LazyQuery,
    adjacent: Callable[[bytes, ts.Node, ts.Node], bool],
) -> str | None:
    """Rewrite a random ``v = v + n1; v = v + n2;`` match of *query* whose
    statements pass *adjacent* as ``v = v + (n1+n2);``."""
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)

    valid_matches: list[tuple[dict[str, ts.Node], int, int]] = []
    for match in query_cursor(query).matches(tree.root_node):
        captures = first_caps(match[1])
        if not adjacent(b_source, captures["stmt1"], captures["stmt2"]):
            continue
        n1 = _parse_int_literal(decode_source(cap_bytes(b_source, captures, "n1")))
        n2 = _parse_int_literal(decode_source(cap_bytes(b_source, captures, "n2")))
        if n1 is None or n2 is None:
            continue
        valid_matches.append((captures, n1, n2))

    if not valid_matches:
        return None

    captures, n1, n2 = rng.choice(valid_matches)
    v1 = cap_bytes(b_source, captures, "v1")
    new_sum = encode_source(str(n1 + n2))
    replacement = v1 + b" = " + v1 + b" + " + new_sum + b";"
    start = captures["stmt1"].start_byte
    end = captures["stmt2"].end_byte
    return decode_source(b_source[:start] + replacement + b_source[end:])


def mut_fold_constant_add(s: str, rng: random.Random) -> str | None:
    """Fold two consecutive constant additions into a single statement."""
    return _fold_add_pair(
        s, rng, QUERY_CONST_ADD_FOLD, lambda _src, s1, s2: s1.next_named_sibling == s2
    )


def _parse_int_literal(raw: str) -> int | None:
    """Parse a C integer literal, or None for floats, chars, and other text."""
    try:
        return parse_c_integer_literal(raw)
    except ValueError:
        return None


def mut_tweak_integer_literal(s: str, rng: random.Random) -> str | None:
    """Tweak a numeric literal by a small delta (field offsets, sizes, magic
    numbers, enum values).

    Without this the GA can never FIX a wrong constant: structural
    mutations leave ``+ 0x70`` stuck when the target wants ``+ 0x6c``, so a
    function whose only defect is a wrong offset plateaus at its seed score
    forever.  Deltas are biased small (±1/±2/±4/±8/±0x10) — the off-by-N
    mistakes decompilation actually makes.  The literal's radix (hex vs
    decimal) is preserved.
    """
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)
    cursor = query_cursor(QUERY_NUMBER_LITERAL)

    valid: list[tuple[Any, str, int]] = []
    for match in cursor.matches(tree.root_node):
        lit = first_caps(match[1]).get("lit")
        if lit is None:
            continue
        raw = decode_source(b_source[lit.start_byte : lit.end_byte])
        value = _parse_int_literal(raw)
        if value is None:
            continue
        valid.append((lit, raw, value))

    if not valid:
        return None

    lit, raw, value = rng.choice(valid)
    delta = rng.choice([1, -1, 2, -2, 4, -4, 8, -8, 0x10, -0x10])
    new_value = value + delta
    if new_value < 0 or new_value == value:
        return None
    new_raw = hex(new_value) if raw.lower().startswith("0x") else str(new_value)
    return decode_source(
        b_source[: lit.start_byte] + encode_source(new_raw) + b_source[lit.end_byte :]
    )


#: Ancestor node types where C requires a constant expression, so a literal
#: inside them cannot be replaced by a variable.
_REQUIRES_CONSTANT_EXPR = frozenset(
    {
        "case_statement",
        "enumerator",
        "array_declarator",
        "bitfield_clause",
        "preproc_def",
        "preproc_if",
        "preproc_ifdef",
        "preproc_elif",
    }
)


def _literal_requires_constant_expression(lit: ts.Node) -> bool:
    """True when *lit* sits where replacing it with a variable is invalid.

    Covers the constant-expression contexts (case label, enumerator, array
    bound, bitfield width, preprocessor condition), ``static`` storage
    initializers, and file scope where there is no function body to declare a
    local in.
    """
    parent = lit.parent
    while parent is not None:
        if parent.type in _REQUIRES_CONSTANT_EXPR:
            return True
        if parent.type == "declaration":
            # `static` is a keyword token or a `storage_class_specifier` node
            # depending on grammar revision; match the text.
            for child in parent.children:
                if child.text == b"static" or child.type == "storage_class_specifier":
                    return True
        if parent.type == "function_definition":
            return False
        parent = parent.parent
    return True


def mut_materialize_constant(s: str, rng: random.Random) -> str | None:
    """Hoist an integer literal into a named local.

    MSVC6 folds a literal into an immediate operand, but loads a named
    variable into a register first: ``unsigned char marker = 0xff; ... marker``
    produces ``or edx,-1`` plus byte compares where the bare ``0xff`` folds
    into ``cmp byte ptr [mem], 0xff``.  The variable's *name* and width are the
    lever, not its value.

    The local is declared at the enclosing function's body top (C89:
    declarations first) and its width follows the literal's magnitude: at most
    0xff ``unsigned char``, at most 0xffff ``unsigned short``, otherwise
    ``int``; a negative literal takes the signed type.  Literals where C requires a constant expression are skipped.
    """
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)
    cursor = query_cursor(QUERY_NUMBER_LITERAL)

    valid: list[ts.Node] = []
    for match in cursor.matches(tree.root_node):
        lit = first_caps(match[1]).get("lit")
        if lit is None:
            continue
        value = _parse_int_literal(decode_source(b_source[lit.start_byte : lit.end_byte]))
        # 0 and 1 are structural (`i = 0`), not magic constants, and the
        # widest int cannot hold a larger literal.
        if value is None or value in (0, 1) or abs(value) > 0x7FFFFFFF:
            continue
        if _literal_requires_constant_expression(lit):
            continue
        valid.append(lit)

    if not valid:
        return None

    lit_node = rng.choice(valid)
    name = f"_mk_{rng.randint(0, 99)}".encode()
    if name in b_source:
        return None
    raw = b_source[lit_node.start_byte : lit_node.end_byte]
    value = _parse_int_literal(decode_source(raw)) or 0
    if 0 <= value <= 0xFF:
        ctype = b"unsigned char"
    elif -0x80 <= value < 0:
        ctype = b"signed char"
    elif 0 <= value <= 0xFFFF:
        ctype = b"unsigned short"
    elif -0x8000 <= value < 0:
        ctype = b"short"
    else:
        ctype = b"int"
    decl = b"\n    " + ctype + b" " + name + b" = " + raw + b";"
    result = _hoist_and_replace(
        b_source,
        find_function_body_insert_pos(b_source, lit_node.start_byte),
        decl,
        lit_node.start_byte,
        lit_node.end_byte,
        name,
    )
    return decode_source(result) if result is not None else None


def mut_unfold_constant_add(s: str, rng: random.Random) -> str | None:
    """Expand a constant addition into repeated increment-by-one statements."""
    b_source = encode_source(s)
    cursor = query_cursor(QUERY_CONST_ADD_UNFOLD)

    tree = parse_c_ast(b_source)
    matches = cursor.matches(tree.root_node)

    valid_matches = []
    for match in matches:
        captures = first_caps(match[1])
        n = _parse_int_literal(decode_source(cap_bytes(b_source, captures, "n")))
        if n is not None and 1 < n <= 16:
            valid_matches.append((captures, n))

    if not valid_matches:
        return None

    captures, n = rng.choice(valid_matches)
    v1 = cap_bytes(b_source, captures, "v1")

    incs = b"; ".join([v1 + b" = " + v1 + b" + 1" for _ in range(n)]) + b";"

    start = captures["stmt"].start_byte
    end = captures["stmt"].end_byte
    return decode_source(b_source[:start] + incs + b_source[end:])


def mut_change_array_index_order(s: str, rng: random.Random) -> str | None:
    """Swap array and index in a subscript expression (arr[i] to i[arr])."""
    return _query_mut(
        s,
        rng,
        QUERY_ARRAY_INDEX,
        lambda b, c: operand_bytes(b, c, "idx") + b"[" + cap_bytes(b, c, "arr") + b"]",
    )


def mut_struct_vs_ptr_access(s: str, rng: random.Random) -> str | None:
    """Convert ptr->field arrow access to (*ptr).field dereference form."""
    return _query_mut(
        s,
        rng,
        QUERY_PTR_ARROW,
        lambda b, c: b"(*" + cap_bytes(b, c, "ptr") + b")." + cap_bytes(b, c, "field"),
    )


def mut_change_return_type(s: str, rng: random.Random) -> str | None:
    """Replace the function return type with a random integer type."""
    return _query_mut(
        s,
        rng,
        QUERY_RETURN_TYPE,
        lambda b, c: rng.choice(
            [t for t in (b"int", b"char", b"short", b"long") if t != cap_bytes(b, c, "expr")]
            or [cap_bytes(b, c, "expr")]
        ),
    )


def mut_combine_ptr_arith(s: str, rng: random.Random) -> str | None:
    """Combine two consecutive pointer arithmetic additions into one."""
    return _fold_add_pair(
        s,
        rng,
        QUERY_COMBINE_PTR_ARITH,
        lambda src, s1, s2: not src[s1.end_byte : s2.start_byte].strip(),
    )


def mut_split_ptr_arith(s: str, rng: random.Random) -> str | None:
    """Split a single pointer addition into two smaller additions."""
    b_source = encode_source(s)
    cursor = query_cursor(QUERY_SPLIT_PTR_ARITH)

    tree = parse_c_ast(b_source)
    matches = cursor.matches(tree.root_node)

    valid_matches: list[tuple[dict[str, ts.Node], int]] = []
    for match in matches:
        if not match[1]:
            continue
        captures = first_caps(match[1])
        if "n1" not in captures or "v1" not in captures:
            continue
        n = _parse_int_literal(decode_source(cap_bytes(b_source, captures, "n1")))
        if n is not None and n > 1:
            valid_matches.append((captures, n))

    if not valid_matches:
        return None

    captures, n = rng.choice(valid_matches)
    v1 = cap_bytes(b_source, captures, "v1")
    n1 = n // 2
    n2 = n - n1
    replacement = (
        v1
        + b" = "
        + v1
        + b" + "
        + encode_source(str(n1))
        + b"; "
        + v1
        + b" = "
        + v1
        + b" + "
        + encode_source(str(n2))
        + b";"
    )
    start = captures["stmt"].start_byte
    end = captures["stmt"].end_byte
    return decode_source(b_source[:start] + replacement + b_source[end:])


def mut_change_param_order(s: str, rng: random.Random) -> str | None:
    """Swap two parameters in a function definition's parameter list."""
    b_source = encode_source(s)

    def _repl(captures: dict[str, ts.Node]) -> bytes:
        params = captures["expr"]
        children = [c for c in params.children if c.type not in (",", "(", ")")]
        if len(children) < 2:
            return b_source[params.start_byte : params.end_byte]
        i, j = rng.sample(range(len(children)), 2)
        params_text = [b_source[c.start_byte : c.end_byte] for c in children]
        params_text[i], params_text[j] = params_text[j], params_text[i]
        return b"(" + b", ".join(params_text) + b")"

    return decode_changed(apply_query_once(b_source, QUERY_PARAM_ORDER, _repl, rng), s)


_CHAR_SIGN_CYCLE: dict[bytes, bytes] = {
    b"char": b"unsigned char",
    b"unsigned char": b"signed char",
    b"signed char": b"char",
}
_CMP_BOUNDARY_MAP: dict[tuple[bytes, int], bytes] = {
    (b">", 0): b" >= 1",
    (b">=", 1): b" > 0",
    (b"<", 1): b" <= 0",
    (b"<=", 0): b" < 1",
}


def mut_toggle_calling_convention(s: str, rng: random.Random) -> str | None:
    """Toggle between __cdecl and __stdcall calling conventions."""
    b_source = encode_source(s)
    res = apply_query_once(
        b_source,
        QUERY_CALL_CONV,
        lambda c: (
            b"__stdcall"
            if (conv := cap_bytes(b_source, c, "expr")) == b"__cdecl"
            else (b"__cdecl" if conv == b"__stdcall" else conv)
        ),
        rng,
    )
    if res is not None:
        return decode_source(res)
    # No convention: insert one after the return type. The query captures the
    # TYPE node as `expr` (see QUERY_NO_CALL_CONV); splicing the whole
    # function_definition destroyed the body.
    return _query_mut(
        s,
        rng,
        QUERY_NO_CALL_CONV,
        lambda b, c: cap_bytes(b, c, "expr") + b" " + rng.choice([b"__cdecl", b"__stdcall"]),
    )


def mut_toggle_char_signedness(s: str, rng: random.Random) -> str | None:
    """Cycle char type signedness: char -> unsigned -> signed -> char."""
    b_source = encode_source(s)

    def _repl(captures: dict[str, ts.Node]) -> bytes:
        t = cap_bytes(b_source, captures, "expr")
        return _CHAR_SIGN_CYCLE.get(t, t)

    res = apply_query_once(b_source, QUERY_SIZED_CHAR_TYPE, _repl, rng)
    if res is None:
        res = apply_query_once(b_source, QUERY_BARE_CHAR_TYPE, _repl, rng)
    return decode_changed(res, s)


def mut_comparison_boundary(s: str, rng: random.Random) -> str | None:
    """Adjust comparison boundary by toggling between > 0 and >= 1 forms."""
    return _query_mut(
        s,
        rng,
        QUERY_CMP_BOUNDARY,
        lambda b, c: (
            cap_bytes(b, c, "left") + suffix
            if (num := _parse_int_literal(decode_source(cap_bytes(b, c, "num")))) is not None
            and (suffix := _CMP_BOUNDARY_MAP.get((cap_bytes(b, c, "op"), num))) is not None
            else cap_bytes(b, c, "expr")
        ),
    )


def mut_insert_noop_block(s: str, rng: random.Random) -> str | None:
    """Insert a no-op block `if (0) {}` before a random statement in a compound body."""
    b_source = encode_source(s)
    captures = pick_match(b_source, QUERY_INSERT_NOOP_BLOCK, rng)
    if captures is None:
        return None
    stmt_node = captures["stmt"]
    noop = b"if (0) {} "
    start = stmt_node.start_byte
    return decode_source(b_source[:start] + noop + b_source[start:])


def mut_introduce_local_alias(s: str, rng: random.Random) -> str | None:
    """Introduce a local alias for an identifier used in an expression statement."""
    b_source = encode_source(s)
    captures = pick_match(b_source, QUERY_INTRODUCE_LOCAL_ALIAS, rng)
    if captures is None:
        return None
    var_node = captures["var"]
    stmt_node = captures["stmt"]
    var_name = b_source[var_node.start_byte : var_node.end_byte]
    alias = b"_alias_" + var_name
    decl = b"int " + alias + b" = " + var_name + b"; "
    result = (
        b_source[: stmt_node.start_byte]
        + decl
        + b_source[stmt_node.start_byte : var_node.start_byte]
        + alias
        + b_source[var_node.end_byte :]
    )
    return decode_source(result)


def mut_reorder_declarations(s: str, rng: random.Random) -> str | None:
    """Swap two declarations anywhere in a compound statement."""
    return _swap_decl_pair(s, QUERY_REORDER_DECLARATIONS, rng)


# ---------------------------------------------------------------------------
# Shared utilities
# ---------------------------------------------------------------------------

_RE_FUNC_START = re.compile(
    r"^[a-zA-Z_][a-zA-Z0-9_*]*+"
    r"(?:[^\S\n]++(?![a-zA-Z_][a-zA-Z0-9_]*+[^\S\n]*+\()[a-zA-Z0-9_*]++)*+"
    r"[^\S\n]++[a-zA-Z_][a-zA-Z0-9_]*+[^\S\n]*+\(",
    re.MULTILINE,
)
_RE_VALIDATE_LABEL = re.compile(r"^[^\S\n]*+([a-zA-Z_]\w*+)[^\S\n]*+:", re.MULTILINE)
_LABEL_IGNORE = frozenset({"case", "default", "public", "private", "protected"})
_TYPE_KEYWORDS_RE = (
    r"(?:BOOL|int|DWORD|HANDLE|LPVOID|void|char|short|long|float|double|"
    r"unsigned|signed|const|volatile|register|UINT|ULONG|BYTE|WORD)"
)
_RE_DOUBLED_TYPE = re.compile(
    r"\b(?:"
    r"BOOL\s++BOOL|int\s++int|DWORD\s++DWORD|HANDLE\s++HANDLE|LPVOID\s++LPVOID|"
    r"void\s++void|char\s++char|short\s++short|float\s++float|double\s++double|"
    r"unsigned\s++unsigned|signed\s++signed|const\s++const|volatile\s++volatile|"
    r"register\s++register|UINT\s++UINT|ULONG\s++ULONG|BYTE\s++BYTE|WORD\s++WORD|"
    r"long\s++long\s++long"
    r")\b"
)
_RE_TRAILING_TYPE_KEYWORD = re.compile(r"\b" + _TYPE_KEYWORDS_RE + r"\s*+$")
_RE_HAS_TMP = re.compile(rb"\btmp\b")
_RE_HAS_RETVAL = re.compile(rb"\bretval\b")
_RE_END_LABEL_RETURN = re.compile(rb"\nend:\n\s*return\s+\w+;\n")


@lru_cache(maxsize=256)
def _split_preamble_body_cached(source: str) -> tuple[str, str]:
    lines = split_source_lines(source)
    for idx, line in enumerate(lines):
        if RE_FUNC_PRAGMA.match(line):
            # Function-level pragmas (optimize/intrinsic/function/
            # check_stack) go WITH the function: pragma mutations must
            # toggle them, and a removed one must not linger in preamble.
            return "\n".join(lines[:idx]), "\n".join(lines[idx:])
        if _RE_FUNC_START.match(line) and ("{" in line or ";" not in line):
            # ;-terminated without a brace is a prototype, not a body
            # start (else includes/typedefs below land in the body and
            # mutation drops them). A brace marks a definition; neither
            # means a multi-line signature: body starts here.
            return "\n".join(lines[:idx]), "\n".join(lines[idx:])
    return "\n".join(lines), ""


def split_preamble_body(source: str) -> tuple[str, str]:
    """Split source into preamble (includes, typedefs, externs) and function body.

    Only ``\\n`` ends a line (:func:`split_source_lines`): ``str.splitlines``
    also breaks on VT/FF/NEL/LS/PS legal inside a C string literal, and the
    ``"\\n"`` rejoin in mutation/crossover would corrupt that literal.
    """
    return _split_preamble_body_cached(source)


#: Comments, string/char literals, and `#include <...>` system headers blanked by `_code_only`.
#: Closed delimiters only (`/*...*/`, `"..."`, `'...'`): an unclosed comment or literal is a
#: tree-sitter ERROR node rather than a literal, so its brackets stay visible to `quick_validate`.
#: A `//` comment runs on past a backslash-newline (C line splicing).
_RE_CODE_ONLY_BLANK = re.compile(
    r"//(?:[^\n\\]++|\\(?:\r\n|[\s\S]))*+|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\\n]++)*+\"|'(?:\\.|[^'\\\n]++)*+'|#include[ \t]*+<[^>\n]*+>"
)
#: Statement-bearing AST nodes that can enclose a `labeled_statement` or `compound_statement`.
_VALIDATE_STMT_CONTAINERS = frozenset(
    {
        "function_definition",
        "compound_statement",
        "if_statement",
        "else_clause",
        "for_statement",
        "while_statement",
        "do_statement",
        "switch_statement",
        "case_statement",
        "labeled_statement",
        "attributed_statement",
        "preproc_if",
        "preproc_ifdef",
        "preproc_else",
        "preproc_elif",
        "preproc_elifdef",
        "ms_try_statement",
        "seh_try_statement",
        "seh_except_clause",
        "seh_finally_clause",
        "ERROR",
    }
)


def _code_only(source: str) -> str:
    """*source* with its comments, string/char literals, and system includes replaced by a space."""
    if '"' not in source and "'" not in source and "/" not in source and "#include" not in source:
        return source
    return _RE_CODE_ONLY_BLANK.sub(" ", source)


_RE_DOUBLED_PAIR = re.compile(r"\b([A-Za-z]+)\s++\1\b")
_DOUBLED_TYPE_KEYWORDS = frozenset(
    {
        "BOOL",
        "int",
        "DWORD",
        "HANDLE",
        "LPVOID",
        "void",
        "char",
        "short",
        "float",
        "double",
        "unsigned",
        "signed",
        "const",
        "volatile",
        "register",
        "UINT",
        "ULONG",
        "BYTE",
        "WORD",
    }
)


def _doubled_type_keyword(code: str) -> bool:
    """True for a type keyword written twice in a row (``int int``), except ``long long``."""
    for m in _RE_DOUBLED_PAIR.finditer(code):
        word = m.group(1)
        if word in _DOUBLED_TYPE_KEYWORDS:
            return True
        if word == "long" and "long" in code[m.end() : m.end() + 12]:
            return _RE_DOUBLED_TYPE.search(code) is not None
    return False


@lru_cache(maxsize=256)
def preamble_is_clean(preamble: str) -> bool:
    """True when *preamble* is self-contained and cannot alter ``quick_validate(body)``.

    When True, :func:`mutate_code` validates ``new_body`` directly instead of
    re-scanning and re-parsing the unchanged preamble on every mutation attempt,
    which also warms the ``parse_c_ast`` cache for the next generation's mutation.
    """
    if not preamble:
        return True
    code = _code_only(preamble)
    if code.count("{") != code.count("}") or code.count("(") != code.count(")"):
        return False
    if _doubled_type_keyword(code) or _RE_TRAILING_TYPE_KEYWORD.search(code):
        return False
    try:
        tree = parse_c_ast(encode_source(preamble))
    except Exception as exc:
        # A parse failure here only costs the fast path (callers re-scan the
        # preamble per mutation), so it must stay cheap — but silent would
        # bury a broken parser behind uniformly slow mutations.
        logging.getLogger(__name__).debug("preamble_is_clean parse failed, re-scanning: %s", exc)
        return False
    root = tree.root_node
    if root.has_error:
        return False
    return all(child.type != "function_definition" for child in root.named_children)


def quick_validate(source: str) -> bool:
    """Fast check for obvious syntax errors that would waste a compilation round.

    Brackets and doubled type keywords are counted in code only: a ``)`` in a
    string, a ``{`` char literal or a ``1)`` in a comment is no syntax error.
    """
    code = _code_only(source)
    if code.count("{") != code.count("}"):
        return False
    if code.count("(") != code.count(")"):
        return False
    if not _RE_FUNC_START.search(source):
        return False
    if _doubled_type_keyword(code):
        return False
    try:
        if not _quick_validate_ast_checks(source):
            return False
    except Exception as exc:
        # Parse failure: whole-source scan. Per-function duplicate checks need
        # the AST; without it, identical sibling labels reject everything.
        logging.getLogger(__name__).debug("quick_validate AST failed, regex fallback: %s", exc)
        seen: set[str] = set()
        for m in _RE_VALIDATE_LABEL.finditer(source):
            seen_label = m.group(1)
            if seen_label in _LABEL_IGNORE:
                continue
            if seen_label in seen:
                return False
            seen.add(seen_label)
    return True


def _quick_validate_ast_checks(source: str) -> bool:
    """True when the parsed functions have no duplicate label and no C89
    declaration-order violation.

    Scoped per ``function_definition``: sibling functions legitimately reuse
    label names (the GA mutates multi-function files), so a global scan
    discarded every mutant of such a file.  Raises on parse failure — the
    caller falls back to the whole-source scan.
    """
    tree = parse_c_ast(encode_source(source))
    # GNU statement expressions `({ ... })` can nest a compound_statement inside
    # an expression; absent that token, only statement containers need traversal.
    prune_exprs = "({" not in source
    containers = _VALIDATE_STMT_CONTAINERS
    has_colon = ":" in source
    root = tree.root_node
    for child in root.named_children:
        if child.type != "function_definition":
            continue
        labels: set[bytes] | None = set() if has_colon else None
        body = child.child_by_field_name("body")
        stack = [body] if (prune_exprs and body is not None) else [child]
        while stack:
            node = stack.pop()
            ntype = node.type
            if ntype == "compound_statement":
                seen_statement = False
                for sub in node.named_children:
                    stype = sub.type
                    if stype == "comment":
                        continue
                    if stype in ("declaration", "type_definition"):
                        if seen_statement:
                            return False
                    else:
                        seen_statement = True
                        if not prune_exprs or stype in containers:
                            stack.append(sub)
                continue
            if labels is not None and ntype == "labeled_statement":
                label_node = node.child_by_field_name("label")
                if label_node is not None and label_node.text is not None:
                    label: bytes = label_node.text
                    if label in labels:
                        return False
                    labels.add(label)
            if prune_exprs:
                for sub in node.named_children:
                    if sub.type in containers:
                        stack.append(sub)
            else:
                stack.extend(node.named_children)
    return True


def compute_population_diversity(pop: list[str]) -> float:
    """Compute diversity of the population (0.0 to 1.0).

    Floored to 6dp in integers, like every other stored share: a float
    quotient of 999/1000 (one duplicate in 1000) rounds to ``1.00`` at
    the GA log's 2dp display, reading fully diverse while a clone remains.
    """
    if not pop or len(pop) < 2:
        return 0.0
    return (len(set(pop)) * 1_000_000 // len(pop)) / 1_000_000


def _is_last_statement_of_function(node: ts.Node) -> bool:
    """True when *node* is the last statement of its function's body (comments aside)."""
    body = node.parent
    if body is None or body.type != "compound_statement":
        return False
    if body.parent is None or body.parent.type != "function_definition":
        return False
    statements = [c for c in body.named_children if c.type != "comment"]
    return bool(statements) and statements[-1].start_byte == node.start_byte


def _early_exit_return(b_source: bytes, ref_byte: int) -> bytes:
    """Early-exit return statement matching the enclosing function's return type.

    *ref_byte* locates the mutated statement; the enclosing
    ``function_definition`` is resolved by walking up from it, so a file with
    several functions uses the right one (the old first-function scan took the
    wrong return type whenever the match was not in the first function).

    ``void`` takes a bare ``return;`` (``return 0;`` would not compile);
    a pointer return takes ``return NULL;`` (``NULL`` is available — seeds
    include windows.h); anything else keeps ``return 0;``.
    """
    tree = parse_c_ast(b_source)
    node = tree.root_node.descendant_for_byte_range(ref_byte, ref_byte)
    while node is not None and node.type != "function_definition":
        node = node.parent
    if node is None:
        return b"return 0;"
    type_node = node.child_by_field_name("type")
    declarator = node.child_by_field_name("declarator")
    decl_text = b_source[declarator.start_byte : declarator.end_byte] if declarator else b""
    type_text = b_source[type_node.start_byte : type_node.end_byte] if type_node else b""
    if type_text.strip() == b"void":
        return b"return;"
    if b"*" in decl_text:
        return b"return NULL;"
    return b"return 0;"


def crossover(parent1: str, parent2: str, rng: random.Random) -> str:
    """Line-level crossover of two parent sources.

    The child is a prefix of *parent1*'s body joined to a suffix of
    *parent2*'s at a cut where the two bodies align (inside or at the edge
    of a run of identical lines, per rapidfuzz ``LCSseq``). Cutting both at the same
    line index instead drops or repeats lines whenever a mutation changed
    the line count: a lost ``return``, or a damaged sibling function.
    Returns *parent1* when no cut yields a third source, and *parent2* when
    the chosen cut happens to reproduce it.
    """
    p1_pre, p1_body = split_preamble_body(parent1)
    _, p2_body = split_preamble_body(parent2)
    # Same \\n-only split as split_preamble_body: a splitlines() here would
    # re-split a literal the preamble split kept intact.
    lines1 = split_source_lines(p1_body)
    lines2 = split_source_lines(p2_body)
    blocks = LCSseq.opcodes(lines1, lines2).as_matching_blocks()
    # (0, 0) and (len1, len2) reproduce a parent. Matching blocks are strictly
    # increasing and non-adjacent, so counting valid cuts per block samples one
    # uniform cut in O(#blocks) without materializing O(N) tuples.
    n1, n2 = len(lines1), len(lines2)
    ranges: list[tuple[int, int, int, int]] = []
    total = 0
    for i, j, n in blocks:
        lo = 1 if (i == 0 and j == 0) else 0
        hi = n - 1 if (i + n == n1 and j + n == n2) else n
        count = hi - lo + 1
        if count > 0:
            ranges.append((i + lo, j + lo, count, total + count))
            total += count
    if total == 0:
        return parent1
    pick = rng.randrange(total)
    cut1 = cut2 = 0
    for i0, j0, count, cum in ranges:
        if pick < cum:
            offset = pick - (cum - count)
            cut1 = i0 + offset
            cut2 = j0 + offset
            break
    child_body = "\n".join(lines1[:cut1] + lines2[cut2:])
    if child_body == p1_body:
        return parent1
    if child_body == p2_body:
        return parent2
    # The separator belongs to the split, not to the source: a source with no
    # preamble line rejoins without it, matching mutate_code's rejoin.
    child = p1_pre + "\n" + child_body if p1_pre else child_body
    if quick_validate(child):
        return child
    return parent1


# ---------------------------------------------------------------------------
# Structural code-layout mutations (AST rewrites of former regex mutations)
# ---------------------------------------------------------------------------


def mut_extract_else_body(s: str, rng: random.Random) -> str | None:
    """Convert if/else to negated-condition early exit.

    Changes:  if (c) { A } else { B }  ->  if (!(c)) { B; <early return>; } A
    where <early return> matches the function type (``return;`` for void,
    ``return NULL;`` for pointers, ``return 0;`` otherwise).  A B that ends
    in ``return`` needs no added return.  Otherwise the added return skips
    whatever follows the ``if``, so the rewrite applies only when the ``if``
    is the last statement of the function body.
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_IF_BODY_RETURN, rng)
    if caps is None:
        return None

    if_body = b_source[caps["if_body"].start_byte + 1 : caps["if_body"].end_byte - 1]
    else_body = b_source[caps["else_body"].start_byte + 1 : caps["else_body"].end_byte - 1]

    cond = caps["cond"].named_children[0]
    argument = cond.child_by_field_name("argument")
    if cond.type == "unary_expression" and argument is not None and cond.children[0].type == "!":
        if argument.type == "parenthesized_expression":
            argument = argument.named_children[0]
        neg_cond = b_source[argument.start_byte : argument.end_byte]
    else:
        neg_cond = b"!(" + b_source[cond.start_byte : cond.end_byte] + b")"

    else_statements = caps["else_body"].named_children
    if else_statements and else_statements[-1].type == "return_statement":
        early_exit = b""
    elif _is_last_statement_of_function(caps["expr"]):
        early_exit = b"\n        " + _early_exit_return(b_source, caps["expr"].start_byte)
    else:
        return None

    replacement = b"if (" + neg_cond + b") {" + else_body + early_exit + b"\n    }" + if_body
    parent = caps["expr"].parent
    if parent is not None and parent.type != "compound_statement":
        # An ``else if`` arm or a bare loop body: unbraced, A would leave it.
        replacement = brace_block(replacement)
    result = b_source[: caps["expr"].start_byte] + replacement + b_source[caps["expr"].end_byte :]
    return decode_source(result)


def mut_for_to_while(s: str, rng: random.Random) -> str | None:
    """Convert for loop to while loop.

    Changes:  for (i=0; i<n; i++) { body }  ->  i=0; while (i<n) { body i++; }
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_FOR_LOOP, rng)
    if caps is None:
        return None

    init = b_source[caps["init"].start_byte : caps["init"].end_byte] if "init" in caps else b""
    cond = b_source[caps["cond"].start_byte : caps["cond"].end_byte] if "cond" in caps else b""
    update = (
        b_source[caps["update"].start_byte : caps["update"].end_byte] if "update" in caps else b""
    )
    body = b_source[caps["body"].start_byte : caps["body"].end_byte]

    if not cond:
        return None

    parts = []
    if init:
        init_text = init.strip()
        if not init_text.endswith(b";"):
            init_text += b";"
        parts.append(init_text + b"\n    ")

    inner = body[1:-1]  # strip { }
    if update:
        inner = inner.rstrip() + b"\n        " + update + b";\n    "

    parts.append(b"while (" + cond + b") {" + inner + b"}")

    replacement = b"".join(parts)
    result = b_source[: caps["stmt"].start_byte] + replacement + b_source[caps["stmt"].end_byte :]
    return decode_source(result)


def mut_while_to_for(s: str, rng: random.Random) -> str | None:
    """Convert while loop to for loop.

    Changes:  while (cond) { body }  ->  for (; cond; ) { body }
    """
    return _query_mut(
        s,
        rng,
        QUERY_WHILE,
        lambda b, c: (
            b"for (; "
            + (
                cond[1:-1]
                if (cond := cap_bytes(b, c, "cond")).startswith(b"(") and cond.endswith(b")")
                else cond
            ).strip()
            + b"; ) "
            + cap_bytes(b, c, "body")
        ),
    )


def mut_if_to_ternary(s: str, rng: random.Random) -> str | None:
    """Convert if/else assignment to ternary expression.

    Changes:  if (c) x = a; else x = b;  ->  x = (c) ? a : b;
    """
    b_source = encode_source(s)
    if not QUERY_IF_ASSIGN_ELSE.may_match(b_source):
        return None
    cursor = query_cursor(QUERY_IF_ASSIGN_ELSE)
    tree = parse_c_ast(b_source)
    matches = cursor.matches(tree.root_node)

    if not matches:
        return None

    valid = []
    for match in matches:
        caps = first_caps(match[1])
        var1 = b_source[caps["var1"].start_byte : caps["var1"].end_byte]
        var2 = b_source[caps["var2"].start_byte : caps["var2"].end_byte]
        if var1 == var2:
            valid.append(caps)

    if not valid:
        return None

    caps = rng.choice(valid)
    cond = b_source[caps["cond"].start_byte : caps["cond"].end_byte]
    var = b_source[caps["var1"].start_byte : caps["var1"].end_byte]
    val_true = b_source[caps["val1"].start_byte : caps["val1"].end_byte]
    val_false = b_source[caps["val2"].start_byte : caps["val2"].end_byte]

    replacement = var + b" = " + cond + b" ? " + val_true + b" : " + val_false + b";"
    result = b_source[: caps["expr"].start_byte] + replacement + b_source[caps["expr"].end_byte :]
    return decode_source(result)


def mut_ternary_to_if(s: str, rng: random.Random) -> str | None:
    """Convert ternary expression to if/else assignment.

    Changes:  x = c ? a : b;  ->  if (c) x = a; else x = b;
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_TERNARY, rng)
    if caps is None:
        return None

    var = b_source[caps["var"].start_byte : caps["var"].end_byte]
    cond = b_source[caps["cond"].start_byte : caps["cond"].end_byte]
    val_true = b_source[caps["val_true"].start_byte : caps["val_true"].end_byte]
    val_false = b_source[caps["val_false"].start_byte : caps["val_false"].end_byte]

    replacement = (
        b"if ("
        + cond
        + b")\n        "
        + var
        + b" = "
        + val_true
        + b";\n    else\n        "
        + var
        + b" = "
        + val_false
        + b";"
    )
    result = b_source[: caps["expr"].start_byte] + replacement + b_source[caps["expr"].end_byte :]
    return decode_source(result)


def mut_hoist_return(s: str, rng: random.Random) -> str | None:
    """Rewrite the final return in the function body as an assignment and goto.

    Changes:  return expr;  ->  ret = expr; goto end;
    (and adds 'end: return ret;' before the function's closing brace)
    """
    b_source = encode_source(s)
    if b"end:" in b_source:
        return None

    caps = pick_match(b_source, QUERY_HOIST_RETURN, rng)
    if caps is None:
        return None
    val = b_source[caps["val"].start_byte : caps["val"].end_byte]
    stmt = caps["stmt"]

    # Restrict the rewrite to the final statement in the outer function body.
    parent = stmt.parent
    if parent is None or parent.type != "compound_statement":
        return None
    if parent.parent is None or parent.parent.type != "function_definition":
        return None
    body_stmts = [c for c in parent.named_children if c.type != "comment"]
    if not body_stmts or body_stmts[-1] != stmt:
        return None

    # Word boundary: `b"ret" in b_source` matched "return", forcing an
    # undeclared "retval" so every candidate failed to compile.
    ret_var = b"retval"
    if _RE_HAS_RETVAL.search(b_source):
        return None

    hoisted = b"\n    int " + ret_var + b";"
    replacement = ret_var + b" = " + val + b";\n    goto end;"
    result = _hoist_and_replace(
        b_source,
        find_function_body_insert_pos(b_source, stmt.start_byte),
        hoisted,
        stmt.start_byte,
        stmt.end_byte,
        replacement,
    )
    if result is None:
        return None

    # The label must close the SAME function: ``result.rfind(b"}")`` hit the
    # file's last brace (sibling function/struct), dangling ``goto end;``.
    # Anchor on ``parent`` (validated enclosing body)'s closing brace, shifted
    # by the hoisted declaration and the replacement's length delta.
    brace_pos = (
        parent.end_byte + len(hoisted) - 1 + (len(replacement) - (stmt.end_byte - stmt.start_byte))
    )
    result = result[:brace_pos] + b"\nend:\n    return " + ret_var + b";\n" + result[brace_pos:]
    return decode_source(result)


def mut_sink_return(s: str, rng: random.Random) -> str | None:
    """Collapse ret=expr; goto end; back to return expr.

    Inverse of mut_hoist_return.
    """
    b_source = encode_source(s)
    if b"goto end;" not in b_source:
        return None

    all_m = list(RE_SINK_RETURN.finditer(b_source))
    if not all_m:
        return None

    m = rng.choice(all_m)
    expr = m.group(2)
    replacement = b"return " + expr + b";"
    result = b_source[: m.start()] + replacement + b_source[m.end() :]

    if b"goto end;" not in result:
        result = _RE_END_LABEL_RETURN.sub(b"\n", result)

    return decode_source(result)


def mut_swap_adjacent_stmts(s: str, rng: random.Random) -> str | None:
    """Swap two adjacent non-dependent assignment statements."""
    b_source = encode_source(s)
    cursor = query_cursor(QUERY_ADJACENT_EXPR_STMTS)
    tree = parse_c_ast(b_source)
    matches = cursor.matches(tree.root_node)

    if not matches:
        return None

    valid = []
    for match in matches:
        caps = first_caps(match[1])
        s1 = caps["s1"]
        s2 = caps["s2"]
        s1_text = b_source[s1.start_byte : s1.end_byte]
        s2_text = b_source[s2.start_byte : s2.end_byte]
        if b"=" not in s1_text or b"=" not in s2_text:
            continue
        lhs1 = s1_text.split(b"=")[0].strip()
        lhs2 = s2_text.split(b"=")[0].strip()
        if lhs1 in s2_text or lhs2 in s1_text:
            continue
        valid.append(caps)

    if not valid:
        return None

    caps = rng.choice(valid)
    s1 = caps["s1"]
    s2 = caps["s2"]
    s1_text = b_source[s1.start_byte : s1.end_byte]
    s2_text = b_source[s2.start_byte : s2.end_byte]
    mid = b_source[s1.end_byte : s2.start_byte]

    result = b_source[: s1.start_byte] + s2_text + mid + s1_text + b_source[s2.end_byte :]
    return decode_source(result)


#: ``!name``, ``!p->f`` or ``!s.f``: a condition whose ``!`` covers all of it.
_RE_NEGATED_NAME = re.compile(rb"!\s*\w+(?:(?:->|\.)\w+)*")


def mut_guard_clause(s: str, rng: random.Random) -> str | None:
    """Extract guard clause.

    Changes: if(c){body;return x;} return y -> if(!c) return y; body; return x;
    """
    b_source = encode_source(s)
    all_m = list(RE_GUARD_CLAUSE.finditer(b_source))
    if not all_m:
        return None

    m = rng.choice(all_m)
    indent = m.group(1)
    cond = m.group(2).strip()
    body = m.group(3).strip()
    ret_true = m.group(4).strip()
    ret_false = m.group(5).strip()

    # The regex keeps ``)`` out of the condition, so only ``!name`` is a whole negation.
    neg = cond[1:].strip() if _RE_NEGATED_NAME.fullmatch(cond) else b"!(" + cond + b")"

    replacement = (
        indent
        + b"if ("
        + neg
        + b") return "
        + ret_false
        + b";\n"
        + indent
        + body
        + b"\n"
        + indent
        + b"return "
        + ret_true
        + b";"
    )
    result = b_source[: m.start()] + replacement + b_source[m.end() :]
    return decode_source(result)


def mut_invert_loop_direction(s: str, rng: random.Random) -> str | None:
    """Reverse loop iteration: for(i=0;i<n;i++) -> for(i=n-1;i>=0;i--)."""
    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_FOR_COUNT_UP, rng)
    if caps is None:
        return None

    var = b_source[caps["var"].start_byte : caps["var"].end_byte]
    body = b_source[caps["body"].start_byte : caps["body"].end_byte]

    limit = operand_bytes(b_source, caps, "limit")
    replacement = (
        b"for (" + var + b" = " + limit + b" - 1; " + var + b" >= 0; " + var + b"--) " + body
    )
    result = b_source[: caps["stmt"].start_byte] + replacement + b_source[caps["stmt"].end_byte :]
    return decode_source(result)


def mut_compound_assign_toggle(s: str, rng: random.Random) -> str | None:
    """Toggle between x = x + n and x += n."""
    b_source = encode_source(s)

    expand_cursor = query_cursor(QUERY_COMPOUND_ASSIGN)
    tree = parse_c_ast(b_source)
    expand_matches = [(m, "expand") for m in expand_cursor.matches(tree.root_node)]

    short_cursor = query_cursor(QUERY_EXPANDED_COMPOUND)
    short_matches = []
    for m in short_cursor.matches(tree.root_node):
        caps = first_caps(m[1])
        var = b_source[caps["var"].start_byte : caps["var"].end_byte]
        var2 = b_source[caps["var2"].start_byte : caps["var2"].end_byte]
        if var == var2:
            short_matches.append((m, "shorten"))

    all_matches = expand_matches + short_matches
    if not all_matches:
        return None

    match, direction = rng.choice(all_matches)
    caps = first_caps(match[1])

    var = b_source[caps["var"].start_byte : caps["var"].end_byte]
    op = b_source[caps["op"].start_byte : caps["op"].end_byte]
    rhs = b_source[caps["rhs"].start_byte : caps["rhs"].end_byte]

    if direction == "expand":
        base_op = op.rstrip(b"=").strip()
        if not base_op:
            base_op = b"+"
        rhs = operand_bytes(b_source, caps, "rhs")
        replacement = var + b" = " + var + b" " + base_op + b" " + rhs + b";"
    else:
        # The right operand of the binary already binds tighter than its operator.
        base_op = b_source[caps["op"].start_byte : caps["op"].end_byte]
        replacement = var + b" " + base_op + b"= " + rhs + b";"

    target = capture(caps, "expr") or capture(caps, "stmt")
    if target is None:
        return None
    result = b_source[: target.start_byte] + replacement + b_source[target.end_byte :]
    return decode_source(result)


def mut_demorgan(s: str, rng: random.Random) -> str | None:
    """Apply De Morgan's law: !(a && b) <-> (!a || !b)."""
    b_source = encode_source(s)
    can_and = QUERY_DEMORGAN_NOT_AND.may_match(b_source)
    can_or = QUERY_DEMORGAN_NOT_OR.may_match(b_source)
    if not can_and and not can_or:
        return None
    tree = parse_c_ast(b_source)

    and_matches = (
        [(m, "and") for m in query_cursor(QUERY_DEMORGAN_NOT_AND).matches(tree.root_node)]
        if can_and
        else []
    )
    or_matches = (
        [(m, "or") for m in query_cursor(QUERY_DEMORGAN_NOT_OR).matches(tree.root_node)]
        if can_or
        else []
    )

    all_matches = and_matches + or_matches
    if not all_matches:
        return None

    match, kind = rng.choice(all_matches)
    caps = first_caps(match[1])

    a = b_source[caps["a"].start_byte : caps["a"].end_byte]
    b = b_source[caps["b"].start_byte : caps["b"].end_byte]

    # Chained !(a && b && c) nests left: @a is (a && b), and bare negation
    # yields (!a && b). Parenthesize composite operands.
    if caps["a"].type == "binary_expression":
        a = b"(" + a + b")"
    if caps["b"].type == "binary_expression":
        b = b"(" + b + b")"

    if kind == "and":
        replacement = b"(!" + a + b" || !" + b + b")"
    else:
        replacement = b"(!" + a + b" && !" + b + b")"

    expr = caps["expr"]
    result = b_source[: expr.start_byte] + replacement + b_source[expr.end_byte :]
    return decode_source(result)


def mut_postpre_increment(s: str, rng: random.Random) -> str | None:
    """Toggle i++ <-> ++i and i-- <-> --i."""
    b_source = encode_source(s)
    can_inc = QUERY_POST_INCREMENT.may_match(b_source)
    can_dec = QUERY_POST_DECREMENT.may_match(b_source)
    if not can_inc and not can_dec:
        return None
    tree = parse_c_ast(b_source)

    candidates: list[tuple[dict[str, ts.Node], bytes]] = []

    queries_to_run = []
    if can_inc:
        queries_to_run.append(QUERY_POST_INCREMENT)
    if can_dec:
        queries_to_run.append(QUERY_POST_DECREMENT)

    for q in queries_to_run:
        cursor = query_cursor(q)
        for m in cursor.matches(tree.root_node):
            caps = first_caps(m[1])
            expr_node = caps["expr"]
            var = b_source[caps["var"].start_byte : caps["var"].end_byte]
            text = b_source[expr_node.start_byte : expr_node.end_byte]
            if text.endswith(b"++"):
                candidates.append((caps, b"++" + var))
            elif text.endswith(b"--"):
                candidates.append((caps, b"--" + var))
            elif text.startswith(b"++"):
                candidates.append((caps, var + b"++"))
            elif text.startswith(b"--"):
                candidates.append((caps, var + b"--"))

    if not candidates:
        return None

    caps, replacement = rng.choice(candidates)
    expr = caps["expr"]
    result = b_source[: expr.start_byte] + replacement + b_source[expr.end_byte :]
    return decode_source(result)


def mut_xor_zero_toggle(s: str, rng: random.Random) -> str | None:
    """Toggle x = 0 <-> x ^= x."""
    return toggle_zero_assignment(
        s,
        rng,
        forward_fn=lambda var: var + b" ^= " + var + b";",
        reverse_query=QUERY_XOR_SELF,
        reverse_replacement=b" = 0;",
    )


def mut_negate_condition(s: str, rng: random.Random) -> str | None:
    """Wrap if-condition in negation: if (a > b) -> if (!(a > b))."""
    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_NEGATE_CONDITION, rng)
    if caps is None:
        return None
    cond_node = caps["cond"]
    cond = b_source[cond_node.start_byte + 1 : cond_node.end_byte - 1].strip()

    if cond.startswith(b"!(") and cond.endswith(b")"):
        new_cond = cond[2:-1]
    elif cond.startswith(b"!") and not cond.startswith(b"!="):
        new_cond = cond[1:].strip()
    else:
        new_cond = b"!(" + cond + b")"

    replacement = b"(" + new_cond + b")"
    result = b_source[: cond_node.start_byte] + replacement + b_source[cond_node.end_byte :]
    return decode_source(result)
