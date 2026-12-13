"""MSVC6 codegen-insight and register-pressure operators.

Commutative/block-register/type-retyping/zero-clearing mutations, the
binary-cleanup set, and register-pressure manipulation.
"""

from __future__ import annotations

import re
lazy import random

lazy import tree_sitter as ts

from rebrew.matcher.ast_engine import C_LANGUAGE
from rebrew.matcher.mutations.queries import QUERY_BODY, LazyQuery
lazy from rebrew.matcher.ast_engine import decode_source, encode_source, parse_c_ast
lazy from rebrew.matcher.mutations.queries import QUERY_ADJACENT_EXPR_STMTS, QUERY_LOCAL_DECL
lazy from rebrew.matcher.mutations.runtime import (
    brace_block,
    capture,
    commute_operands,
    first_caps,
    pick_match,
    query_cursor,
    statement_region_start,
    toggle_zero_assignment,
)
lazy from rebrew.matcher.mutations.runtime import (
    find_function_body_insert_pos as find_function_body_insert_pos,
)
lazy from rebrew.matcher.mutations.runtime import (
    hoist_and_replace as _hoist_and_replace,
)


def _bin_op_q(op: str) -> LazyQuery:
    return LazyQuery(
        C_LANGUAGE, f'(binary_expression left: (_) @left "{op}" @op right: (_) @right) @expr'
    )


_QUERY_COMMUTE_BIT_OR = _bin_op_q("|")
_QUERY_COMMUTE_BIT_AND = _bin_op_q("&")
_QUERY_COMMUTE_BIT_XOR = _bin_op_q("^")
_QUERY_COMMUTE_ADD_GENERAL = _bin_op_q("+")
_QUERY_COMMUTE_MUL_GENERAL = _bin_op_q("*")

_QUERY_BITAND_ZERO = LazyQuery(
    C_LANGUAGE,
    """
    (expression_statement
        (assignment_expression
            left: (identifier) @var
            operator: "&="
            right: (number_literal) @val
            (#eq? @val "0")
        )
    ) @expr
""",
)


def mut_commute_bit_or(s: str, rng: random.Random) -> str | None:
    """Swap operands of bitwise OR: ``a | b`` → ``b | a``.

    MSVC6 evaluates sub-expressions left-to-right, so swapping
    ``|`` operands changes temporary register allocation order.
    """
    return commute_operands(s, rng, _QUERY_COMMUTE_BIT_OR, b"|")


def mut_commute_bit_and(s: str, rng: random.Random) -> str | None:
    """Swap operands of bitwise AND: ``a & b`` → ``b & a``."""
    return commute_operands(s, rng, _QUERY_COMMUTE_BIT_AND, b"&")


def mut_commute_bit_xor(s: str, rng: random.Random) -> str | None:
    """Swap operands of bitwise XOR: ``a ^ b`` → ``b ^ a``."""
    return commute_operands(s, rng, _QUERY_COMMUTE_BIT_XOR, b"^")


def mut_commute_add_general(s: str, rng: random.Random) -> str | None:
    """Swap operands of addition with arbitrary sub-expressions.

    Unlike the identifier-only commutes, this handles
    complex AST nodes like ``(w >> 8) + (w << 8)``.
    """
    return commute_operands(s, rng, _QUERY_COMMUTE_ADD_GENERAL, b"+")


def mut_commute_mul_general(s: str, rng: random.Random) -> str | None:
    """Swap operands of multiplication with arbitrary sub-expressions."""
    return commute_operands(s, rng, _QUERY_COMMUTE_MUL_GENERAL, b"*")


# --- C89 block-scoped register injection ---

_QUERY_LOOP_BODY_BLOCK = LazyQuery(
    C_LANGUAGE,
    """
    [
        (while_statement body: (compound_statement) @body) @stmt
        (for_statement body: (compound_statement) @body) @stmt
        (do_statement body: (compound_statement) @body) @stmt
    ]
""",
)


def mut_inject_block_register(s: str, rng: random.Random) -> str | None:
    """Wrap a statement range in ``{ register int _reg_N; ... }``.

    MSVC6 changes its prologue and delayed-push strategy depending on
    exactly where a register variable is declared.  Wrapping a loop or
    a run of statements in an anonymous block with a ``register`` dummy
    delays the register assignment and rotates ESI/EDI/EBX allocation.

    This is C89-safe: the declaration is at the top of the new block.
    """
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)

    candidates: list[tuple[str, dict[str, list[ts.Node]]]] = []
    if b"while" in b_source or b"for" in b_source or b"do" in b_source:
        cursor = query_cursor(_QUERY_LOOP_BODY_BLOCK)
        for m in cursor.matches(tree.root_node):
            candidates.append(("loop", m[1]))

    cursor2 = query_cursor(QUERY_ADJACENT_EXPR_STMTS)
    for m in cursor2.matches(tree.root_node):
        candidates.append(("adj", m[1]))

    if not candidates:
        return None

    reg_id = rng.randint(0, 99)
    reg_name = f"_reg_{reg_id}".encode()
    if reg_name in b_source:
        return None

    kind, raw_caps = rng.choice(candidates)
    caps = first_caps(raw_caps)

    if kind == "loop":
        body_node = caps["body"]
        inner = b_source[body_node.start_byte + 1 : body_node.end_byte - 1]
        replacement = b"{\n        register int " + reg_name + b";" + inner + b"\n    }"
        result = b_source[: body_node.start_byte] + replacement + b_source[body_node.end_byte :]
    else:
        s1 = caps["s1"]
        s2 = caps["s2"]
        s1_text = b_source[s1.start_byte : s1.end_byte]
        s2_text = b_source[s2.start_byte : s2.end_byte]
        replacement = (
            b"{\n        register int "
            + reg_name
            + b";\n        "
            + s1_text
            + b"\n        "
            + s2_text
            + b"\n    }"
        )
        result = b_source[: s1.start_byte] + replacement + b_source[s2.end_byte :]

    return decode_source(result)


# --- Equivalent-size local type retyping ---

# Cycle through same-size types to influence MSVC6 register weighting.
# int, char*, DWORD, long are all 4 bytes on 32-bit MSVC6.
_EQUIV_TYPE_CYCLE: dict[bytes, bytes] = {
    b"int": b"DWORD",
    b"DWORD": b"long",
    b"long": b"char *",
    b"char *": b"int",
    b"unsigned int": b"ULONG",
    b"ULONG": b"unsigned int",
}
_EQUIV_TYPE_TOKENS: tuple[bytes, ...] = (b"int", b"DWORD", b"long", b"char", b"ULONG")


def mut_retype_local_equiv(s: str, rng: random.Random) -> str | None:
    """Cycle a local variable's type between same-size alternatives.

    Changing ``unsigned int count`` to ``char* count`` manipulates the
    type-size rules just enough to shift MSVC6's internal register
    weighting, potentially forcing a variable into a different register.

    Cycle: int → DWORD → long → char* → int
    Also: unsigned int ↔ ULONG
    """
    b_source = encode_source(s)
    if not any(tok in b_source for tok in _EQUIV_TYPE_TOKENS):
        return None
    cursor = query_cursor(QUERY_LOCAL_DECL)
    tree = parse_c_ast(b_source)
    matches = cursor.matches(tree.root_node)

    valid: list[tuple[ts.Node, bytes]] = []
    for match in matches:
        caps = match[1]
        type_node = capture(caps, "type")
        if isinstance(type_node, list):
            type_node = type_node[0]
        if not type_node:
            continue

        # For pointer types, tree-sitter puts the declarator inside
        # a pointer_declarator: we handle only simple types here.
        type_text = b_source[type_node.start_byte : type_node.end_byte].strip()

        bare_type = type_text
        for prefix in (b"register ", b"volatile "):
            if bare_type.startswith(prefix):
                bare_type = bare_type[len(prefix) :]

        if bare_type in _EQUIV_TYPE_CYCLE:
            valid.append((type_node, type_text))

    if not valid:
        return None

    node, old_text = rng.choice(valid)

    prefix = b""
    bare = old_text
    for qual in (b"register ", b"volatile "):
        if bare.startswith(qual):
            prefix = qual
            bare = bare[len(qual) :]
            break

    new_bare = _EQUIV_TYPE_CYCLE.get(bare)
    if not new_bare:
        return None

    new_type = prefix + new_bare
    result = b_source[: node.start_byte] + new_type + b_source[node.end_byte :]
    result_str = decode_source(result)
    return result_str if result_str != s else None


# --- Zero-to-bitand transform ---


def mut_zero_to_bitand(s: str, rng: random.Random) -> str | None:
    """Transform ``var = 0;`` into ``var &= 0;`` or vice versa.

    MSVC6 sometimes generates ``and [mem], reg`` to clear a variable
    when it knows a register is already zero from an adjacent check.
    Using ``var &= 0`` instead of ``var = 0`` can trigger the
    ``and`` instruction form instead of ``mov [mem], 0``.
    """
    return toggle_zero_assignment(
        s,
        rng,
        forward_fn=lambda var: var + b" &= 0;",
        reverse_query=_QUERY_BITAND_ZERO,
        reverse_replacement=b" = 0;",
    )


# ---------------------------------------------------------------------------
# MSVC6 binary-cleanup mutations
# ---------------------------------------------------------------------------

_QUERY_IF_ELSE_FULL = LazyQuery(
    C_LANGUAGE,
    """
    (if_statement
        condition: (parenthesized_expression
            (binary_expression
                left: (_) @left
                operator: _ @op
                right: (_) @right
            ) @bin
        ) @cond
        consequence: (_) @cons
        alternative: (else_clause (_) @alt)
    ) @stmt
""",
)

_QUERY_NESTED_CALL_ARG = LazyQuery(
    C_LANGUAGE,
    """
    (call_expression
        function: (_) @outer_fn
        arguments: (argument_list
            (call_expression
                function: (_) @inner_fn
                arguments: (argument_list) @inner_args
            ) @inner_call
        ) @args
    ) @stmt
""",
)

_QUERY_COMPLEX_ARG = LazyQuery(
    C_LANGUAGE,
    """
    (call_expression
        function: (_) @fn
        arguments: (argument_list
            (binary_expression) @arg
        ) @args
    ) @stmt
""",
)

_QUERY_FUNC_BODY = LazyQuery(C_LANGUAGE, QUERY_BODY)
_QUERY_DUMMY_STACK_VARS = _QUERY_FUNC_BODY
_QUERY_INJECT_DUMMY_REGISTERS = _QUERY_FUNC_BODY
_QUERY_HOIST_REPEATED_DEREF = _QUERY_FUNC_BODY
_DEREF_PTR_ADDR_RE = re.compile(rb"\*\s*\(\s*[^)]*\*\s*\)\s*0x[0-9a-fA-F]+")
_HEX_ADDR_TAIL_RE = re.compile(rb"0x[0-9a-fA-F]+$")


# Operator inversion map for if/else inversion. && ↔ || are deliberately
# absent: inverting them also needs negated operands (if (a && b) →
# if (!a || !b)), which this mutator does not do; a direct swap flips the
# branch outcome (verified wrong for a=1, b=1).
_INVERT_OP: dict[bytes, bytes] = {
    b"==": b"!=",
    b"!=": b"==",
    b"<": b">=",
    b">=": b"<",
    b">": b"<=",
    b"<=": b">",
}


def mut_invert_if_else(s: str, rng: random.Random) -> str | None:
    """Invert if/else with proper operator negation (De Morgan-aware).

    Unlike :func:`mut_swap_if_else` which wraps in ``!()``,  this
    mutator directly inverts the comparison operator::

        if (a == b) { A } else { B }  →  if (a != b) { B } else { A }

    MSVC6 emits ``je`` vs ``jne`` depending on the condition polarity.
    Swapping the operator *and* the bodies produces semantically
    identical code but forces the opposite branch prediction layout
    and jump instruction.
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, _QUERY_IF_ELSE_FULL, rng)
    if caps is None:
        return None

    op_node = caps["op"]
    op_text = b_source[op_node.start_byte : op_node.end_byte]
    inverted_op = _INVERT_OP.get(op_text)
    if not inverted_op:
        return None

    left = b_source[caps["left"].start_byte : caps["left"].end_byte]
    right = b_source[caps["right"].start_byte : caps["right"].end_byte]
    cons = b_source[caps["cons"].start_byte : caps["cons"].end_byte]
    alt = b_source[caps["alt"].start_byte : caps["alt"].end_byte]

    # Brace both arms: a bare `else if` lacking its own else re-binds the
    # final else to the inner if (dangling else), flipping outcomes.
    stmt_node = caps["stmt"]
    replacement = (
        b"if ("
        + left
        + b" "
        + inverted_op
        + b" "
        + right
        + b") "
        + brace_block(alt)
        + b" else "
        + brace_block(cons)
    )
    result = b_source[: stmt_node.start_byte] + replacement + b_source[stmt_node.end_byte :]
    return decode_source(result)


# Stack-frame padding sizes tripping MSVC6 push/sub-esp thresholds: 4-byte
# steps test register pushes vs sub esp; 16/32/64 test alloca-style expansion.
_STACK_PAD_SIZES = [4, 8, 12, 16, 20, 24, 32, 48, 64]


def mut_dummy_stack_vars(s: str, rng: random.Random) -> str | None:
    """Inject volatile stack padding to trigger MSVC6 frame strategy changes.

    MSVC6 decides between ``push reg`` (small frame) and ``sub esp, N``
    (larger frame) based on the total size of local variables.  By
    injecting sized ``volatile`` locals we can cross the threshold that
    flips the strategy.

    Unlike :func:`mut_inject_dummy_var` (single ``int``), this injects
    a ``volatile`` local of a specific, randomly-chosen byte size to
    precisely target the push/sub-esp boundary.
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, _QUERY_DUMMY_STACK_VARS, rng)
    if caps is None:
        return None
    body_node = caps["body"]

    pad_id = rng.randint(0, 99)
    pad_name = f"_spad_{pad_id}".encode()
    if pad_name in b_source:
        return None

    size = rng.choice(_STACK_PAD_SIZES)
    insert_pos = int(body_node.start_byte) + 1

    if size == 4:
        decl = b"\n    volatile int " + pad_name + b" = 0;"
        result = b_source[:insert_pos] + decl + b_source[insert_pos:]
        return decode_source(result)

    # The array needs a write (a *statement*) to stay live; C89 rejects it
    # before the block's declarations. Declaration at top, write after the
    # declaration region; insert_pos <= write_pos lets us splice in one pass.
    array_decl = b"\n    volatile char " + pad_name + f"[{size}]".encode() + b";"
    write = b"\n    " + pad_name + b"[0] = 0;"
    write_pos = statement_region_start(body_node)
    result = (
        b_source[:insert_pos]
        + array_decl
        + b_source[insert_pos:write_pos]
        + write
        + b_source[write_pos:]
    )
    return decode_source(result)


# --- Register pressure manipulation ---


def mut_inject_dummy_registers(s: str, rng: random.Random) -> str | None:
    """Inject ``register int`` declarations to consume volatile registers.

    MSVC6 honours the ``register`` keyword and will allocate the
    requested variables into the volatile registers (eax, ecx, edx)
    first.  By injecting 1-3 dummy ``register int`` locals at the top
    of a function body we force subsequent real variables into
    callee-saved registers (esi, edi, ebx), which changes the
    prologue/epilogue push/pop sequence and overall code layout.

    The count is randomised (1-3) so the GA can explore different
    register pressure levels.
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, _QUERY_INJECT_DUMMY_REGISTERS, rng)
    if caps is None:
        return None
    body_node = caps["body"]

    count = rng.randint(1, 3)
    decls: list[bytes] = []
    joined_decls = b""
    for _ in range(count):
        reg_id = rng.randint(0, 99)
        name = f"_dummy_reg_{reg_id}".encode()
        if name in b_source:
            return None
        if name in joined_decls:
            return None
        decl = b"\n    register int " + name + b" = 0;"
        decls.append(decl)
        joined_decls += decl

    insert_pos = body_node.start_byte + 1
    payload = b"".join(decls)
    result = b_source[:insert_pos] + payload + b_source[insert_pos:]
    return decode_source(result)


def mut_extract_complex_args(s: str, rng: random.Random) -> str | None:
    """Extract nested calls or complex expressions from function arguments.

    When MSVC6 sees ``foo(a, bar(b))``, it folds the inner call's result
    directly into the ``push`` sequence for the outer call.  This can
    produce interleaved ``lea``/``mov``/``push`` patterns that differ
    from the target.

    Extracting into a temp var forces explicit right-to-left evaluation::

        foo(a, bar(b))  →  int _t42 = bar(b); foo(a, _t42);

    Targets both nested function calls and binary-expression arguments
    (e.g. ``ptr + offset``).
    """
    b_source = encode_source(s)
    if b"(" not in b_source:
        return None
    tree = parse_c_ast(b_source)

    candidates: list[tuple[ts.Node, ts.Node]] = []

    nc_cursor = query_cursor(_QUERY_NESTED_CALL_ARG)
    for m in nc_cursor.matches(tree.root_node):
        caps_raw = m[1]
        candidates.append((caps_raw["stmt"][0], caps_raw["inner_call"][0]))

    ca_cursor = query_cursor(_QUERY_COMPLEX_ARG)
    for m in ca_cursor.matches(tree.root_node):
        caps_raw = m[1]
        arg_node = caps_raw["arg"][0]
        if arg_node.end_byte - arg_node.start_byte > 6:  # skip trivial like "a + 1"
            candidates.append((caps_raw["stmt"][0], arg_node))

    if not candidates:
        return None

    call_node, extract_node = rng.choice(candidates)
    extract_text = b_source[extract_node.start_byte : extract_node.end_byte]

    # The query captures the call, but the temp assignment goes BEFORE the
    # enclosing statement: splicing at the call turns `return g(a, h(b, c));`
    # into `return _t = h(b, c); g(a, _t);`, changing the return value and
    # killing the outer call. Only expression and return statements are
    # handled; everything else is skipped.
    stmt = call_node
    while stmt.parent is not None:
        parent = stmt.parent
        if parent.type in ("expression_statement", "return_statement"):
            stmt = parent
            break
        if parent.type == "compound_statement":
            break
        stmt = parent
    if stmt.type not in ("expression_statement", "return_statement"):
        return None

    var_id = rng.randint(0, 999)
    var_name = f"_t{var_id}".encode()
    if var_name in b_source:
        return None

    # Walk up from stmt directly (same AST) instead of re-parsing via find_function_body_insert_pos.
    insert_pos: int | None = None
    cur: ts.Node | None = stmt
    while cur is not None:
        if cur.type == "compound_statement":
            cur_parent = cur.parent
            if cur_parent is not None and cur_parent.type == "function_definition":
                insert_pos = int(cur.start_byte) + 1
                break
        cur = cur.parent

    hoisted_decl = b"\n    int " + var_name + b";"
    new_stmt = (
        b_source[stmt.start_byte : extract_node.start_byte]
        + var_name
        + b_source[extract_node.end_byte : stmt.end_byte]
    )
    replacement = var_name + b" = " + extract_text + b";\n    " + new_stmt
    result = _hoist_and_replace(
        b_source,
        insert_pos,
        hoisted_decl,
        stmt.start_byte,
        stmt.end_byte,
        replacement,
    )
    return decode_source(result) if result is not None else None


def mut_hoist_repeated_deref(s: str, rng: random.Random) -> str | None:
    """Hoist a repeated absolute-pointer deref into a kept-live local.

    ``*(T *)0x415880`` used N times compiles to N memory re-reads; assigning
    it to a local once keeps the pointer live, which is the MSVC6 codegen
    for a global-pointer variable tested by truthiness (``mov eax,[mem];
    test eax,eax``).  Campaign finding: the register-only NEAR_MATCHING gap
    on smygb 0x401370 (100% mnemonic match, 21 register diffs) needs exactly
    this shape change — a shared ``p`` local reused across blocks keeps one
    register, while the target keeps the object pointer live in another.
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, _QUERY_HOIST_REPEATED_DEREF, rng)
    if caps is None:
        return None
    body_node = caps["body"]
    body_start, body_end = body_node.start_byte, body_node.end_byte
    # AST offsets are UTF-8 bytes: slice BYTES, not str (a str slice shifts
    # one index per earlier multibyte char, e.g. `é` in a comment, garbling
    # the splice).
    body_bytes = b_source[body_start:body_end]
    if b"0x" not in body_bytes:
        return None

    occurrences = list(_DEREF_PTR_ADDR_RE.finditer(body_bytes))
    if len(occurrences) < 2:
        return None
    by_addr: dict[bytes, list[re.Match[bytes]]] = {}
    for m in occurrences:
        addr_m = _HEX_ADDR_TAIL_RE.search(m.group(0))
        if addr_m is None:
            continue
        by_addr.setdefault(addr_m.group(0), []).append(m)
    if not by_addr:
        return None
    _addr, ms = max(by_addr.items(), key=lambda kv: len(kv[1]))
    if len(ms) < 2:
        return None
    first_expr = ms[0].group(0)
    local_name_b = f"_ptr{rng.randint(0, 99)}".encode()
    decl = b"void *" + local_name_b + b" = " + first_expr + b";"
    # Replace EVERY occurrence (including the first) with the local name:
    # the declaration above carries the original expression.
    parts: list[bytes] = []
    pos = 0
    for m in ms:
        parts.append(body_bytes[pos : m.start()])
        parts.append(local_name_b)
        pos = m.end()
    parts.append(body_bytes[pos:])
    new_body = b"".join(parts)
    insert_at = new_body.find(b"{") + 1
    if insert_at <= 0:
        return None
    new_body = new_body[:insert_at] + b"\n    " + decl + new_body[insert_at:]
    return decode_source(b_source[:body_start] + new_body + b_source[body_end:])


#: Function-level codegen pragmas; they stay with the body across
#: preamble/body splits so pragma mutations can find, add, and remove them (a
#: removed pragma must not linger in the preamble, unseen by mutations).
