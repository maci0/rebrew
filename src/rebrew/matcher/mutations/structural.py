"""structural.py — MSVC6-targeted structural mutation operators.

Control-flow/branch inversion, stack-frame manipulation, instruction folding,
zero-extension/register clearing, and register-pressure fuzzing.
"""

from __future__ import annotations

lazy import random
lazy from typing import Any

lazy import tree_sitter as ts

from rebrew.matcher.ast_engine import C_LANGUAGE, decode_source, encode_source, parse_c_ast
from rebrew.matcher.mutations.queries import (
    QUERY_ADD_VOLATILE_INTERMEDIATE,
    QUERY_ARRAY_INDEX,
    QUERY_BYTE_CAST,
    QUERY_BYTE_LOCAL_DECL,
    QUERY_BYTE_TYPE_DECL,
    QUERY_CONDITIONAL,
    QUERY_DEREF_PTR_ADD,
    QUERY_IF_STMT,
    QUERY_INIT_DECLARATION,
    QUERY_INJECT_DUMMY_ARRAY,
    QUERY_INJECT_DUMMY_VAR,
    QUERY_NEGATED_COMPARISON,
    QUERY_PLAIN_CALL,
    QUERY_REGISTER_DECL,
    QUERY_SCOPE_VARIABLE,
    QUERY_SUBSCRIPT_SCALED,
    QUERY_WHILE_LOOP,
    LazyQuery,
)
lazy from rebrew.matcher.mutations.runtime import (
    apply_query_once,
    cap_bytes,
    capture,
    case_value_text,
    decode_changed,
    find_function_body_insert_pos,
    first_caps,
    grouped_bytes,
    operand_bytes,
    pick_match,
    query_cursor,
    under_postfix,
)
lazy from rebrew.matcher.mutations.runtime import (
    hoist_and_replace as _hoist_and_replace,
)
lazy from rebrew.utils import parse_c_integer_literal

# --- Control flow & branch inversion ---


def mut_while_to_goto_loop(s: str, rng: random.Random) -> str | None:
    """Rewrite while(cond) { body } to goto-based loop with explicit jumps.

    Forces MSVC6 to emit different branch/fall-through layouts.
    Output:
        loop_N:
          if (!(cond)) goto end_N;
          body
          goto loop_N;
        end_N:
              ;
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_WHILE_LOOP, rng)
    if caps is None:
        return None

    cond = b_source[caps["cond"].start_byte : caps["cond"].end_byte]
    body_node = caps["body"]
    # Brace-stripping below assumes a compound body; a single statement
    # (while (c) x++;) would lose its first/last chars (x++; → ++).
    if body_node.type != "compound_statement":
        return None
    body = b_source[body_node.start_byte : body_node.end_byte]

    cond_inner = cond
    if cond_inner.startswith(b"(") and cond_inner.endswith(b")"):
        cond_inner = cond_inner[1:-1]

    label_id = rng.randint(0, 999)
    loop_label = f"_loop_{label_id}".encode()
    end_label = f"_end_{label_id}".encode()

    if loop_label in b_source or end_label in b_source:
        return None

    inner = body[1:-1]  # strip { }

    replacement = (
        loop_label
        + b":\n    "
        + b"if (!("
        + cond_inner.strip()
        + b")) goto "
        + end_label
        + b";\n    "
        + inner.strip()
        + b"\n    "
        + b"goto "
        + loop_label
        + b";\n    "
        + end_label
        + b": ;"
    )

    result = b_source[: caps["stmt"].start_byte] + replacement + b_source[caps["stmt"].end_byte :]
    return decode_source(result)


# --- Stack frame manipulation ---


def _inject_dummy_decl(
    s: str, rng: random.Random, query: Any, prefix: bytes, sizes: tuple[int, ...] = ()
) -> str | None:
    b_source = encode_source(s)
    caps = pick_match(b_source, query, rng)
    if caps is None:
        return None
    name = prefix + str(rng.randint(0, 99)).encode("ascii")
    if name in b_source:
        return None
    insert_pos = caps["body"].start_byte + 1
    if sizes:
        decl = b"\n    char " + name + f"[{rng.choice(sizes)}];".encode("ascii")
    else:
        decl = b"\n    int " + name + b";"
    return decode_source(b_source[:insert_pos] + decl + b_source[insert_pos:])


def mut_inject_dummy_var(s: str, rng: random.Random) -> str | None:
    """Inject an unused local variable to change stack frame allocation.

    Adding locals can switch MSVC6 between push ecx (small frame)
    and sub esp, N (larger frame).
    """
    return _inject_dummy_decl(s, rng, QUERY_INJECT_DUMMY_VAR, b"_dummy_")


def mut_inject_dummy_array(s: str, rng: random.Random) -> str | None:
    """Inject an unused char array to push past stack alignment thresholds.

    MSVC6 changes stack allocation strategy at certain byte boundaries.
    """
    return _inject_dummy_decl(s, rng, QUERY_INJECT_DUMMY_ARRAY, b"_pad_", (4, 8, 12, 16))


def mut_scope_variable(s: str, rng: random.Random) -> str | None:
    """Move a local variable declaration into a nested block scope.

    MSVC6 allocates stack space differently for block-scoped variables.
    Wraps the declaration + its first usage in a bare { } block.
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_SCOPE_VARIABLE, rng)
    if caps is None:
        return None

    d1 = caps["d1"]
    next_stmt = caps["next_stmt"]

    d1_text = b_source[d1.start_byte : d1.end_byte]
    next_text = b_source[next_stmt.start_byte : next_stmt.end_byte]

    replacement = b"{\n        " + d1_text + b"\n        " + next_text + b"\n    }"
    result = b_source[: d1.start_byte] + replacement + b_source[next_stmt.end_byte :]
    return decode_source(result)


# --- Instruction folding (lea vs. arithmetic) ---


def mut_array_to_ptr_arith(s: str, rng: random.Random) -> str | None:
    """Rewrite p[i] to *(p + i).

    Changes whether MSVC6 uses lea for address computation or explicit
    add/shl instructions.
    """
    b_source = encode_source(s)

    def _repl(captures: dict[str, ts.Node]) -> bytes:
        arr = operand_bytes(b_source, captures, "arr")
        idx = operand_bytes(b_source, captures, "idx")
        deref = b"*(" + arr + b" + " + idx + b")"
        return b"(" + deref + b")" if under_postfix(captures["expr"]) else deref

    return decode_changed(apply_query_once(b_source, QUERY_ARRAY_INDEX, _repl, rng), s)


def mut_ptr_arith_to_array(s: str, rng: random.Random) -> str | None:
    """Rewrite *(p + i) to p[i] (inverse of mut_array_to_ptr_arith)."""
    b_source = encode_source(s)

    def _repl(captures: dict[str, ts.Node]) -> bytes:
        ptr = operand_bytes(b_source, captures, "ptr")
        idx = cap_bytes(b_source, captures, "idx")
        return ptr + b"[" + idx + b"]"

    return decode_changed(apply_query_once(b_source, QUERY_DEREF_PTR_ADD, _repl, rng), s)


def mut_decouple_index_math(s: str, rng: random.Random) -> str | None:
    """Decouple scaled array index to break lea folding.

    Rewrites ``p[i * N]`` to ``int _off_72; p[(_off_72 = i * N, _off_72)]``
    (declaration hoisted to the function top per C89).  The temp is
    genuinely declared and the parenthesized comma-expression preserves the
    index value, so the candidate compiles and stays semantically identical
    — MSVC6 just computes the offset separately instead of folding it into
    a lea.
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_SUBSCRIPT_SCALED, rng)
    if caps is None:
        return None

    expr = caps["expr"]

    arr = b_source[caps["arr"].start_byte : caps["arr"].end_byte]
    idx_left = b_source[caps["idx_left"].start_byte : caps["idx_left"].end_byte]
    idx_right = b_source[caps["idx_right"].start_byte : caps["idx_right"].end_byte]

    off_id = rng.randint(0, 99)
    off_name = f"_off_{off_id}".encode()
    if off_name in b_source:
        return None

    hoisted_decl = b"\n    int " + off_name + b";"
    # (off = i * N, off): valid C comma-expression with the same value as
    # i * N, computed before the subscript is evaluated.
    new_expr = (
        arr + b"[(" + off_name + b" = " + idx_left + b" * " + idx_right + b", " + off_name + b")]"
    )
    result = _hoist_and_replace(
        b_source,
        find_function_body_insert_pos(b_source, expr.start_byte),
        hoisted_decl,
        expr.start_byte,
        expr.end_byte,
        new_expr,
    )
    return decode_source(result) if result is not None else None


# --- Zero-extension & register clearing ---


def mut_preinit_byte_load(s: str, rng: random.Random) -> str | None:
    """Pre-initialize byte-width variable to trigger xor reg, reg pattern.

    Rewrites: char c = *p;  -->  int c = 0; c = *p;
    MSVC6 emits xor eax, eax + mov al, [mem] instead of movzx.
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_BYTE_TYPE_DECL, rng)
    if caps is None:
        return None

    var = b_source[caps["var"].start_byte : caps["var"].end_byte]
    init_expr = b_source[caps["init"].start_byte : caps["init"].end_byte]

    replacement = b"int " + var + b" = 0;\n    " + var + b" = " + init_expr + b";"

    stmt = caps["stmt"]
    result = b_source[: stmt.start_byte] + replacement + b_source[stmt.end_byte :]
    return decode_source(result)


def mut_cast_to_bitmask(s: str, rng: random.Random) -> str | None:
    """Rewrite type casts to explicit bitmask operations.

    (WORD)x  --> (x & 0xFFFF)
    (BYTE)x  --> (x & 0xFF)
    Affects movzx vs. and-masking codegen in MSVC6.
    """
    b_source = encode_source(s)

    _MASK_MAP = {
        b"WORD": b"0xFFFF",
        b"unsigned short": b"0xFFFF",
        b"BYTE": b"0xFF",
        b"unsigned char": b"0xFF",
    }

    def _repl(captures: dict[str, ts.Node]) -> bytes:
        type_text = cap_bytes(b_source, captures, "type")
        val = cap_bytes(b_source, captures, "val")
        mask = _MASK_MAP.get(type_text.strip())
        if mask is None:
            return cap_bytes(b_source, captures, "expr")
        return b"((" + val + b") & " + mask + b")"

    return decode_changed(apply_query_once(b_source, QUERY_BYTE_CAST, _repl, rng), s)


# --- Register pressure fuzzing ---

_QUERY_ALL_DECLARATIONS = LazyQuery(C_LANGUAGE, "(declaration) @decl")


def mut_swap_register_keywords(s: str, rng: random.Random) -> str | None:
    """Swap register keyword between two local variable declarations.

    In MSVC6, the order of register-annotated declarations directly maps
    to register allocation (first=ESI, second=EDI, third=EBX).
    Moving register from one var to another changes allocation.
    """
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)

    cursor_all = query_cursor(_QUERY_ALL_DECLARATIONS)
    all_decls = cursor_all.matches(tree.root_node)

    if len(all_decls) < 2:
        return None

    reg_decls = []
    non_reg_decls = []
    for m in all_decls:
        caps = first_caps(m[1])
        decl_node = caps["decl"]
        text = b_source[decl_node.start_byte : decl_node.end_byte]
        if b"register " in text:
            reg_decls.append(decl_node)
        elif text.strip().startswith(
            (
                b"int ",
                b"char ",
                b"short ",
                b"long ",
                b"unsigned ",
                b"signed ",
                b"DWORD ",
                b"BOOL ",
                b"BYTE ",
                b"WORD ",
            )
        ):
            non_reg_decls.append(decl_node)

    if not reg_decls or not non_reg_decls:
        return None

    reg_node = rng.choice(reg_decls)
    non_reg_node = rng.choice(non_reg_decls)

    reg_text = b_source[reg_node.start_byte : reg_node.end_byte]
    non_reg_text = b_source[non_reg_node.start_byte : non_reg_node.end_byte]

    new_reg_text = reg_text.replace(b"register ", b"", 1)
    new_non_reg_text = b"register " + non_reg_text

    if reg_node.start_byte > non_reg_node.start_byte:
        result = (
            b_source[: non_reg_node.start_byte]
            + new_non_reg_text
            + b_source[non_reg_node.end_byte : reg_node.start_byte]
            + new_reg_text
            + b_source[reg_node.end_byte :]
        )
    else:
        result = (
            b_source[: reg_node.start_byte]
            + new_reg_text
            + b_source[reg_node.end_byte : non_reg_node.start_byte]
            + new_non_reg_text
            + b_source[non_reg_node.end_byte :]
        )

    return decode_source(result)


def mut_add_volatile_intermediate(s: str, rng: random.Random) -> str | None:
    """Wrap an assignment RHS in a volatile temporary to force stack spill.

    x = a + b;  -->  volatile int _t_N;  (hoisted to function top)
                     _t_N = a + b; x = _t_N;  (inline)

    C89-safe: declaration is hoisted to the function body top.
    Forces MSVC6 to spill the intermediate to the stack, freeing up
    registers for the main computation path.
    """
    b_source = encode_source(s)
    caps = pick_match(b_source, QUERY_ADD_VOLATILE_INTERMEDIATE, rng)
    if caps is None:
        return None

    var = b_source[caps["var"].start_byte : caps["var"].end_byte]
    rhs = b_source[caps["rhs"].start_byte : caps["rhs"].end_byte]
    stmt = caps["stmt"]

    tmp_id = rng.randint(0, 99)
    tmp_name = f"_t_{tmp_id}".encode()
    if tmp_name in b_source:
        return None

    hoisted_decl = b"\n    volatile int " + tmp_name + b";"
    inline_replacement = tmp_name + b" = " + rhs + b";\n    " + var + b" = " + tmp_name + b";"
    result = _hoist_and_replace(
        b_source,
        find_function_body_insert_pos(b_source, stmt.start_byte),
        hoisted_decl,
        stmt.start_byte,
        stmt.end_byte,
        inline_replacement,
    )
    return decode_source(result) if result is not None else None


def mut_reorder_register_vars(s: str, rng: random.Random) -> str | None:
    """Reorder register-annotated variable declarations.

    MSVC6 assigns registers in declaration order:
      first register var → ESI, second → EDI, third → EBX.
    Permuting them directly controls register allocation.
    """
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)

    cursor = query_cursor(QUERY_REGISTER_DECL)
    matches = cursor.matches(tree.root_node)

    reg_nodes: list[ts.Node] = []
    for m in matches:
        caps = first_caps(m[1])
        reg_nodes.append(caps["stmt"])

    if len(reg_nodes) < 2:
        return None

    idx = rng.randint(0, len(reg_nodes) - 2)
    n1 = reg_nodes[idx]
    n2 = reg_nodes[idx + 1]

    n1_text = b_source[n1.start_byte : n1.end_byte]
    n2_text = b_source[n2.start_byte : n2.end_byte]
    mid_text = b_source[n1.end_byte : n2.start_byte]
    if mid_text.strip():
        # Swap only ADJACENT declarations: with an intervening use
        # (`register int a = 0; use(a); register int b = 0;`) the moved
        # declaration lands after the use (undeclared identifier, wasted
        # compile).
        return None

    result = b_source[: n1.start_byte] + n2_text + mid_text + n1_text + b_source[n2.end_byte :]
    return decode_source(result)


# ---------------------------------------------------------------------------
# Switch statement mutations (MSVC6 comparison chain codegen)
# ---------------------------------------------------------------------------

_QUERY_SWITCH_STMT = LazyQuery(
    C_LANGUAGE,
    "(switch_statement condition: (parenthesized_expression) @cond body: (compound_statement) @body) @stmt",
)


def _pick_switch_caps(tree: ts.Tree, rng: random.Random) -> dict[str, Any] | None:
    """Captures of one randomly chosen ``switch_statement``, or None if there is none."""
    matches = query_cursor(_QUERY_SWITCH_STMT).matches(tree.root_node)
    if not matches:
        return None
    _, caps = rng.choice(matches)
    return caps


#: Expressions that may change state, so evaluating one twice is not evaluating it once.
_SIDE_EFFECT_TYPES = frozenset(
    {"call_expression", "assignment_expression", "update_expression", "comma_expression"}
)


def _may_have_side_effects(node: ts.Node) -> bool:
    """True when *node* or any subexpression may change state (a call counts)."""
    return node.type in _SIDE_EFFECT_TYPES or any(
        _may_have_side_effects(child) for child in node.named_children
    )


def _ends_case(case_node: ts.Node) -> bool:
    """True when the ``case_statement``'s last statement leaves the switch (no fallthrough)."""
    last = case_node.named_children[-1] if case_node.named_children else None
    return last is not None and last.type in ("break_statement", "return_statement")


def mut_reorder_switch_cases(s: str, rng: random.Random) -> str | None:
    """Swap two case clauses within a switch statement.

    MSVC6 generates comparison chains for sparse case values (e.g. Windows
    message IDs) in **source order**.  Reordering cases directly changes
    the cmp/je/jne branch tree layout.  Returns None when either clause
    falls through or is reached by a fallthrough: moving it would change
    what its value runs.
    """
    b_source = encode_source(s)
    if not _QUERY_SWITCH_STMT.may_match(b_source):
        return None
    tree = parse_c_ast(b_source)
    caps = _pick_switch_caps(tree, rng)
    if caps is None:
        return None

    body_node = caps["body"][0]

    clauses = [c for c in body_node.children if c.type == "case_statement"]
    case_nodes = [c for c in clauses if c.children and c.children[0].type == "case"]
    if len(case_nodes) < 2:
        return None

    i, j = rng.sample(range(len(case_nodes)), 2)
    n1 = case_nodes[i]
    n2 = case_nodes[j]
    if n1.start_byte > n2.start_byte:
        n1, n2 = n2, n1
    for node in (n1, n2):
        at = clauses.index(node)
        if not _ends_case(node) or (at > 0 and not _ends_case(clauses[at - 1])):
            return None

    n1_text = b_source[n1.start_byte : n1.end_byte]
    n2_text = b_source[n2.start_byte : n2.end_byte]

    result = (
        b_source[: n1.start_byte]
        + n2_text
        + b_source[n1.end_byte : n2.start_byte]
        + n1_text
        + b_source[n2.end_byte :]
    )
    return decode_source(result)


def _pick_pure_switch(
    s: str, rng: random.Random
) -> tuple[bytes, ts.Node, ts.Node, ts.Node, bytes] | None:
    """Pick a switch whose condition has no side effects, returning ``(b_source, stmt, cond_node, body, cond_text)``."""
    b_source = encode_source(s)
    if not _QUERY_SWITCH_STMT.may_match(b_source):
        return None
    caps = _pick_switch_caps(parse_c_ast(b_source), rng)
    if caps is None:
        return None
    stmt_node = caps["stmt"][0]
    cond_node = caps["cond"][0]
    body_node = caps["body"][0]
    cond = cond_node.named_children[0]
    # Rewrites evaluate the condition once per comparison.
    if _may_have_side_effects(cond):
        return None
    return b_source, stmt_node, cond_node, body_node, grouped_bytes(b_source, cond)


#: A case's last statement of one of these types leaves it without falling into the next.
_CASE_EXITS = frozenset({"break_statement", "return_statement", "continue_statement"})
#: Statements a ``break`` inside of leaves, rather than the switch around them.
_BREAK_TARGETS = frozenset({"switch_statement", "while_statement", "for_statement", "do_statement"})


def _breaks_switch(node: ts.Node) -> bool:
    """True when *node* is or holds a ``break`` that leaves the enclosing switch."""
    if node.type == "break_statement":
        return True
    return node.type not in _BREAK_TARGETS and any(
        _breaks_switch(child) for child in node.named_children
    )


def mut_switch_to_if_chain(s: str, rng: random.Random) -> str | None:
    """Convert a switch/case statement to an if/else if chain.

    MSVC6 generates fundamentally different code for if/else if vs switch:
    switch uses a comparison chain with subtraction-based dispatch;
    if/else if uses direct comparisons.  This mutation explores that
    alternate codegen path.  Stacked labels (``case 1: case 2:``) share one
    branch.  Returns None when the condition may have side effects (the chain
    evaluates it once per comparison), when a case falls into the next one,
    or when a ``break`` other than a case's last statement leaves the switch:
    in the chain it would leave an enclosing loop instead.
    """
    picked = _pick_pure_switch(s, rng)
    if picked is None:
        return None
    b_source, stmt_node, _cond_node, body_node, cond_text = picked
    cases = [child for child in body_node.named_children if child.type != "comment"]
    if not cases or any(case.type != "case_statement" for case in cases):
        return None  # a statement before the first label

    branches: list[bytes] = []
    default_body: bytes | None = None
    values: list[bytes] = []
    is_default = False
    for idx, case in enumerate(cases):
        if case.children[0].type == "default":
            is_default = True
        else:
            value = case_value_text(b_source, case)
            if value is None:
                return None
            values.append(value)
        colon = next(i for i, sub in enumerate(case.children) if sub.type == ":")
        stmts = [sub for sub in case.children[colon + 1 :] if sub.is_named]
        code = [sub for sub in stmts if sub.type != "comment"]
        if not code and idx < len(cases) - 1:
            continue  # a stacked label: it shares the next case's statements
        if code and code[-1].type == "break_statement":
            stmts.remove(code[-1])
            code.pop()
        elif idx < len(cases) - 1 and code[-1].type not in _CASE_EXITS:
            return None  # falls into the next case
        if any(_breaks_switch(sub) for sub in code):
            return None
        text = b"\n        ".join(b_source[sub.start_byte : sub.end_byte] for sub in stmts)
        body = b" {\n        " + (text or b"/* empty */") + b"\n    }"
        if is_default:
            default_body = body
        else:
            test = b" || ".join(cond_text + b" == " + value for value in values)
            branches.append(b"if (" + test + b")" + body)
        values = []
        is_default = False

    if not branches:
        return None
    if default_body is not None:
        branches.append(default_body.lstrip())
    replacement = b" else ".join(branches)
    result = b_source[: stmt_node.start_byte] + replacement + b_source[stmt_node.end_byte :]
    return decode_source(result)


def _partition_switch_cases(
    body_node: ts.Node,
) -> tuple[list[ts.Node], ts.Node | None, ts.Node | None, int]:
    """Partition switch body into ``(case_nodes, default_node, before_default, default_idx)``."""
    case_nodes: list[ts.Node] = []
    default_node: ts.Node | None = None
    before_default: ts.Node | None = None
    default_idx = -1
    case_idx = 0
    for child in body_node.children:
        if child.type != "case_statement":
            continue
        if child.children and child.children[0].type == "default":
            default_node = child
            before_default = case_nodes[-1] if case_nodes else None
            default_idx = case_idx
        else:
            case_nodes.append(child)
        case_idx += 1
    return case_nodes, default_node, before_default, default_idx


def mut_split_switch(s: str, rng: random.Random) -> str | None:
    """Split a switch into two nested switches guarded by a range check.

    Rewrites ``switch(x) { case A: ...; case B: ...; case C: ...; }``
    into ``if (x <= B) { switch(x) { case A: ...; case B: ...; } }
    else { switch(x) { case C: ...; } }``

    This forces a two-level dispatch which can match binaries where the
    original code used nested message handling or where MSVC6 internally
    split the comparison tree at a different pivot.  The default goes into
    both halves.  Returns None unless the case values are integer literals in
    ascending order and no case falls through across the split or into or
    out of the default, or when the condition may have side effects.
    """
    picked = _pick_pure_switch(s, rng)
    if picked is None:
        return None
    b_source, stmt_node, cond_node, body_node, cond_text = picked
    switch_head = b"switch " + b_source[cond_node.start_byte : cond_node.end_byte]

    case_nodes, default_node, before_default, _ = _partition_switch_cases(body_node)
    if len(case_nodes) < 3:
        return None

    # The ``<=`` pivot holds only for integer case values in ascending order.
    texts: list[bytes] = []
    values: list[int] = []
    for case in case_nodes:
        text = case_value_text(b_source, case) or b""
        try:
            values.append(parse_c_integer_literal(decode_source(text).strip("()")))
        except ValueError:
            return None
        texts.append(text)
    if values != sorted(set(values)):
        return None

    split_idx = rng.randint(1, len(case_nodes) - 1)
    left_cases = case_nodes[:split_idx]
    right_cases = case_nodes[split_idx:]
    # A fallthrough across the split, or into or out of a moved default, loses its target.
    if not _ends_case(left_cases[-1]):
        return None

    left_body = b"\n    ".join(b_source[c.start_byte : c.end_byte] for c in left_cases)
    right_body = b"\n    ".join(b_source[c.start_byte : c.end_byte] for c in right_cases)

    if default_node is not None:
        if not _ends_case(default_node) or (
            before_default is not None and not _ends_case(before_default)
        ):
            return None
        # Values on either side of the pivot that match no case still reach the default.
        default_text = b_source[default_node.start_byte : default_node.end_byte]
        left_body += b"\n    " + default_text
        right_body += b"\n    " + default_text

    replacement = (
        b"if (" + cond_text + b" <= " + texts[split_idx - 1] + b") {\n"
        b"    " + switch_head + b" {\n    " + left_body + b"\n    }\n"
        b"} else {\n"
        b"    " + switch_head + b" {\n    " + right_body + b"\n    }\n"
        b"}"
    )

    result = b_source[: stmt_node.start_byte] + replacement + b_source[stmt_node.end_byte :]
    return decode_source(result)


def mut_move_switch_default(s: str, rng: random.Random) -> str | None:
    """Move the default clause to the top or bottom of a switch body.

    Default position affects fallthrough and the 'else' branch of
    MSVC6's comparison chain.  Moving it changes whether the default
    path is the first or last jne target.
    """
    b_source = encode_source(s)
    if not _QUERY_SWITCH_STMT.may_match(b_source):
        return None
    tree = parse_c_ast(b_source)
    caps = _pick_switch_caps(tree, rng)
    if caps is None:
        return None

    body_node = caps["body"][0]
    case_nodes, default_node, _, default_idx = _partition_switch_cases(body_node)
    if default_node is None or not case_nodes:
        return None

    new_order = case_nodes + [default_node] if default_idx == 0 else [default_node] + case_nodes

    open_brace = b_source[body_node.start_byte : body_node.start_byte + 1]
    close_brace = b_source[body_node.end_byte - 1 : body_node.end_byte]
    indent = b"\n    "
    new_body = (
        open_brace
        + indent
        + indent.join(b_source[c.start_byte : c.end_byte] for c in new_order)
        + b"\n"
        + close_brace
    )
    return decode_source(
        b_source[: body_node.start_byte] + new_body + b_source[body_node.end_byte :]
    )


# --- Control flow & switch edge cases ---


def mut_if_chain_to_switch(s: str, rng: random.Random) -> str | None:
    """Convert an if/else-if equality chain into a switch statement."""
    b_source = encode_source(s)
    if not QUERY_IF_STMT.may_match(b_source) or b"==" not in b_source:
        return None

    tree = parse_c_ast(b_source)
    cursor = query_cursor(QUERY_IF_STMT)
    matches = cursor.matches(tree.root_node)

    valid_chains = []

    for match in matches:
        if_node = capture(match, "if_stmt")
        if isinstance(if_node, list):
            if_node = if_node[0]
        if not if_node:
            continue

        if if_node.parent and if_node.parent.type == "else_clause":
            continue

        chain_var = None
        cases = []
        current_if = if_node
        default_body = None

        valid = True
        while current_if:
            if current_if.type != "if_statement":
                default_body = b_source[current_if.start_byte : current_if.end_byte]
                break

            cond = current_if.child_by_field_name("condition")
            if not cond or cond.type != "parenthesized_expression":
                valid = False
                break
            bin_expr = cond.child(1)
            if not bin_expr or bin_expr.type != "binary_expression":
                valid = False
                break
            op = bin_expr.child_by_field_name("operator")
            if not op or b_source[op.start_byte : op.end_byte] != b"==":
                valid = False
                break
            left = bin_expr.child_by_field_name("left")
            right = bin_expr.child_by_field_name("right")
            if not left or left.type != "identifier":
                valid = False
                break

            var_name = b_source[left.start_byte : left.end_byte]
            val_text = b_source[right.start_byte : right.end_byte]

            if chain_var is None:
                chain_var = var_name
            elif chain_var != var_name:
                valid = False
                break

            consequence = current_if.child_by_field_name("consequence")
            cases.append((val_text, consequence))

            alt = current_if.child_by_field_name("alternative")
            if not alt:
                break

            next_stmt = alt.child(1)
            if not next_stmt:
                break
            current_if = next_stmt

        if valid and len(cases) >= 2 and chain_var:
            valid_chains.append((if_node, chain_var, cases, default_body))

    if not valid_chains:
        return None

    target_if, chain_var, cases, default_body = rng.choice(valid_chains)

    parts: list[bytes] = [b"switch (" + chain_var + b") {\n"]
    for val, body_node in cases:
        body_text = b_source[body_node.start_byte : body_node.end_byte]
        if body_node.type == "compound_statement":
            inner = body_text[1:-1].strip()
            parts.append(
                b"    case " + val + b": {\n        " + inner + b"\n        break;\n    }\n"
            )
        else:
            parts.append(b"    case " + val + b":\n        " + body_text + b"\n        break;\n")

    if default_body:
        if default_body.startswith(b"{"):
            inner = default_body[1:-1].strip()
            parts.append(b"    default: {\n        " + inner + b"\n        break;\n    }\n")
        else:
            parts.append(b"    default:\n        " + default_body + b"\n        break;\n")

    parts.append(b"}")
    out = b"".join(parts)

    end_byte = target_if.end_byte
    start = target_if.start_byte
    return decode_source(b_source[:start] + out + b_source[end_byte:])


def mut_switch_add_explicit_default(s: str, rng: random.Random) -> str | None:
    """Add an explicit default case to a switch that lacks one."""
    b_source = encode_source(s)
    if not _QUERY_SWITCH_STMT.may_match(b_source):
        return None

    tree = parse_c_ast(b_source)
    cursor = query_cursor(_QUERY_SWITCH_STMT)
    matches = cursor.matches(tree.root_node)

    valid_switches = []
    for match in matches:
        switch = capture(match, "stmt")
        if isinstance(switch, list):
            switch = switch[0]
        if not switch:
            continue

        body = switch.child_by_field_name("body")
        if not body or body.type != "compound_statement":
            continue

        has_default = False
        cases = []
        for child in body.children:
            if child.type == "case_statement":
                if any(c.type == "default" for c in child.children):
                    has_default = True
                    break
                cases.append(child)

        if not has_default and cases:
            valid_switches.append(body)

    if not valid_switches:
        return None

    target_body = rng.choice(valid_switches)
    end_idx = target_body.end_byte - 1

    stmt = rng.choice([b"break;", b"return;"])
    injection = b"\n    default:\n        " + stmt + b"\n"

    return decode_source(b_source[:end_idx] + injection + b_source[end_idx:])


def mut_wrap_in_else(s: str, rng: random.Random) -> str | None:
    """Wrap statements after an early-exit if into an else block."""
    b_source = encode_source(s)
    if not QUERY_IF_STMT.may_match(b_source):
        return None

    tree = parse_c_ast(b_source)
    cursor = query_cursor(QUERY_IF_STMT)
    matches = cursor.matches(tree.root_node)

    valid_ifs = []

    def contains_early_exit(node: ts.Node) -> bool:
        if node.type in (
            "return_statement",
            "goto_statement",
            "break_statement",
            "continue_statement",
        ):
            return True
        return node.type == "compound_statement" and any(
            contains_early_exit(child) for child in node.children
        )

    for match in matches:
        if_stmt = capture(match, "if_stmt")
        if isinstance(if_stmt, list):
            if_stmt = if_stmt[0]
        if not if_stmt:
            continue

        if if_stmt.child_by_field_name("alternative"):
            continue

        conseq = if_stmt.child_by_field_name("consequence")
        if not conseq:
            continue

        if not contains_early_exit(conseq):
            continue

        sibling = if_stmt.next_named_sibling
        if not sibling:
            continue

        valid_ifs.append((if_stmt, sibling))

    if not valid_ifs:
        return None

    target_if, _target_sibling = rng.choice(valid_ifs)

    parent = target_if.parent
    if not parent or parent.type != "compound_statement":
        return None

    start_byte = target_if.end_byte
    last_child = parent.children[-2]
    end_byte = last_child.end_byte

    if start_byte >= end_byte:
        return None

    rest_of_block = b_source[start_byte:end_byte].strip()
    if not rest_of_block:
        return None

    replacement = b" else {\n    " + rest_of_block + b"\n}"

    return decode_source(b_source[:start_byte] + replacement + b_source[end_byte:])


def mut_switch_break_to_return(s: str, rng: random.Random) -> str | None:
    """Replace switch break statements with the trailing return statement."""
    b_source = encode_source(s)
    if not _QUERY_SWITCH_STMT.may_match(b_source):
        return None

    tree = parse_c_ast(b_source)
    cursor = query_cursor(_QUERY_SWITCH_STMT)
    matches = cursor.matches(tree.root_node)

    valid_targets = []

    for match in matches:
        switch = capture(match, "stmt")
        if isinstance(switch, list):
            switch = switch[0]
        if not switch:
            continue

        sibling = switch.next_named_sibling
        if not sibling or sibling.type != "return_statement":
            continue

        ret_text = b_source[sibling.start_byte : sibling.end_byte]

        body = switch.child_by_field_name("body")
        if not body or body.type != "compound_statement":
            continue

        break_nodes: list[ts.Node] = []

        def find_breaks(n: ts.Node, bn: list[ts.Node]) -> None:
            if n.type == "break_statement":
                bn.append(n)
            elif n.type not in (
                "switch_statement",
                "while_statement",
                "for_statement",
                "do_statement",
            ):
                for c in n.children:
                    find_breaks(c, bn)

        find_breaks(body, break_nodes)

        if break_nodes:
            valid_targets.append((switch, ret_text, break_nodes, sibling))

    if not valid_targets:
        return None

    switch, ret_text, breaks, _ret_node = rng.choice(valid_targets)

    out = b_source
    breaks.sort(key=lambda n: n.start_byte, reverse=True)

    for b_node in breaks:
        out = out[: b_node.start_byte] + ret_text + out[b_node.end_byte :]

    return decode_source(out)


# ---------------------------------------------------------------------------
# Lever operators: shapes a real MSVC6 build keys its codegen off
# ---------------------------------------------------------------------------


def _node_text(node: ts.Node, source: bytes) -> str:
    """Decode *node*'s source span."""
    return decode_source(source[node.start_byte : node.end_byte])


def _enclosing_function(node: ts.Node) -> ts.Node | None:
    """The nearest enclosing ``function_definition`` of *node*, or None."""
    parent = node.parent
    while parent is not None:
        if parent.type == "function_definition":
            return parent
        parent = parent.parent
    return None


def _parameter_list_of(func: ts.Node) -> ts.Node | None:
    """The ``parameter_list`` node of *func*, or None.

    Scoped to the declarator, not the whole function: a function-pointer cast
    inside the body carries its own ``parameter_declaration`` nodes, and those
    names are not parameters of this function.
    """
    stack = [func]
    while stack:
        node = stack.pop()
        if node.type == "parameter_list":
            return node
        if node.type == "compound_statement":
            continue
        stack.extend(node.children)
    return None


def _deepest_identifier(node: ts.Node) -> ts.Node | None:
    """The last identifier in *node*'s subtree (the declared name)."""
    found: ts.Node | None = None
    stack = [node]
    while stack:
        node = stack.pop()
        if node.type == "identifier":
            found = node
        stack.extend(node.children)
    return found


def _parameter_names(func: ts.Node, source: bytes) -> set[bytes]:
    """Text of every parameter name *func* declares."""
    params = _parameter_list_of(func)
    if params is None:
        return set()
    names: set[bytes] = set()
    stack = [params]
    while stack:
        node = stack.pop()
        if node.type == "parameter_declaration":
            ident = _deepest_identifier(node)
            if ident is not None:
                names.add(source[ident.start_byte : ident.end_byte])
            continue
        stack.extend(node.children)
    return names


def _identifier_uses(
    func: ts.Node, name: bytes, source: bytes, *, skip: ts.Node | None = None
) -> list[ts.Node]:
    """Every identifier named *name* inside *func*, minus *skip*'s subtree."""
    uses: list[ts.Node] = []
    stack = [func]
    while stack:
        node = stack.pop()
        if (
            skip is not None
            and node.start_byte >= skip.start_byte
            and node.end_byte <= skip.end_byte
        ):
            continue
        if node.type == "identifier" and source[node.start_byte : node.end_byte] == name:
            uses.append(node)
            continue
        stack.extend(node.children)
    return uses


def _splice_uses(source: bytes, uses: list[ts.Node], replacement: bytes) -> bytes:
    """*source* with every use span replaced by *replacement*, in one pass.

    Back-to-front slicing copies the tail per use (O(n·u)); joining the
    untouched spans ascending copies each byte once.
    """
    parts: list[bytes] = []
    prev = 0
    for use in sorted(uses, key=lambda n: n.start_byte):
        parts.append(source[prev : use.start_byte])
        parts.append(replacement)
        prev = use.end_byte
    parts.append(source[prev:])
    return b"".join(parts)


def _is_address_taken(use: ts.Node) -> bool:
    """True when *use* sits under a unary ``&`` (its address escapes)."""
    parent = use.parent
    while parent is not None:
        if parent.type == "unary_expression":
            op = parent.child_by_field_name("operator")
            return op is not None and op.text == b"&"
        if parent.type in ("expression_statement", "declaration", "compound_statement"):
            return False
        parent = parent.parent
    return False


def _is_last_declaration(declaration: ts.Node) -> bool:
    """True when no declaration follows *declaration* in the same block.

    Removing a declaration and leaving a statement behind would put that
    statement ahead of later declarations, which C89 rejects.
    """
    block = declaration.parent
    if block is None:
        return False
    seen = False
    for child in block.children:
        if child.start_byte == declaration.start_byte:
            seen = True
            continue
        if seen and child.type in ("declaration", "type_definition"):
            return False
    return seen


def _first_parameter_reference(init: ts.Node, params: set[bytes], source: bytes) -> bytes | None:
    """The first parameter name *init* references, or None."""
    stack = [init]
    while stack:
        node = stack.pop()
        if node.type == "identifier":
            name = source[node.start_byte : node.end_byte]
            if name in params:
                return name
        stack.extend(node.children)
    return None


def mut_ternary_lift_constant(s: str, rng: random.Random) -> str | None:
    """Lift an equal-armed ternary out of a binary expression.

    ``p + (c ? K : K)`` gives the conditional equal constant arms, which MSVC6
    folds away; the folded form kills the byte's liveness and yields the
    ``xor``-form preamble.  Spelling the same value as
    ``(c) ? (p + K) : (p + K)`` keeps the comparison and the byte live, which
    is the reference's ``and reg,0xff`` preamble shape.  The arms are equal,
    so the rewrite cannot change the result.
    """
    b_source = encode_source(s)
    if not QUERY_CONDITIONAL.may_match(b_source):
        return None
    tree = parse_c_ast(b_source)

    candidates: list[tuple[ts.Node, str, str, str]] = []
    for _idx, caps in query_cursor(QUERY_CONDITIONAL).matches(tree.root_node):
        cond = first_caps(caps).get("cond")
        if cond is None:
            continue
        condition = cond.child_by_field_name("condition")
        consequence = cond.child_by_field_name("consequence")
        alternative = cond.child_by_field_name("alternative")
        if condition is None or consequence is None or alternative is None:
            continue
        if consequence.text != alternative.text:
            continue
        paren = cond.parent
        if paren is None or paren.type != "parenthesized_expression":
            continue
        binary = paren.parent
        if binary is None or binary.type != "binary_expression":
            continue
        left = binary.child_by_field_name("left")
        right = binary.child_by_field_name("right")
        op = binary.child_by_field_name("operator")
        if left is None or right is None or op is None:
            continue
        arm = decode_source(grouped_bytes(b_source, consequence))
        op_txt = _node_text(op, b_source)
        # Operand order is kept: ``K - p`` is not ``p - K``.
        if left.start_byte == paren.start_byte:
            combined = f"({arm} {op_txt} {_node_text(right, b_source)})"
        elif right.start_byte == paren.start_byte:
            combined = f"({_node_text(left, b_source)} {op_txt} {arm})"
        else:
            continue
        candidates.append((binary, _node_text(condition, b_source), op_txt, combined))

    if not candidates:
        return None

    binary, cond_txt, _op_txt, combined = rng.choice(candidates)
    new = f"(({cond_txt}) ? {combined} : {combined})"
    result = b_source[: binary.start_byte] + encode_source(new) + b_source[binary.end_byte :]
    return decode_source(result)


def mut_compare_negate_to_ternary(s: str, rng: random.Random) -> str | None:
    """Rewrite ``-(a != b)`` as ``(a != b ? -1 : 0)``.

    MSVC6 compiles the negated comparison to ``setne`` plus ``neg``, seven
    bytes larger than the fused ``sub``/``neg``/``sbb`` compare-and-negate the
    reference uses.  The ternary spelling reaches the fused form; ``==`` is
    rewritten the same way, ``(a == b ? -1 : 0)``, so the value is unchanged.
    """
    b_source = encode_source(s)
    if b"-" not in b_source or (b"==" not in b_source and b"!=" not in b_source):
        return None
    tree = parse_c_ast(b_source)

    candidates: list[tuple[ts.Node, ts.Node]] = []
    for _idx, caps in query_cursor(QUERY_NEGATED_COMPARISON).matches(tree.root_node):
        cap = first_caps(caps)
        unary = cap.get("un")
        cmp_node = cap.get("cmp")
        if unary is None or cmp_node is None:
            continue
        op = unary.child_by_field_name("operator")
        if op is None or op.text != b"-":
            continue
        cmp_op = cmp_node.child_by_field_name("operator")
        if cmp_op is None or cmp_op.text not in (b"==", b"!="):
            continue
        candidates.append((unary, cmp_node))

    if not candidates:
        return None

    unary, cmp_node = rng.choice(candidates)
    cmp_txt = _node_text(cmp_node, b_source)
    new = f"(({cmp_txt}) ? -1 : 0)"
    result = b_source[: unary.start_byte] + encode_source(new) + b_source[unary.end_byte :]
    return decode_source(result)


def mut_walk_in_parameter(s: str, rng: random.Random) -> str | None:
    """Advance a parameter instead of a local copy of it.

    ``cur = cursor + 0x14; ... cur = cur + 0x14;`` keeps two live ranges over
    one pointer, so MSVC6 spends a callee-saved register on the copy and
    rotates every assignment in the function.  Writing the walk into the
    parameter merges the ranges.  The declaration becomes the first assignment
    and every use of the local becomes the parameter.
    """
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)

    candidates: list[tuple[ts.Node, ts.Node, bytes, bytes, list[ts.Node]]] = []
    for _idx, caps in query_cursor(QUERY_INIT_DECLARATION).matches(tree.root_node):
        cap = first_caps(caps)
        decl = cap.get("decl")
        init = cap.get("init")
        if decl is None or init is None:
            continue
        declaration = decl.parent
        if declaration is None or declaration.type != "declaration":
            continue
        declarator = decl.child_by_field_name("declarator")
        if declarator is None:
            continue
        # A multi-declarator declaration cannot become a single assignment.
        if len([c for c in declaration.children if c.type == "init_declarator"]) != 1:
            continue
        local = _deepest_identifier(declarator)
        if local is None:
            continue
        local_name = b_source[local.start_byte : local.end_byte]
        func = _enclosing_function(declaration)
        if func is None or not _is_last_declaration(declaration):
            continue
        params = _parameter_names(func, b_source)
        if local_name in params:
            continue
        # The initializer must name a parameter, or replacing the local with
        # the parameter would drop the value it was derived from.
        param = _first_parameter_reference(init, params, b_source)
        if param is None:
            continue
        uses = _identifier_uses(func, local_name, b_source, skip=declaration)
        # Uses before the declaration name something else (a global of the
        # same name); renaming those would change their meaning.
        if not uses or any(u.start_byte < declaration.end_byte for u in uses):
            continue
        if any(_is_address_taken(u) for u in uses):
            continue
        candidates.append((declaration, init, local_name, param, uses))

    if not candidates:
        return None

    declaration, init, _local_name, param, uses = rng.choice(candidates)
    out = _splice_uses(b_source, uses, param)
    assignment = param + b" = " + out[init.start_byte : init.end_byte] + b";"
    out = out[: declaration.start_byte] + assignment + out[declaration.end_byte :]
    return decode_source(out)


def mut_home_byte_in_param_slot(s: str, rng: random.Random) -> str | None:
    """Home a byte local in a dead parameter's stack slot.

    A byte that must survive across a loop has no register home on MSVC6, so
    it gets a fresh spill dword and the frame grows by four.  An incoming
    parameter the body no longer reads already owns a dead slot in that frame,
    and its spare bytes are legal homes: ``((unsigned char*)&arg)[1]`` removes
    the spill and restores the reference's frame size.  Byte 2 loses the frame
    instead, so only bytes 0 and 1 are used.
    """
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)
    byte_types = {b"char", b"unsigned char", b"signed char", b"BYTE"}

    candidates: list[tuple[ts.Node, ts.Node | None, bytes, bytes, list[ts.Node]]] = []
    for _idx, caps in query_cursor(QUERY_BYTE_LOCAL_DECL).matches(tree.root_node):
        cap = first_caps(caps)
        declaration = cap.get("stmt")
        name_node = cap.get("name")
        type_node = cap.get("type")
        if declaration is None or name_node is None or type_node is None:
            continue
        if b_source[type_node.start_byte : type_node.end_byte] not in byte_types:
            continue
        local_name = b_source[name_node.start_byte : name_node.end_byte]
        func = _enclosing_function(declaration)
        if func is None or not _is_last_declaration(declaration):
            continue
        uses = _identifier_uses(func, local_name, b_source, skip=declaration)
        if not uses or any(u.start_byte < declaration.end_byte for u in uses):
            continue
        if any(_is_address_taken(u) for u in uses):
            continue
        # The slot must belong to a parameter the body no longer reads, so the
        # home cannot change an observable value.
        param_list = _parameter_list_of(func)
        dead = sorted(
            name
            for name in _parameter_names(func, b_source)
            if not _identifier_uses(func, name, b_source, skip=param_list)
        )
        if not dead:
            continue
        candidates.append((declaration, cap.get("init"), local_name, rng.choice(dead), uses))

    if not candidates:
        return None

    declaration, init, _local_name, param, uses = rng.choice(candidates)
    home = b"((unsigned char*)&" + param + b")[" + encode_source(str(rng.choice((0, 1)))) + b"]"
    out = _splice_uses(b_source, uses, home)
    replacement = b""
    if init is not None:
        replacement = home + b" = " + out[init.start_byte : init.end_byte] + b";"
    out = out[: declaration.start_byte] + replacement + out[declaration.end_byte :]
    return decode_source(out)


def mut_call_prototype_view(s: str, rng: random.Random) -> str | None:
    """Call a function through a cast pointer with a different parameter type.

    The caller-side prototype decides how an argument is materialized: a raw
    byte load for ``unsigned char``, ``movsx`` for ``char``, ``xor`` plus a
    byte load for an explicit cast.  When the reference was compiled against a
    different view of the callee, the cast-call reproduces it without touching
    the callee's definition.

    Argument types are inferred from each expression; the cast keeps the
    project's default calling convention, so a callee declared ``__stdcall``
    is mis-called (the same hazard ``mut_toggle_calling_convention`` carries).
    """
    b_source = encode_source(s)
    tree = parse_c_ast(b_source)
    varied = ("unsigned char", "char", "short", "int")

    candidates: list[tuple[ts.Node, ts.Node, str]] = []
    for _idx, caps in query_cursor(QUERY_PLAIN_CALL).matches(tree.root_node):
        cap = first_caps(caps)
        fn = cap.get("fn")
        args = cap.get("args")
        if fn is None or args is None:
            continue
        arg_nodes = [c for c in args.children if c.type not in ("(", ")", ",")]
        if not arg_nodes or len(arg_nodes) > 8:
            continue
        types = [_argument_type_text(a, b_source) for a in arg_nodes]
        index = rng.randrange(len(types))
        # The view only changes if the parameter type differs from what the
        # argument already is.
        types[index] = rng.choice([t for t in varied if t != types[index]])
        signature = f"int (*)({', '.join(types)})"
        candidates.append((fn, args, signature))

    if not candidates:
        return None

    fn, args, signature = rng.choice(candidates)
    new_fn = f"(({signature}) {_node_text(fn, b_source)})"
    result = b_source[: fn.start_byte] + encode_source(new_fn) + b_source[fn.end_byte :]
    return decode_source(result)


def _argument_type_text(node: ts.Node, source: bytes) -> str:
    """A best-effort C type for an argument expression.

    Only the parameter *declaration* an argument is passed through matters to
    the caller's codegen, so an approximate type is enough: a wrong guess
    costs one failed compile, never a wrong match.
    """
    if node.type == "cast_expression":
        type_node = node.child_by_field_name("type")
        return _node_text(type_node, source) if type_node is not None else "int"
    if node.type == "number_literal":
        text = _node_text(node, source)
        return "double" if any(c in text for c in ".eE") else "int"
    if node.type == "string_literal":
        return "char*"
    if node.type == "pointer_expression":
        return "void*"
    return "int"
