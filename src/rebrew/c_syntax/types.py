"""Shared parsed C type model for struct layouts, sizes and alignment.

``parse_structs`` uses tree-sitter to produce ``StructDef`` (fields with
offsets, total size, 32-bit MSVC alignment); ``type_size`` sizes scalar,
array and pointer spellings. ``name_decomp``, ``binsync.export`` and
``struct_recover`` consume this model, retaining legacy fallbacks only for
spellings it cannot size. Pure logic, no I/O.
"""

from dataclasses import dataclass, field
from functools import lru_cache
lazy import re
lazy from collections.abc import Generator
lazy from typing import Any

lazy from rebrew.c_syntax.parser import walk_tree

_PACK_RE = re.compile(r"\s*#\s*pragma\s+pack\s*\(([^)]*)\)")
_LABEL_RE = re.compile(r"[A-Za-z_]\w*")

_PRIMITIVE_SIZES: dict[str, int] = {
    "char": 1,
    # 32-bit MSVC ``bool`` is 1 byte, the same width as ``char``.
    "bool": 1,
    "short": 2,
    "int": 4,
    "long": 4,
    "float": 4,
    "double": 8,
    # 32-bit MSVC: ``long long`` and ``__int64`` are 8 bytes.  ``unsigned``
    # and ``signed`` are stripped before this lookup.
    "long long": 8,
    "long long int": 8,
    "__int64": 8,
    # ``long double`` is 8 on 32-bit MSVC, the same width as ``double``.
    # ``short int`` / ``long int`` are the long forms of ``short`` / ``long``.
    "long double": 8,
    "short int": 2,
    "long int": 4,
    # 32-bit MSVC ``wchar_t`` is 2 bytes, the same width as an ``L`` string unit.
    "wchar_t": 2,
}

#: Scalars with 8-byte natural alignment on 32-bit MSVC, including after a char.
_EIGHT_BYTE_ALIGNED = frozenset({"double", "long double", "long long", "long long int", "__int64"})

#: Largest object extent in the 32-bit model: the whole address space.
#: Array bounds fold within signed-int range, but the byte product can
#: still pass this; such an object cannot exist, so its size is unknown.
_MAX_OBJECT_BYTES = 0xFFFFFFFF


def _align_up(offset: int, align: int) -> int:
    # A nonpositive alignment would move the layout cursor backward or divide by zero.
    if align <= 1:
        return offset
    remainder = offset % align
    return offset if remainder == 0 else offset + (align - remainder)


@dataclass
class StructDef:
    """One parsed struct: ordered ``(name, type, offset)`` fields + size."""

    name: str
    fields: list[tuple[str, str, int]] = field(default_factory=list)
    size: int = 0
    complete: bool = True
    alignment: int = 1


def type_size(
    spelling: str,
    known_structs: dict[str, StructDef] | None = None,
    *,
    pointer_width: int = 4,
) -> int | None:
    """Size in bytes of a 32-bit MSVC type spelling, or None when unknown.

    Handles primitives, pointers (*pointer_width*), ``T[N]`` arrays, and known
    struct names via *known_structs*.  Struct/union/enum spellings without a
    definition, bitfields, and function pointers are unknown.
    """
    # A loader that never filled in its pointer size reports 0
    # (``BinaryInfo.pointer_size``); a negative width is nonsense. Either
    # sized pointer fields at 0/negative bytes, overlapping the next field
    # at the same offset and reading as a complete layout. An invalid
    # width makes every size unknown so the layout truncates instead.
    if pointer_width <= 0:
        return None
    text = " ".join(spelling.strip().split())
    if not text:
        return None
    while text.startswith(("const ", "volatile ")):
        text = text.split(None, 1)[1].strip()
    if text.endswith("*"):
        return pointer_width
    text = text.removeprefix("unsigned ").removeprefix("signed ")
    if text.startswith(("struct ", "union ", "enum ")):
        struct_name = text.split(None, 1)[1].strip()
        if known_structs and struct_name in known_structs:
            struct = known_structs[struct_name]
            return struct.size if struct.complete else None
        return None
    if text == "void":
        # Incomplete type, never a struct field.  Size 0 would let the next
        # field share offset 0 (``typedef struct { void v; int x; }``).
        return None
    if text in _PRIMITIVE_SIZES:
        return _PRIMITIVE_SIZES[text]
    # ``T (*)[N]`` is one pointer. The bracket is the array it addresses,
    # not a dimension of this object. ``T *[N]`` has no ``(*)``.
    if "(" in text and "[" in text and "*" in text and _is_pointer_to_array(text):
        return pointer_width
    if "[" in text or "(*" in text:
        from rebrew.c_syntax.parser import abstract_pointer_array_dimensions, array_type_shape

        # ``T (*[N])`` is N pointers. The brackets sit inside the
        # parentheses, so the array shape never saw a dimension.
        abstract = abstract_pointer_array_dimensions(text)
        if abstract:
            count = 1
            for bound in abstract:
                if not isinstance(bound, int) or bound < 0:
                    return None
                count *= bound
                # Per-bound folding caps each bound at signed-int range, but
                # the byte product can still pass the 32-bit address space
                # (``int *[2**30]`` = 2**32 bytes); no such object exists in
                # the 32-bit model, so the size is unknown, mirroring
                # ``estimate_type_size``'s ``_MAX_ESTIMATED_BYTES`` cap.
                if count > _MAX_OBJECT_BYTES // pointer_width:
                    return None
            return pointer_width * count
        if "[" not in text:
            return None
        base, dimensions = array_type_shape(text)
        if not dimensions:
            return None
        # Reject negative bounds. Fold hex, octal and constant expressions
        # with the same rules as estimate_type_size.
        count = 1
        for bound in dimensions:
            if not isinstance(bound, int) or bound < 0:
                return None
            count *= bound
        base_size = type_size(base, known_structs, pointer_width=pointer_width)
        if base_size is None:
            return None
        size = base_size * count
        # Same 32-bit object cap as the pointer-array leg above: each bound
        # folds within signed-int range, but ``int[2**30]`` still multiplies
        # out to 2**32 bytes, past every addressable object.
        return size if size <= _MAX_OBJECT_BYTES else None
    if known_structs and text in known_structs:
        struct = known_structs[text]
        return struct.size if struct.complete else None
    return None


def _is_pointer_to_array(text: str) -> bool:
    """True when *text* is ``T (*)[N]`` or ``T (**)[N]``, not ``T *[N]``.

    A ``(*)`` inside a bound is not this object's declarator.
    """
    from rebrew.c_syntax.parser import is_pointer_to_array

    return is_pointer_to_array(text)


def _field_text(node: Any, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="surrogateescape")


_DECLARATOR_TYPES = frozenset(
    {
        "field_identifier",
        "pointer_declarator",
        "array_declarator",
        "parenthesized_declarator",
        "function_declarator",
    }
)


def _declarator_child(node: Any) -> Any | None:
    for child in node.children:
        if child.type in _DECLARATOR_TYPES:
            return child
    return None


def array_declarator_brackets(node: Any, source: bytes) -> str:
    """The brackets of an array_declarator node; empty string when absent or empty."""
    start: int | None = None
    end: int | None = None
    for child in node.children:
        if child.type == "[" and start is None:
            start = int(child.start_byte)
        elif child.type == "]" and start is not None and int(child.end_byte) > start:
            end = int(child.end_byte)
    if start is None or end is None:
        return ""
    return source[start:end].decode("utf-8", errors="surrogateescape")


def unwrap_declarator(
    declarator: Any,
) -> tuple[Any, Any, int] | None:
    """``(inner_target, found_paren, outer_array_count)`` for a declarator.

    Walks outer array/function/pointer wrappers to a parenthesized
    declarator (``(*name)[N]``) and unwraps its single inner child.
    Returns ``None`` when that paren holds anything but one inner child.
    ``outer_array_count`` counts array wrappers outside the paren.
    """
    outer_array_count = 0
    found_paren: Any = None
    probe = declarator
    while probe is not None:
        if probe.type == "parenthesized_declarator":
            found_paren = probe
            break
        if probe.type == "array_declarator":
            outer_array_count += 1
            probe = probe.child_by_field_name("declarator")
        elif probe.type in ("function_declarator", "pointer_declarator"):
            probe = probe.child_by_field_name("declarator")
        else:
            break
    inner_target = declarator
    if found_paren is not None:
        inner_children = [c for c in found_paren.named_children if c.type != "comment"]
        if len(inner_children) != 1:
            return None
        inner_target = inner_children[0]
    return inner_target, found_paren, outer_array_count


def _array_bracket(node: Any, source: bytes) -> str | None:
    """The ``[N]`` that belongs to this array node, including a nested bound."""
    start = None
    end = None
    for child in node.children:
        if child.type == "[":
            start = child.start_byte
        elif child.type == "]" and start is not None and child.end_byte > start:
            end = child.end_byte
    if start is None or end is None:
        return None
    return source[start:end].decode("utf-8", errors="surrogateescape")


def _abstract_declarator(node: Any, source: bytes) -> tuple[str, str] | None:
    """``(name, suffix)`` so the field type is the base spelling plus *suffix*.

    Postfix ``[]`` binds tighter than prefix ``*``, unless parentheses say
    otherwise. ``*rows[4]`` is `` *[4]`` (an array of pointers). ``(*row)[4]``
    is `` (*)[4]`` (a pointer to an array). A function declarator stays unknown.
    """

    def step(node: Any) -> Generator[Any, tuple[str, str] | None, tuple[str, str] | None]:
        if node.type == "field_identifier":
            return _field_text(node, source), ""
        if node.type == "function_declarator":
            return None
        inner = _declarator_child(node)
        if inner is None:
            return None
        parsed = yield inner
        if parsed is None:
            return None
        name, suffix = parsed
        if node.type == "parenthesized_declarator":
            # ``(*row)[4]`` groups one pointer. In ``(*table[4])`` the
            # brackets belong to the object, an array of pointers.
            stars = suffix.replace(" ", "")
            if stars and set(stars) == {"*"}:
                return name, f" ({stars})"
            return name, suffix
        if node.type == "pointer_declarator":
            return name, " *" + suffix
        if node.type == "array_declarator":
            bracket = _array_bracket(node, source)
            if bracket is None:
                return None
                # ``(*table[2])[3]`` is an array of pointers to arrays.
                # Keep the pointee bound outside the parentheses.
            inner = _declarator_child(node)
            grouped = suffix.replace(" ", "")
            if (
                inner is not None
                and inner.type == "parenthesized_declarator"
                and grouped.startswith("*")
                and "[" in grouped
            ):
                return name, f" ({grouped}){bracket}"
            # The node closest to the name holds the first source dimension.
            # ``grid[2][3][4]`` must stay ``[2][3][4]``, and ``(*)[4]`` keeps
            # the bracket after the parenthesized pointer.
            return name, suffix + bracket
        return None

    return walk_tree(node, step)


def _parse_field(decl: Any, source: bytes) -> tuple[str, str] | None:
    """Return ``(field name, type spelling)`` for a field_declaration node."""
    if sum(child.type in _DECLARATOR_TYPES for child in decl.children) != 1:
        return None
    base_parts: list[str] = []
    declarator = None
    for child in decl.children:
        if child.type in _DECLARATOR_TYPES:
            declarator = child
        elif child.type not in (";", ","):
            base_parts.append(_field_text(child, source))
    if declarator is None:
        return None
    if declarator.type == "field_identifier":
        name = _field_text(declarator, source)
        suffix = ""
    else:
        parsed = _abstract_declarator(declarator, source)
        if parsed is None:
            return None
        name, suffix = parsed
    if not name:
        return None
    spelling = " ".join(" ".join(base_parts).split()) + suffix
    spelling = " ".join(spelling.split())
    if not spelling:
        spelling = "void *"
    return name, spelling


def _struct_name(spec: Any, source: bytes) -> str:
    for child in spec.children:
        if child.type == "type_identifier":
            return _field_text(child, source)
    return ""


def _packing_after(text: str, current: int, stack: list[tuple[str, int]]) -> int:
    """Apply an MSVC pack pragma, including named push/pop records."""
    match = _PACK_RE.match(text)
    if not match:
        return current
    args = [arg.strip() for arg in match[1].split(",")]
    if args == [""]:
        return 8
    if args == ["show"]:
        return current
    operation = args.pop(0) if args[0] in {"push", "pop"} else ""
    label = ""
    number = None
    for arg in args:
        if arg in {"1", "2", "4", "8", "16"} and number is None:
            number = int(arg)
        elif operation and not label and _LABEL_RE.fullmatch(arg):
            label = arg
        else:
            return current
    if operation == "push":
        stack.append((label, current))
    elif operation == "pop":
        index = next(
            (i for i in range(len(stack) - 1, -1, -1) if not label or stack[i][0] == label),
            None,
        )
        if index is not None:
            current = stack[index][1]
            del stack[index:]
    return number if number is not None else current


_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")


@lru_cache(maxsize=16)
def _struct_queries(language: Any) -> tuple[Any, Any]:
    """Return cached tree-sitter queries for struct specifiers with/without pack pragmas."""
    from tree_sitter import Query

    return (
        Query(language, "(struct_specifier) @n"),
        Query(language, "[(struct_specifier) (preproc_call)] @n"),
    )


def _extract_struct_fields(body: Any, source: bytes) -> tuple[list[tuple[str, str]], bool]:
    """Extract parseable ``(field_name, spelling)`` pairs from a struct body once."""
    fields: list[tuple[str, str]] = []
    for decl in body.children:
        dtype = decl.type
        if dtype.startswith("preproc_") or dtype == "ERROR":
            # Raw source has no selected target branch; subsequent offsets are unknown.
            return fields, False
        if dtype != "field_declaration":
            continue
        parsed = _parse_field(decl, source)
        if parsed is None:
            return fields, False
        fields.append(parsed)
    return fields, True


def parse_structs(
    source_text: str,
    *,
    packed: bool = False,
    pointer_width: int = 4,
) -> dict[str, StructDef]:
    """Parse ``typedef struct {...} Name;`` and ``struct Tag {...};`` definitions.

    Returns ``{name: StructDef}`` with MSVC 32-bit field offsets (natural
    alignment capped by source pack pragmas, with padded struct size). When
    *packed* is True, alignment is capped at 1 byte (no padding between fields
    or trailing struct padding). *pointer_width* sizes pointer fields. Fields
    whose type size is unknown (nested structs, bitfields, function pointers)
    end the parseable prefix — the struct keeps the fields before the gap with
    its size set to what is known so far.

    Layouts are built to a fixed point, so a field whose type is a struct
    declared LATER in the file resolves instead of truncating the layout.
    C forbids embedding cycles, so the pass count is bounded by the number
    of structs.
    """
    if "struct" not in source_text:
        return {}
    from tree_sitter import QueryCursor

    from rebrew.c_syntax.parser import parse_c_source

    tree, source = parse_c_source(source_text)
    struct_only_q, struct_pack_q = _struct_queries(tree.language)
    use_pack = not packed and "pack" in source_text
    nodes = (
        QueryCursor(struct_pack_q if use_pack else struct_only_q)
        .captures(tree.root_node)
        .get("n", ())
    )
    if len(nodes) > 1:
        nodes = sorted(nodes, key=lambda n: (n.start_byte, -n.end_byte))

    bodies: dict[str, tuple[Any, int]] = {}
    packing = 8
    pack_stack: list[tuple[str, int]] = []
    for node in nodes:
        if node.type == "preproc_call":
            packing = _packing_after(_field_text(node, source), packing, pack_stack)
            continue
        body = next((c for c in node.children if c.type == "field_declaration_list"), None)
        if body is None:
            continue
        parent = node.parent
        name = ""
        if parent is not None and parent.type == "type_definition":
            name = next(
                (_field_text(c, source) for c in parent.children if c.type == "type_identifier"),
                "",
            )
        if not name:
            name = _struct_name(node, source)
        if name:
            bodies.setdefault(name, (body, 1 if packed else packing))
    if not bodies:
        return {}

    parsed_bodies: dict[str, tuple[list[tuple[str, str]], bool, int]] = {}
    dependents: dict[str, set[str]] = {}
    body_names = set(bodies)
    find_idents = _IDENT_RE.findall
    for name, (body, pack) in bodies.items():
        raw_fields, raw_complete = _extract_struct_fields(body, source)
        parsed_bodies[name] = (raw_fields, raw_complete, pack)
        for _fname, spelling in raw_fields:
            for token in find_idents(spelling):
                if token in body_names:
                    dependents.setdefault(token, set()).add(name)

    structs: dict[str, StructDef] = {}
    dirty: set[str] = set(bodies)
    for _ in range(len(bodies) + 1):
        if not dirty:
            break
        changed: list[str] = []
        next_updates: dict[str, StructDef] = {}
        for name in dirty:
            raw_fields, raw_complete, pack = parsed_bodies[name]
            built = _build_struct_from_fields(
                name, raw_fields, raw_complete, structs, pack, pointer_width=pointer_width
            )
            prev = structs.get(name)
            if (
                prev is None
                or prev.size != built.size
                or prev.complete != built.complete
                or prev.alignment != built.alignment
                or prev.fields != built.fields
            ):
                changed.append(name)
            next_updates[name] = built
        structs.update(next_updates)
        if not changed:
            break
        dirty = {dep for src_name in changed for dep in dependents.get(src_name, ())}
    return structs


def _build_struct_from_fields(
    name: str,
    raw_fields: list[tuple[str, str]],
    raw_complete: bool,
    known: dict[str, StructDef],
    pack: int,
    *,
    pointer_width: int = 4,
) -> StructDef:
    """Lay out one struct's pre-extracted fields under its active packing cap."""
    fields: list[tuple[str, str, int]] = []
    offset = 0
    max_align = 1
    complete = raw_complete
    for field_name, spelling in raw_fields:
        size = type_size(spelling, known, pointer_width=pointer_width)
        if size is None:
            complete = False
            break
        align = min(_field_align(spelling, size, known, pointer_width=pointer_width), pack)
        offset = _align_up(offset, align)
        max_align = max(max_align, align)
        fields.append((field_name, spelling, offset))
        offset += size
    return StructDef(
        name=name,
        fields=fields,
        size=_align_up(offset, max_align) if fields else 0,
        complete=complete,
        alignment=max_align,
    )


def _build_struct(
    name: str,
    body: Any,
    source: bytes,
    known: dict[str, StructDef],
    pack: int,
    *,
    pointer_width: int = 4,
) -> StructDef:
    """Lay out one struct_specifier body under its active packing cap."""
    raw_fields, raw_complete = _extract_struct_fields(body, source)
    return _build_struct_from_fields(
        name, raw_fields, raw_complete, known, pack, pointer_width=pointer_width
    )


def _field_align(
    spelling: str,
    size: int,
    known: dict[str, StructDef] | None,
    *,
    pointer_width: int = 4,
) -> int:
    """Natural alignment: arrays align by element, scalars by size (cap 4).

    ``double``, ``long double``, ``long long``, and ``__int64`` align to 8
    on 32-bit MSVC.
    """
    text = " ".join(spelling.split())
    while text.startswith(("const ", "volatile ")):
        text = text.split(None, 1)[1].strip()
    if "(" in text and "[" in text and "*" in text:
        # A pointer to an array aligns as a pointer. The ``]`` is the pointee.
        if _is_pointer_to_array(text):
            return pointer_width
        # The elements of ``T (*[N])`` and ``T (*[N])[M]`` align as pointers.
        from rebrew.c_syntax.parser import abstract_pointer_array_dimensions

        if abstract_pointer_array_dimensions(text):
            return pointer_width
    if text.endswith("]"):
        base, _, _count = text[:-1].rpartition("[")
        base = base.strip()
        base_size = type_size(base, known, pointer_width=pointer_width)
        if base_size is None:
            return 1
        # An array aligns by its element: ``double arr[2]`` is 8-aligned, not
        # capped at 4 like a scalar 8-byte type would be.
        return _field_align(base, base_size, known, pointer_width=pointer_width)
    canon = text.removeprefix("unsigned ").removeprefix("signed ")
    aggregate = canon.removeprefix("struct ")
    if known and aggregate in known:
        return known[aggregate].alignment
    if canon in _EIGHT_BYTE_ALIGNED:
        return 8
    # size <= 0 (flexible ``T[0]``, or a caller that slipped past type_size)
    # must not yield a negative align for ``_align_up``.
    return min(size, 4) if size > 0 else 1


def check_struct(
    declared: StructDef,
    evidence: dict[int, int],
    known_structs: dict[str, StructDef] | None = None,
) -> list[dict[str, object]]:
    """Validate *declared* field offsets against *evidence* (offset → width).

    Returns a list of findings; empty means the declaration covers every
    evidenced offset with a compatible width.  Each finding names the
    offset, the evidenced width, and what the declaration has there
    (``missing`` when no field covers it, ``width`` when the covering
    field is narrower).  Pass *known_structs* so a field whose type is
    another declared struct gets its real span instead of a zero-width one
    (which would report every read inside it as ``missing``).
    """
    from bisect import bisect_right

    findings: list[dict[str, object]] = []
    spans = [
        (off, off + (type_size(spelling, known_structs) or 0), name)
        for name, spelling, off in declared.fields
    ]
    non_empty = sorted((s for s in spans if s[1] > s[0]), key=lambda s: s[0])
    disjoint = all(non_empty[i][1] <= non_empty[i + 1][0] for i in range(len(non_empty) - 1))
    if disjoint:
        starts = [s[0] for s in non_empty]
        for ev_off, ev_width in sorted(evidence.items()):
            idx = bisect_right(starts, ev_off) - 1
            if idx < 0 or ev_off >= non_empty[idx][1]:
                findings.append({"offset": ev_off, "evidenced_width": ev_width, "issue": "missing"})
                continue
            _start, end, cover = non_empty[idx]
            if ev_off + ev_width > end:
                findings.append(
                    {
                        "offset": ev_off,
                        "evidenced_width": ev_width,
                        "issue": "width",
                        "field": cover,
                    }
                )
        return findings

    for ev_off, ev_width in sorted(evidence.items()):
        match = next(
            ((start, end, name) for start, end, name in spans if start <= ev_off < end),
            None,
        )
        if match is None:
            findings.append({"offset": ev_off, "evidenced_width": ev_width, "issue": "missing"})
            continue
        _start, end, cover = match
        if ev_off + ev_width > end:
            findings.append(
                {
                    "offset": ev_off,
                    "evidenced_width": ev_width,
                    "issue": "width",
                    "field": cover,
                }
            )
    return findings


def rewrite_param_type(
    source_text: str, func_name: str, param_index: int, new_type: str
) -> str | None:
    """Rewrite one parameter's type in the named function definition.

    Returns the rewritten source, or None when the function or parameter
    is not found.  Only the type spelling of the indexed parameter is
    replaced (0-based); name, calling convention, and body are untouched.
    """
    from rebrew.c_syntax.parser import mask_msvc_syntax, parse_c_source

    masked = mask_msvc_syntax(source_text)
    tree, _masked_bytes = parse_c_source(masked)
    source = source_text.encode("utf-8", errors="surrogateescape")

    target: Any = None

    def _unwrap_fn_declarator(node: Any) -> Any | None:
        cur = node
        while cur is not None:
            if cur.type == "function_declarator":
                return cur
            if cur.type == "pointer_declarator":
                cur = cur.child_by_field_name("declarator")
            elif cur.type == "parenthesized_declarator":
                inner = [c for c in cur.named_children if c.type != "comment"]
                cur = inner[0] if inner else None
            else:
                return None
        return None

    def visit(node: Any) -> Generator[Any]:
        nonlocal target
        if target is not None:
            return
        if node.type != "function_definition":
            yield from node.children
            return
        declarator = _unwrap_fn_declarator(node.child_by_field_name("declarator"))
        if declarator is None:
            return
        ident = next((c for c in declarator.children if c.type == "identifier"), None)
        if ident is None:
            return
        name = source[ident.start_byte : ident.end_byte].decode("utf-8", errors="surrogateescape")
        if name != func_name:
            return
        params = next((c for c in declarator.children if c.type == "parameter_list"), None)
        if params is None:
            return
        decls = [c for c in params.children if c.type == "parameter_declaration"]
        if 0 <= param_index < len(decls):
            target = decls[param_index]

    walk_tree(tree.root_node, visit)
    if target is None:
        return None

    children = target.children
    if not children:
        return None
    declarator_kinds = {
        "identifier",
        "pointer_declarator",
        "array_declarator",
        "function_declarator",
        "parenthesized_declarator",
    }
    cut = next(
        (c.start_byte for c in children if c.type in declarator_kinds),
        children[-1].end_byte,
    )
    type_start = children[0].start_byte
    if cut <= type_start:
        return None
    # Inverse of parse_c_source's surrogateescape encode: "replace" would turn every
    # legacy (cp1252/Shift-JIS) byte in the rewritten file into U+FFFD.
    before: str = source[:type_start].decode("utf-8", errors="surrogateescape")
    after: str = source[cut:].decode("utf-8", errors="surrogateescape")
    stripped = new_type.strip()
    if after.startswith("*"):
        stripped = stripped.rstrip("*").strip()
        return before + stripped + " " + after
    if stripped.endswith("*"):
        return before + stripped + after
    return before + stripped + " " + after
