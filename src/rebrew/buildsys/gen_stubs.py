"""Generate a stub TU for unresolved linker symbols.

Byte-identity rebuilds of a whole binary need every symbol the reversed
sources reference to link.  This command turns the linker's unresolved
external symbols into a typed ``symbol_stubs.c`` TU: it parses
``LNK2001``/``LNK2019`` or Borland TLINK32 errors from a build (or a saved log / stdin),
derives each symbol's type from ``extern`` declarations in the reversed
sources, and emits zero-init globals, string globals (``s_*``) and stub
functions with simplified C89 types.

MSVC ``_Name@N`` and ``@Name@N`` symbols preserve stdcall/fastcall and
``N/4`` int slots unless ``--specials`` or a matching declaration supplies
the contract. Conflicting fastcall signatures require separate stub TUs.
The import library supplies ``__imp_`` slots.

Project policy — special forwarding stubs (``gm_*`` wrappers, stdcall
thread entries), the big non-tentative BSS arrays, the ``g_bss_tail`` pad
and a verbatim footer (e.g. a ``_fltused`` marker) are **not** rebrew's
business; supply them via ``--specials <toml>`` / ``--footer <file>``:

    bss_arrays = [["g_player_slot_0", 0x264264]]  # non-tentative, kept out of COMMON
    bss_tail_size = 0x1269f30  # emits g_bss_tail[N]
    keep_stub_exceptions = ["_vfs_Crc32Update"]   # lib-tagged, but still stub

    [specials.thread_proc]
    decl = "extern int __cdecl ServerMainThread(void*);"
    impl = "int __stdcall thread_proc(void* param)\\n{\\n\\treturn ServerMainThread(param);\\n}"

Usage:
    # Build without stubs and generate from the linker errors:
    rebrew build symbol-stubs --build-cmd "cmake --build build -j8" --cmake-stub-var LINK_STUBS
    # Or from a saved build log / piped output:
    rebrew build symbol-stubs --log build.log
    cmake --build build 2>&1 | rebrew build symbol-stubs
"""

from __future__ import annotations

import contextlib
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
lazy import logging
lazy import os
lazy import subprocess
lazy import sys
lazy import typing
lazy from collections.abc import Generator, Iterable, Iterator

import typer

lazy from rebrew.c_syntax.parser import (
    FILE_SCOPE_CONTAINERS,
    PREPROC_BRANCH_TYPES,
    array_type_shape,
    find_extern_variables,
    mask_msvc_syntax,
)
lazy from rebrew.c_syntax.types import array_declarator_brackets, unwrap_declarator
lazy from rebrew.cli import EXPECTED_DIGEST_HELP, console, error_exit, json_print, print_report
lazy from rebrew.source.discovery import files_with_ext
lazy from rebrew.utils import (
    atomic_write_text,
    detect_source_encoding,
    file_bytes_equal,
    is_safe_c_ident,
    load_tomllib,
    parse_c_integer_literal,
    publish_new_file,
    read_source_text,
    run_process_group,
    safe_shlex_split,
    strip_comment_blocks,
    try_parse_int,
)

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # List the unresolved symbols, write nothing\n"
    "  rebrew build symbol-stubs --dry-run\n\n"
    "  rebrew build symbol-stubs --output src/stubs.c  # Name the stub TU\n\n"
    "  # Resolve names from a link log\n"
    '  rebrew build symbol-stubs --build-cmd "build.bat"\n'
)

app = typer.Typer(
    help="Generate a stub TU for unresolved linker symbols (LNK2001/LNK2019, TLINK32).",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)

#: Sibling copy of ``CMakeLists.txt`` held while ``--cmake-stub-var`` blanks
#: it; its presence at startup means a previous build was killed mid-run.
_CMAKE_BACKUP_SUFFIX = ".gen-stubs.orig"
#: Name ``--exclude`` TUs are moved to while the build runs.
_EXCLUDED_SUFFIX = ".c.off"


#: Per-root thread locks pairing with :func:`rebrew.metadata.locking.file_transaction`
#: on ``CMakeLists.txt``: two concurrent ``_run_build`` calls on one root would
#: otherwise race the backup/recover renames and leave the tree blanked.
@dataclass(slots=True)
class _BuildRootLock:
    lock: threading.Lock
    count: int = 0


_BUILD_ROOT_LOCKS: dict[str, _BuildRootLock] = {}
_BUILD_ROOT_LOCKS_GUARD = threading.Lock()


@contextlib.contextmanager
def _build_root_thread_lock(root: Path) -> Generator[None]:
    """Hold the in-process lock serializing builds on one root.

    Refcounted: the entry is discarded when the last holder releases, so
    a long-lived process building many roots does not pin one lock per
    root forever.
    """
    try:
        key = str(root.resolve())
    except OSError:
        key = str(root)
    with _BUILD_ROOT_LOCKS_GUARD:
        entry = _BUILD_ROOT_LOCKS.get(key)
        if entry is None:
            entry = _BuildRootLock(threading.Lock())
            _BUILD_ROOT_LOCKS[key] = entry
        entry.count += 1
        lock = entry.lock
    try:
        with lock:
            yield
    finally:
        with _BUILD_ROOT_LOCKS_GUARD:
            entry.count -= 1
            if entry.count == 0:
                del _BUILD_ROOT_LOCKS[key]


# Symbol name helpers ----------------------------------------------------------

# ASCII digits only: ``\d`` also matches Unicode digits (and ``int`` reads
# them), so ``_foo@\u0661\u0662`` would invent a 12-byte decoration.
_DEMANGLE_RE = re.compile(r"@[0-9]+$")
#: ``__imp__Name`` and ``__imp__Name@N`` are import-library slots, not game code.
_IMPORT_PREFIX = "__imp_"
#: MSVC stdcall decoration ``_Name@N``. The byte count is the stack contract.
_STDCALL_DECORATION = re.compile(r"^_(?!_imp_)(?P<body>.+)@(?P<nbytes>[0-9]+)$")
#: Most argument bytes a ``name@N`` decoration can count: a stdcall callee pops
#: its arguments with ``ret imm16`` (at most 65,535 bytes), and a fastcall
#: callee also takes two register words. A larger ``@N`` is not a decoration.
_MAX_DECORATED_ARG_BYTES = 0xFFFF + 8
_STDCALL_CONVENTIONS = frozenset({"__stdcall", "WINAPI", "CALLBACK", "APIENTRY"})
_KNOWN_CONVENTIONS = frozenset(
    {
        "__vectorcall",
        "__thiscall",
        "__fastcall",
        "__clrcall",
        "__stdcall",
        "__cdecl",
        "REBREW_NAKED",
        "APIENTRY",
        "CALLBACK",
        "_CRTIMP",
        "WINAPI",
    }
)
_CONVENTION_TOKEN_RE = re.compile(
    r"\b("
    + "|".join(re.escape(c) for c in sorted(_KNOWN_CONVENTIONS, key=len, reverse=True))
    + r")\b"
)
_C_TYPE_KEYWORDS = frozenset(
    {
        "int",
        "char",
        "void",
        "short",
        "float",
        "double",
        "unsigned",
        "signed",
        "long",
        "struct",
        "union",
        "enum",
    }
)
_WIDE_TYPE_KEYWORDS = frozenset({"double", "struct", "union", "__int64"})


def is_import_symbol(symbol: str) -> bool:
    """True for a DLL import slot the import library must provide."""
    return symbol.startswith(_IMPORT_PREFIX)


def stdcall_arity(symbol: str) -> int | None:
    """Parameter count implied by an MSVC ``_Name@N`` stdcall decoration.

    ``N`` is the callee stack-byte count. A count that is not a multiple of
    the 32-bit argument slot is not this decoration.
    """
    match = _STDCALL_DECORATION.match(symbol)
    if match is None:
        return None
    digits = match.group("nbytes")
    # ``ret imm16`` caps a real decoration at 65,535 stack bytes (plus the two
    # fastcall register words); more digits than that bound can hold is not a
    # decoration. Checking length first also keeps ``int()`` off an unbounded
    # digit string, whose conversion raises past the interpreter limit.
    if len(digits) > len(str(_MAX_DECORATED_ARG_BYTES)):
        return None
    nbytes = int(digits)
    if nbytes > _MAX_DECORATED_ARG_BYTES:
        return None
    if nbytes % 4:
        return None
    return nbytes // 4


def fastcall_arity(symbol: str) -> int | None:
    """Total 32-bit argument slots in ``@Name@N``, including register arguments."""
    return stdcall_arity("_" + symbol[1:]) if symbol.startswith("@") else None


#: Macro words needing a TU-local definition in generated stubs.
_WINAPI_MACRO_RE = re.compile(r"\b(?:WINAPI|CALLBACK|APIENTRY)\b")

#: ``static`` keyword on the prefix before a function body.
_STATIC_PREFIX_RE = re.compile(r"\bstatic\b")


def _parse_param_list_nodes(
    params_str: str,
) -> tuple[list[tuple[str, str | None, bool]], set[str]] | None:
    """Parse a parameter list via ``tree-sitter-c`` into ``([(type_text, name, is_variadic)], used_idents)``.

    Returns ``None`` when the parameter list cannot be parsed cleanly.
    """
    from rebrew.c_syntax.parser import node_text, parse_c_source

    inner = _param_inner(params_str)
    if not inner:
        return [], set()
    probe = f"void _f({inner});"
    masked = mask_msvc_syntax(probe)
    tree, _masked_bytes = parse_c_source(masked)
    raw = probe.encode("utf-8", errors="surrogateescape")
    if tree.root_node.has_error:
        return None
    decl = next((c for c in tree.root_node.named_children if c.type == "declaration"), None)
    if decl is None:
        return None
    fn_decl = decl.child_by_field_name("declarator")
    if fn_decl is None or fn_decl.type != "function_declarator":
        return None
    plist = fn_decl.child_by_field_name("parameters")
    if plist is None:
        return None

    used: set[str] = set()
    stack = [plist]
    while stack:
        n = stack.pop()
        if n.type in ("identifier", "type_identifier"):
            used.add(node_text(n, raw))
        stack.extend(n.named_children)

    items: list[tuple[str, str | None, bool]] = []
    for child in plist.named_children:
        if child.type == "comment":
            continue
        if child.type == "variadic_parameter":
            items.append(("...", None, True))
            continue
        if child.type != "parameter_declaration":
            return None
        p_decl = child.child_by_field_name("declarator")
        if p_decl is None:
            items.append((node_text(child, raw).strip(), None, False))
            continue
        # Walk down pointer/array/paren declarators to see if an identifier name is present.
        ident_node: typing.Any = None
        cur: typing.Any = p_decl
        while cur is not None:
            if cur.type == "identifier":
                ident_node = cur
                break
            if cur.type in ("pointer_declarator", "array_declarator", "function_declarator"):
                cur = cur.child_by_field_name("declarator")
            elif cur.type == "parenthesized_declarator":
                inner_c = [c for c in cur.named_children if c.type != "comment"]
                cur = inner_c[0] if inner_c else None
            else:
                break
        if ident_node is None:
            items.append((node_text(child, raw).strip(), None, False))
        else:
            name_text = node_text(ident_node, raw)
            if name_text in _C_TYPE_KEYWORDS:
                items.append((node_text(child, raw).strip(), None, False))
            else:
                # Reconstruct the type part by removing the identifier token span.
                before = raw[child.start_byte : ident_node.start_byte].decode(
                    "utf-8", errors="surrogateescape"
                )
                after = raw[ident_node.end_byte : child.end_byte].decode(
                    "utf-8", errors="surrogateescape"
                )
                type_part = (before.rstrip() + after.lstrip()).strip()
                items.append((type_part, name_text, False))
    return items, used


def _param_is_wide(type_text: str) -> bool:
    """True when *type_text* is a by-value aggregate or 8-byte scalar."""
    if "*" in type_text or "[" in type_text or "(" in type_text:
        return False
    words = type_text.split()
    if any(w in _WIDE_TYPE_KEYWORDS for w in words):
        return True
    joined = " ".join(words)
    return "long double" in joined or "long long" in joined


def _stdcall_param_slots(params: str | None) -> int | None:
    """Top-level parameter count when each parameter is one 32-bit slot.

    ``(void)`` is 0. A ``double``, a by-value aggregate, or ``...`` is not
    one slot, so the ``_Name@N`` byte count stays the contract.
    """
    if params is None:
        return None
    parsed = _parse_param_list_nodes(params)
    if parsed is None:
        return None
    items, _used = parsed
    if not items:
        return 0
    if len(items) == 1 and not items[0][2] and items[0][1] is None and items[0][0] == "void":
        return 0
    for type_text, _name, is_variadic in items:
        if is_variadic or _param_is_wide(type_text):
            return None
    return len(items)


def _extern_matches_stdcall(info: dict[str, typing.Any] | None, arity: int) -> bool:
    """True when *info* is a stdcall prototype whose slots match *arity*.

    A cdecl declaration, a data object, or a different slot count does not
    satisfy ``_Name@N``. The decoration then supplies ``N/4`` int parameters.
    """
    if not info or not info.get("is_func"):
        return False
    if info.get("calling_conv") not in _STDCALL_CONVENTIONS:
        return False
    return _stdcall_param_slots(info.get("params")) == arity


def _symbol_rank(symbol: str) -> tuple[int, str]:
    """Prefer an explicit calling-convention decoration for a shared C name.

    ``_Name`` and ``_Name@N`` cannot both be defined in one translation
    unit. The decorated symbol is the stack contract.
    """
    return (
        0 if stdcall_arity(symbol) is not None or fastcall_arity(symbol) is not None else 1,
        symbol,
    )


def demangle_cdecl(mangled: str) -> str:
    """Strip MSVC decoration to the C name.

    ``_name`` and ``_name@N`` (cdecl, stdcall), ``@name@N`` (fastcall),
    and ``name@@N`` (vectorcall).
    """
    name = mangled
    if name.startswith("_"):
        name = name[1:]
    name = _DEMANGLE_RE.sub("", name)
    if name.endswith("@"):
        name = name[:-1]
    elif name.startswith("@") and not name.startswith("@@"):
        name = name[1:]
    return name


# --- linker output parsing ---------------------------------------------------


def parse_unresolved_symbols(linker_output: str) -> set[str]:
    """Unresolved symbol names from MSVC LNK2001/LNK2019 or Borland TLINK32 errors."""
    symbols: set[str] = set()
    for line in linker_output.splitlines():
        m = _UNRESOLVED_SYMBOL_RE.search(line)
        if m:
            # MSVC quotes a symbol with spaces (``"name with space"``); the
            # token runs to its closing quote, never past it. ``strip``
            # alone kept a closing quote glued to following text when the
            # space after it was lost.
            token = (m.group(1) or m.group(2)).strip('"')
            token = token.split('"', 1)[0].split("'", 1)[0]
            if token:
                symbols.add(token)
    return symbols


def load_library_symbols(csv_path: Path) -> set[str]:
    """Collect both symbol-name columns from pipe-delimited rows tagged ``library``."""
    library_symbols: set[str] = set()
    for line in csv_path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("|")
        if len(parts) >= 5 and parts[3] == "library":
            if parts[2]:
                library_symbols.add(parts[2])
            if parts[1]:
                library_symbols.add(parts[1])
    return library_symbols


# --- extern declaration parsing ----------------------------------------------


def _array_size_text(brackets: str) -> str:
    """Decimal element count of every ``[N]`` in *brackets*.

    ``[2][4]`` is ``"8"`` and ``[010]`` (octal) is ``"8"``.  A complete
    constant expression folds the same way ``estimate_type_size`` does
    (``[0x300 * 0x21c]``).  A bound that is not a positive constant makes
    the whole declarator ``"1"``: a partial product would still shift the
    following symbols.
    """
    if not brackets:
        return "1"

    _base, dimensions = array_type_shape(f"char _{brackets}")
    if not dimensions:
        return "1"
    total = 1
    for bound in dimensions:
        if isinstance(bound, int):
            n = bound
        elif isinstance(bound, str):
            try:
                n = parse_c_integer_literal(bound)
            except ValueError:
                return "1"
        else:
            return "1"
        if n <= 0:
            return "1"
        total *= n
        # Cap like estimate_type_size: a bound product past the 32-bit
        # address space cannot be a placeable global; emitting it as the
        # generated array size asks the compiler for an impossible object
        # instead of the safe one-element placeholder.
        if total > 0xFFFFFFFF:
            return "1"
    return str(total)


#: A type or parameter list copied out of a reviewed source file, which the
#: emitters paste into the generated and compiled stub TU. Word
#: characters, whitespace, and the declarator punctuation only: a ``;``,
#: ``{``, ``}`` or ``#`` would end the declaration and start top-level code
#: inside a translation unit the build compiles.  ``.`` is admitted for the
#: varargs ellipsis, which cannot stand on its own.
_SAFE_DECLARATOR_RE = re.compile(r"\A[A-Za-z0-9_ \t*(),\[\].]*\Z")
_EXTERN_PREFIX_RE = re.compile(r"^extern\b")


def _is_pasteable_declaration(type_text: str, params: str | None) -> bool:
    """True when *type_text* and *params* carry no code past the declarator."""
    if not _SAFE_DECLARATOR_RE.match(type_text):
        return False
    return params is None or bool(_SAFE_DECLARATOR_RE.match(params))


def _is_pointer_to_array_declarator(declarator: typing.Any) -> bool:
    """True for ``(*name)[N]`` / ``(**name)[N]`` (pointer to array, not array of pointers)."""
    if declarator.type != "array_declarator":
        return False
    cur = declarator
    while cur is not None and cur.type == "array_declarator":
        cur = cur.child_by_field_name("declarator")
    if cur is None or cur.type != "parenthesized_declarator":
        return False
    inner = [c for c in cur.named_children if c.type != "comment"]
    if len(inner) != 1:
        return False
    ptr = inner[0]
    if ptr.type != "pointer_declarator":
        return False
    while ptr is not None and ptr.type == "pointer_declarator":
        ptr = ptr.child_by_field_name("declarator")
    return ptr is not None and ptr.type == "identifier"


def _parse_declaration_node(
    decl_node: typing.Any,
    raw: bytes,
    full_decl: str,
    *,
    implicit_int: bool = False,
) -> dict[str, typing.Any] | None:
    """Extract extern info from a single tree-sitter ``declaration`` node."""
    from rebrew.c_syntax.parser import declares_function, node_text

    declarators = decl_node.children_by_field_name("declarator")
    if len(declarators) != 1:
        return None
    declarator = declarators[0]
    if declarator.type == "init_declarator":
        return None

    # Pointer-to-array (``char (*row)[4]``) is not represented as a flat array stub.
    if _is_pointer_to_array_declarator(declarator):
        return None

    # Plain function prototype (including pointer-returning functions like ``char * __cdecl f(...)``).
    if declares_function(declarator):
        fn_decl = declarator
        while fn_decl is not None and fn_decl.type == "pointer_declarator":
            fn_decl = fn_decl.child_by_field_name("declarator")
        if fn_decl is None or fn_decl.type != "function_declarator":
            return None
        fn_name_node = fn_decl.child_by_field_name("declarator")
        params_node = fn_decl.child_by_field_name("parameters")
        if fn_name_node is None or fn_name_node.type != "identifier" or params_node is None:
            return None
        name = node_text(fn_name_node, raw)
        if name in _C_TYPE_KEYWORDS or not is_safe_c_ident(name):
            return None
        params = node_text(params_node, raw)
        # Extract raw prefix up to the function identifier to recover calling convention
        # and exact return type (including pointer stars and spec(...) / __declspec(...)).
        prefix = raw[decl_node.start_byte : fn_name_node.start_byte].decode(
            "utf-8", errors="surrogateescape"
        )
        prefix = _EXTERN_PREFIX_RE.sub("", prefix.lstrip(), count=1).strip()
        cc_match = _CONVENTION_TOKEN_RE.search(prefix)
        cc: str | None = None
        if cc_match:
            cc = cc_match.group(1)
            ret_type = (prefix[: cc_match.start()] + " " + prefix[cc_match.end() :]).strip()
            ret_type = _WS_RUN_RE.sub(" ", ret_type)
        else:
            ret_type = _WS_RUN_RE.sub(" ", prefix).strip()
        if implicit_int and ret_type == "int":
            ret_type = ""
        if not _is_pasteable_declaration(ret_type, params):
            return None
        return {
            "name": name,
            "type": ret_type,
            "is_func": True,
            "calling_conv": cc,
            "params": params,
            "full_decl": full_decl,
            "is_array": False,
            "array_size": None,
        }

    # Variable (scalar, plain array, or parenthesized pointer/function-pointer array).
    # Unwrap outer pointee wrappers (``(*table[2])[3]`` or ``(*cbs[4])(int)``) when
    # a ``parenthesized_declarator`` sits inside them.
    unwrapped = unwrap_declarator(declarator)
    if unwrapped is None:
        return None
    inner_target, _found_paren, _outer_array_count = unwrapped

    # Each level keeps its own qualifiers: ``*const *const`` is not ``** const const``.
    stars = ""
    cur = inner_target
    while cur is not None and cur.type == "pointer_declarator":
        if stars and not stars.endswith("*"):
            stars += " "
        stars += "*"
        quals = [node_text(ch, raw) for ch in cur.named_children if ch.type == "type_qualifier"]
        if quals:
            stars += " " + " ".join(quals)
        cur = cur.child_by_field_name("declarator")

    bracket_parts: list[str] = []
    while cur is not None and cur.type == "array_declarator":
        bracket_parts.append(array_declarator_brackets(cur, raw))
        cur = cur.child_by_field_name("declarator")

    if cur is None or cur.type != "identifier":
        return None
    name = node_text(cur, raw)
    if name in _C_TYPE_KEYWORDS or not is_safe_c_ident(name):
        return None
    # Innermost array_declarator holds the first source dimension, so reverse.
    bracket_parts.reverse()
    brackets = "".join(bracket_parts)

    # Base type text before the top-level declarator (excluding ``extern``).
    base_prefix = raw[decl_node.start_byte : declarator.start_byte].decode(
        "utf-8", errors="surrogateescape"
    )
    base_prefix = _EXTERN_PREFIX_RE.sub("", base_prefix.lstrip(), count=1).strip()
    base_prefix = _WS_RUN_RE.sub(" ", base_prefix)
    var_type = base_prefix
    if stars:
        var_type = f"{var_type} {stars}".strip() if var_type else stars

    if not var_type or not any(ch.isalnum() for ch in var_type):
        return None
    if not _is_pasteable_declaration(var_type, None):
        return None
    return {
        "name": name,
        "type": var_type,
        "is_func": False,
        "calling_conv": None,
        "params": None,
        "full_decl": full_decl,
        "is_array": bool(brackets),
        "array_size": _array_size_text(brackets) if brackets else None,
    }


def parse_extern_decl(decl: str) -> dict[str, typing.Any] | None:
    """Parse a single extern declaration line into structured info via ``tree-sitter-c``.

    Returns ``None`` for a line that is not a declaration, for one whose name
    is not an ASCII C89 identifier (``is_safe_c_ident``; tree-sitter-c also
    takes ``$`` and Unicode), and for one whose type or parameter text
    carries more than a declarator: the line comes
    from a ``.c`` in the reviewed tree, and ``generate_stubs`` pastes it into
    a file the build compiles.
    """
    from rebrew.c_syntax.parser import parse_c_source

    stripped = decl.strip()
    if not stripped:
        return None
    # Reject multi-statement or preprocessor/brace-carrying input upfront.
    body_check = stripped[:-1] if stripped.endswith(";") else stripped
    if any(ch in body_check for ch in (";", "{", "}", "#")):
        return None
    probe = body_check + ";"

    # Check for C89 implicit-int function with a calling convention:
    # e.g. ``extern __stdcall f_5eb120(int);``
    after_extern = _EXTERN_PREFIX_RE.sub("", body_check, count=1).lstrip()
    after_declspec = _DECLSPEC_RE.sub("", after_extern).lstrip()
    implicit_int = False
    cc_lead = _CONVENTION_TOKEN_RE.match(after_declspec)
    if cc_lead is not None:
        # Inject ``int `` so tree-sitter parses the declarator cleanly;
        # ``_parse_declaration_node`` restores ``type=""`` for implicit int.
        implicit_int = True
        probe = "int " + after_extern + ";"

    # Mask MSVC calling conventions, ``__declspec(...)``, and ``spec(...)``
    # with equal-length spaces so byte offsets match *probe*.
    masked = mask_msvc_syntax(probe)
    masked = _DECLSPEC_RE.sub(lambda m: " " * len(m.group(0)), masked)
    tree, _masked_bytes = parse_c_source(masked)
    if tree.root_node.has_error:
        return None
    raw = probe.encode("utf-8", errors="surrogateescape")
    decls = [c for c in tree.root_node.named_children if c.type == "declaration"]
    if len(decls) != 1:
        return None
    return _parse_declaration_node(decls[0], raw, decl, implicit_int=implicit_int)


#: Retained stripped-source bodies, keyed by (path, mtime_ns, size, inode),
#: in LRU order.  The bound is on retained characters, not entries: the key
#: carries the source text, so an entry-count bound let one walk pin every
#: source it stripped (plus the stripped copy) for the process lifetime, and a
#: process touching several trees grew with the number of files seen rather
#: than with a fixed budget.  Same discipline as ``rebrew.verify.hash._SOURCE_MEMO``.
_STRIPPED_SOURCE_MAX_CHARS = 16 * 1024 * 1024
_STRIPPED_SOURCE_MEMO: OrderedDict[tuple[str, int, int, int], tuple[str, str, int]] = OrderedDict()
_STRIPPED_SOURCE_MEMO_CHARS = 0
_STRIPPED_SOURCE_LOCK = threading.Lock()


def clear_stripped_source_memo() -> None:
    """Drop every retained stripped-source body."""
    global _STRIPPED_SOURCE_MEMO_CHARS
    with _STRIPPED_SOURCE_LOCK:
        _STRIPPED_SOURCE_MEMO.clear()
        _STRIPPED_SOURCE_MEMO_CHARS = 0


def _stripped_source(path_str: str, mtime_ns: int, size: int, ino: int, text: str) -> str:
    """``strip_comment_blocks`` of a source, memoized on its stat identity.

    Multiple collection passes walk the whole source tree, and stripping the
    comment blocks rewrites every line of every file, so a second walk would
    re-do the first one's work.  The stat identity and the text are both in
    the key, so an edit re-strips.
    """
    key = (path_str, mtime_ns, size, ino)
    with _STRIPPED_SOURCE_LOCK:
        hit = _STRIPPED_SOURCE_MEMO.get(key)
        if hit is not None and hit[0] == text:
            _STRIPPED_SOURCE_MEMO.move_to_end(key)
            return hit[1]
    stripped = strip_comment_blocks(text)
    cost = len(text) + len(stripped)
    global _STRIPPED_SOURCE_MEMO_CHARS
    with _STRIPPED_SOURCE_LOCK:
        stale = _STRIPPED_SOURCE_MEMO.pop(key, None)
        if stale is not None:
            _STRIPPED_SOURCE_MEMO_CHARS -= stale[2]
        _STRIPPED_SOURCE_MEMO[key] = (text, stripped, cost)
        _STRIPPED_SOURCE_MEMO_CHARS += cost
        # Keep the newest source for the second walk even if it alone exceeds the budget.
        while len(_STRIPPED_SOURCE_MEMO) > 1 and _STRIPPED_SOURCE_MEMO_CHARS > (
            _STRIPPED_SOURCE_MAX_CHARS
        ):
            _, evicted = _STRIPPED_SOURCE_MEMO.popitem(last=False)
            _STRIPPED_SOURCE_MEMO_CHARS -= evicted[2]
    return stripped


def _stripped_sources(src_dir: Path) -> Iterator[tuple[Path, str]]:
    """Yield each source in *src_dir* once, with its comment blocks removed.

    Headers are sources too: a pointer declared only in a header is data, and
    without its declaration a call through it reads as a function.

    A later walk (``collect_written_symbols`` after ``collect_extern_info``)
    reuses :data:`_STRIPPED_SOURCE_MEMO` by stat identity and skips the disk
    read when the strip body is already retained.
    """
    import os

    os_stat = os.stat
    os_fspath = os.fspath
    memo = _STRIPPED_SOURCE_MEMO
    memo_lock = _STRIPPED_SOURCE_LOCK
    # files_with_ext folds suffix case/NFD (discovery contract): rglob("*.c")
    # misses GAME.C on case-sensitive filesystems.
    for src_file in files_with_ext(src_dir, {".c", ".h"}):
        src_str = os_fspath(src_file)
        try:
            st = os_stat(src_str)
        except OSError:
            text = read_source_text(src_file)[0]
            yield src_file, strip_comment_blocks(text)
            continue
        key = (src_str, st.st_mtime_ns, st.st_size, st.st_ino)
        hit_text: str | None = None
        with memo_lock:
            hit = memo.get(key)
            if hit is not None:
                memo.move_to_end(key)
                hit_text = hit[1]
        # Never yield while holding memo_lock: suspending inside ``with
        # memo_lock`` held ``_STRIPPED_SOURCE_LOCK`` across the consumer's
        # whole per-file parse, stalling concurrent walks and
        # self-deadlocking a consumer that re-entered the memo on this
        # thread. The consumer runs arbitrary work at the yield point,
        # and a second walk on another thread would block on the lock
        # until this generator resumes -- a consumer that joins that
        # thread first deadlocks.
        if hit_text is not None:
            yield src_file, hit_text
            continue
        try:
            raw_bytes = src_file.read_bytes()
        except OSError:
            text = read_source_text(src_file)[0]
        else:
            # Decode the bytes already in hand; a BOM used to re-open the file.
            encoding = detect_source_encoding(raw_bytes)
            text = raw_bytes.decode(encoding, errors="replace")
        yield src_file, _stripped_source(src_str, st.st_mtime_ns, st.st_size, st.st_ino, text)


def _record_declaration(
    node: typing.Any,
    raw: bytes,
    at_file_scope: bool,
    externs: dict[str, dict[str, typing.Any]],
    deferred: dict[str, dict[str, typing.Any]],
    node_text: typing.Any,
) -> None:
    has_extern = False
    has_skip = False
    for c in node.named_children:
        if c.type == "storage_class_specifier":
            st = node_text(c, raw)
            if st == "extern":
                has_extern = True
            elif st in ("static", "register"):
                has_skip = True
    if not has_extern and (
        not at_file_scope
        or has_skip
        or any(c.type == "init_declarator" for c in node.children_by_field_name("declarator"))
    ):
        return
    decl_text = node_text(node, raw).rstrip("; ").strip()
    if not decl_text:
        return
    body_check = decl_text[:-1] if decl_text.endswith(";") else decl_text
    if ";" in body_check or "{" in body_check or "}" in body_check or "#" in body_check:
        return
    # Fast-path: reuse the already-parsed tree-sitter declaration node instead of
    # re-running parse_c_source() via parse_extern_decl(). Fall back only when an
    # implicit-int calling convention needs the ``int `` prefix injection.
    after_extern = _EXTERN_PREFIX_RE.sub("", body_check, count=1).lstrip()
    after_declspec = (
        _DECLSPEC_RE.sub("", after_extern).lstrip() if "spec" in after_extern else after_extern
    )
    if _CONVENTION_TOKEN_RE.match(after_declspec) is not None:
        info = parse_extern_decl(decl_text)
    else:
        info = _parse_declaration_node(node, raw, decl_text, implicit_int=False)
    if not info:
        return
    name = info["name"]
    if has_extern:
        if name not in externs:
            externs[name] = info
    elif name not in externs and name not in deferred:
        deferred[name] = info


def collect_extern_info(src_dir: Path) -> dict[str, dict[str, typing.Any]]:
    """``symbol_name -> info`` from the file-scope declarations in *src_dir*'s sources.

    Two passes, so an explicit ``extern`` wins and first-seen wins inside each:
    ``extern`` declarations first, then other file-scope declarations without
    initializers or ``static``/``typedef`` storage classes.  Declarations inside
    function bodies are locals, not link symbols, and are skipped (unless
    explicitly ``extern``).
    """
    from rebrew.c_syntax.parser import node_text, parse_c_source

    externs: dict[str, dict[str, typing.Any]] = {}
    deferred: dict[str, dict[str, typing.Any]] = {}
    for _src_file, text in _stripped_sources(src_dir):
        masked = mask_msvc_syntax(text)
        masked = _DECLSPEC_RE.sub(lambda m: " " * len(m.group(0)), masked)
        tree, _masked_bytes = parse_c_source(masked)
        raw = text.encode("utf-8", errors="surrogateescape")

        stack = [(tree.root_node, True)]
        while stack:
            node, at_file_scope = stack.pop()
            kind = node.type
            if kind == "declaration" and not node.has_error:
                _record_declaration(node, raw, at_file_scope, externs, deferred, node_text)
                continue
            if kind == "type_definition":
                continue
            child_scope = at_file_scope and kind in FILE_SCOPE_CONTAINERS
            if not child_scope and raw.find(b"extern", node.start_byte, node.end_byte) < 0:
                continue
            for child in reversed(node.named_children):
                stack.append((child, child_scope))

    for name, info in deferred.items():
        externs.setdefault(name, info)
    return externs


def _called_identifiers_in_source(text: str) -> set[str]:
    """Identifiers directly invoked via ``call_expression`` in *text*."""
    from rebrew.c_syntax.parser import node_text, parse_c_source

    tree, data = parse_c_source(mask_msvc_syntax(text))
    called: set[str] = set()
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type == "identifier":
                called.add(node_text(fn, data))
        stack.extend(node.named_children)
    return called


def _write_target(node: typing.Any, data: bytes) -> tuple[str, bool] | None:
    """Return ``(identifier_name, is_pointee_store)`` for an assignment/update LHS, or None."""
    from rebrew.c_syntax.parser import node_text

    pointee = False
    cur = node
    while cur is not None:
        while cur is not None and cur.type == "parenthesized_expression":
            inner = [c for c in cur.named_children if c.type != "comment"]
            if len(inner) != 1:
                return None
            cur = inner[0]
        if cur is None:
            return None
        kind = cur.type
        if kind == "identifier":
            return node_text(cur, data), pointee
        if kind == "field_expression":
            op = cur.child_by_field_name("operator")
            if op is None or node_text(op, data).strip() != ".":
                # ``p->field = x`` writes the pointee, not the pointer object.
                return None
            cur = cur.child_by_field_name("argument")
            continue
        if kind == "subscript_expression":
            pointee = True
            cur = cur.child_by_field_name("argument")
            continue
        if kind == "pointer_expression":
            op = cur.child_by_field_name("operator")
            if op is None or node_text(op, data).strip() != "*":
                return None
            pointee = True
            cur = cur.child_by_field_name("argument")
            continue
        return None
    return None


def _counts_as_written_object(
    name: str, is_pointee: bool, info_by_name: dict[str, dict[str, typing.Any]]
) -> bool:
    """Whether a ``(name, is_pointee)`` write target forbids a ``const`` definition.

    Single owner for the rule shared by :func:`collect_written_symbols` (the
    standalone scan) and the ``collect_written`` tail of
    :func:`_collect_externs` (the cached scan): the two copies must not drift,
    or a symbol could be emitted ``const`` by one path and writable by the
    other. A function name never counts; a pointee store counts only when the
    object is neither an array nor a pointer-typed object (``*p = x`` and
    ``p[i] = x`` write the pointee/storage, not the pointer object itself).
    """
    info = info_by_name.get(name)
    if info and info.get("is_func"):
        return False
    pointee_store = is_pointee and not (info and info.get("is_array"))
    return not (pointee_store and info and "*" in str(info.get("type", "")))


def collect_written_symbols(
    src_dir: Path, extern_info: dict[str, dict[str, typing.Any]] | None = None
) -> set[str]:
    """Identifiers the sources assign to, increment or write through a member.

    A writable object cannot be emitted ``const``: the definition would land
    in ``.rdata`` and a caller's store would fault. A pointer dereference
    (``*p = x``, ``p[i] = x``, ``p->field = x``) writes the pointee, not the
    pointer object, and an array's element store writes its own storage. A
    store reached only through ``&symbol`` or a buffer passed to a callee
    cannot be seen here.
    """
    from rebrew.c_syntax.parser import parse_c_source

    info_by_name = extern_info or {}
    written: set[str] = set()
    for _src_file, text in _stripped_sources(src_dir):
        tree, data = parse_c_source(mask_msvc_syntax(text))
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            kind = node.type
            lhs: typing.Any = None
            if kind == "assignment_expression":
                lhs = node.child_by_field_name("left")
            elif kind == "update_expression":
                lhs = node.child_by_field_name("argument")
            if lhs is not None:
                target = _write_target(lhs, data)
                if target is not None:
                    name, is_pointee = target
                    if _counts_as_written_object(name, is_pointee, info_by_name):
                        written.add(name)
            stack.extend(node.named_children)
    return written


def section_ranges(reference: Path) -> list[tuple[int, int, str]]:
    """Loaded section ``(start, end, name)`` intervals of a local image."""
    from rebrew.formats.binary_loader import load_binary

    info = load_binary(reference)
    return sorted(
        ((s.va, s.va + s.size, s.name) for s in info.sections.values()),
        key=lambda item: item[0],
    )


def native_section(
    va: int, ranges: list[tuple[int, int, str]], *, starts: list[int] | None = None
) -> str:
    """Name of the loaded section that contains *va*, or ``""``.

    Without *starts*, probes linearly (correct for any order; single-probe
    callers and tests). With *starts* — the sorted starts matching *ranges*,
    as from :func:`section_ranges` — probes by bisect (same contract as
    ``data.scan._classify_in_ranges``), so a multi-row caller passes them
    once instead of rebuilding keys per probe.
    """
    if not ranges:
        return ""
    # Caller-supplied starts mark the sorted contract (collect_rdata_symbols);
    # a bare ranges list without starts is probed at most a few times, so a
    # linear scan stays correct for unsorted test lists and cheap for the
    # handful of sections a real image has.
    if starts is None:
        for start, end, name in ranges:
            if start <= va < end:
                return name
        return ""
    import bisect

    idx = bisect.bisect_right(starts, va) - 1
    while idx >= 0:
        start, end, name = ranges[idx]
        if start <= va < end:
            return name
        if idx == 0 or ranges[idx - 1][1] <= va:
            break
        idx -= 1
    return ""


def collect_rdata_symbols(
    metadata_dir: Path,
    module: str | None = None,
    ranges: list[tuple[int, int, str]] | None = None,
) -> set[str]:
    """C names whose managed data row lives in the reference ``.rdata``.

    With *ranges* from a reference image, the row VA decides the native
    section; without it the row's stored section does. A name qualified
    ``.data``/``.bss`` anywhere in scope stays writable: one stub TU cannot
    be read-only for one target and writable for another. *module* limits the
    rows to one target's metadata, which is the only unambiguous scope when
    the same name has different sections per target. Import slots belong to
    the linker and never get a stub.
    """
    from rebrew.metadata.data import load_data_metadata

    starts = [start for start, _end, _name in ranges] if ranges is not None else None
    sections: dict[str, set[str]] = {}
    for (row_module, va), row in load_data_metadata(metadata_dir, deepcopy=False).items():
        if module is not None and row_module != module:
            continue
        if row.get("storage_kind") == "import":
            continue
        name = row.get("name")
        section: str | None
        if ranges is not None:
            section = native_section(va, ranges, starts=starts)
        else:
            stored = row.get("section")
            if not isinstance(stored, str):
                continue
            section = stored
        if isinstance(name, str) and section and is_safe_c_ident(name):
            sections.setdefault(name, set()).add(section)
    writable = {".data", ".data1", ".bss"}
    return {name for name, found in sections.items() if ".rdata" in found and not found & writable}


def collect_conditional_callable_aliases(src_dir: Path) -> set[str]:
    """Names that conditional object-like macros may map from called symbols."""
    from rebrew.c_syntax.parser import parse_c_source

    aliases: set[str] = set()
    for _path, source in _stripped_sources(src_dir):
        if "define" not in source:
            continue
        called = _called_identifiers_in_source(source)
        tree, data = parse_c_source(source)
        pending = [(tree.root_node, False)]
        while pending:
            node, conditional = pending.pop()
            conditional = conditional or node.type in PREPROC_BRANCH_TYPES
            if conditional and node.type == "preproc_def":
                name = node.child_by_field_name("name")
                value = node.child_by_field_name("value")
                if name is not None and value is not None:
                    source_name = data[name.start_byte : name.end_byte].decode(
                        "utf-8", errors="surrogateescape"
                    )
                    target = (
                        data[value.start_byte : value.end_byte]
                        .decode("utf-8", errors="surrogateescape")
                        .strip()
                    )
                    if source_name in called and is_safe_c_ident(target):
                        aliases.add(target)
            pending.extend((child, conditional) for child in node.named_children)
    return aliases


_FACTS_QUERY_WRITES: typing.Any = None
_FACTS_QUERY_NO_WRITES: typing.Any = None
#: Guards first-use compilation of the two facts queries. Module-level
#: handles are process-wide; tree-sitter's ``Query`` constructor can release
#: the GIL, so two threads observing ``None`` would both compile and race the
#: assignment (same hazard as :class:`rebrew.matcher.mutations.queries.LazyQuery`).
#: Compilation itself runs under the lock so only one handle is published.
_FACTS_QUERY_LOCK = threading.Lock()
#: Serializes facts-cache publish in this process before the sidecar ``flock``.
#: Parallel ``gen-stubs`` / source walks otherwise last-write the whole JSON and
#: drop another process's newer per-file stamps (same ``file_lock`` pairing as
#: BinSync sync baselines).
_FACTS_CACHE_THREAD_LOCK = threading.Lock()
_FACTS_CACHE_VERSION = 1
_FACTS_CACHE_MIN_FILES = 64


def _facts_query(collect_written: bool) -> typing.Any:
    global _FACTS_QUERY_NO_WRITES, _FACTS_QUERY_WRITES
    with _FACTS_QUERY_LOCK:
        cached = _FACTS_QUERY_WRITES if collect_written else _FACTS_QUERY_NO_WRITES
        if cached is not None:
            return cached
        import tree_sitter_c
        from tree_sitter import Language, Query

        src = (
            "(call_expression function: (identifier) @call)\n"
            "(declaration) @decl\n(preproc_def) @pdef\n"
        )
        if collect_written:
            src += (
                "(assignment_expression left: (_) @assign_lhs)\n"
                "(update_expression argument: (_) @update_arg)\n"
            )
        query = Query(Language(tree_sitter_c.language()), src)
        if collect_written:
            _FACTS_QUERY_WRITES = query
        else:
            _FACTS_QUERY_NO_WRITES = query
        return query


def _facts_cache_path(src_dir: Path, collect_written: bool) -> Path | None:
    """Return ``<root>/.rebrew/metadata-doc/source-facts.<hash>.json`` when a project root exists."""
    import hashlib

    from rebrew.utils import resolved_path

    try:
        resolved_src = resolved_path(src_dir)
    except OSError:
        return None
    cur = resolved_src
    root: Path | None = None
    for _ in range(8):
        if (cur / ".rebrew").is_dir() or (cur / "rebrew-project.toml").is_file():
            root = cur
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    if root is None:
        return None
    tag = hashlib.blake2b(
        f"{os.fspath(resolved_src)}:{int(collect_written)}".encode(
            "utf-8", errors="surrogateescape"
        ),
        digest_size=8,
    ).hexdigest()
    return root / ".rebrew" / "metadata-doc" / f"source-facts.{tag}.json"


def _load_facts_cache(cache_path: Path) -> dict[str, list[typing.Any]]:
    log = logging.getLogger(__name__)
    try:
        raw = cache_path.read_bytes()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        # Missing cache is normal; unreadable must not read as empty facts.
        log.warning("could not read source-facts cache %s: %s", cache_path, exc)
        return {}
    try:
        import msgspec

        doc = msgspec.json.decode(raw)
    except Exception as exc:
        log.warning("source-facts cache %s is corrupt, ignoring it: %s", cache_path, exc)
        return {}
    if not isinstance(doc, dict) or doc.get("v") != _FACTS_CACHE_VERSION:
        return {}
    files = doc.get("files")
    return files if isinstance(files, dict) else {}


def _facts_entry_mtime_ns(entry: typing.Any) -> int:
    """``mtime_ns`` from a facts-cache file entry's stamp, or ``-1`` if absent."""
    if not isinstance(entry, list) or not entry:
        return -1
    stamp = entry[0]
    if not isinstance(stamp, list) or len(stamp) < 2:
        return -1
    try:
        return int(stamp[1])
    except TypeError, ValueError:
        return -1


def _save_facts_cache(cache_path: Path, entries: dict[str, list[typing.Any]]) -> None:
    """Publish *entries*, merging under lock so a concurrent walk cannot clobber newer stamps."""
    try:
        import msgspec

        from rebrew.utils import atomic_write_bytes, file_lock

        cache_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = cache_path.with_suffix(cache_path.suffix + ".lock")
        with _FACTS_CACHE_THREAD_LOCK, file_lock(lock_path):
            # Reload under the lock: another walk may have published since we
            # started. Keep the newer stamp per path; retain peers' keys we
            # did not touch so a partial walk cannot wipe their work.
            merged: dict[str, list[typing.Any]] = dict(_load_facts_cache(cache_path))
            for key, entry in entries.items():
                previous = merged.get(key)
                if previous is None or _facts_entry_mtime_ns(entry) >= _facts_entry_mtime_ns(
                    previous
                ):
                    merged[key] = entry
            payload = msgspec.json.encode({"v": _FACTS_CACHE_VERSION, "files": merged})
            atomic_write_bytes(cache_path, payload)
    except Exception as exc:
        # Best-effort cache: results stand without it, but a persistent
        # write failure must be visible instead of re-parsing every run.
        logging.getLogger(__name__).warning(
            "could not write source-facts cache %s: %s", cache_path, exc
        )
        return


_FAST_COMMENT_BLOCK_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|(/\*.*?\*/)',
    re.DOTALL,
)
_ORPHAN_STAR_LINE_RE = re.compile(r"(?:^|\n)[ \t]*\*")


def _strip_comment_blocks_fast(raw_text: str) -> str:
    """Fast quote-aware ``/* ... */`` stripper for ``collect_source_facts``.

    Falls back to :func:`strip_comment_blocks` if the text contains an
    unclosed ``/*`` or orphaned ``* ...`` continuation line.
    """
    if "/*" not in raw_text:
        if _ORPHAN_STAR_LINE_RE.search(raw_text) is None:
            return raw_text.replace("\r\n", "\n") if "\r" in raw_text else raw_text
        return strip_comment_blocks(raw_text)
    stripped = _FAST_COMMENT_BLOCK_RE.sub(
        lambda m: " " if m.group(1) is not None else m.group(0),
        raw_text,
    )
    if "/*" in stripped or _ORPHAN_STAR_LINE_RE.search(stripped) is not None:
        return strip_comment_blocks(raw_text)
    return stripped.replace("\r\n", "\n") if "\r" in stripped else stripped


def collect_source_facts(
    src_dir: Path,
    *,
    collect_written: bool = True,
) -> tuple[dict[str, dict[str, typing.Any]], set[str], set[str], set[str]]:
    """Collect extern info, called symbols, conditional aliases, and written symbols in one pass.

    Returns ``(extern_info, called, conditional_aliases, written_symbols)``.
    Walks and parses each ``.c`` and ``.h`` source only once, instead of once
    per collector.
    """
    from tree_sitter import QueryCursor

    from rebrew.c_syntax.parser import node_text, parse_c_source
    from rebrew.source.discovery import files_with_ext_strs
    from rebrew.utils import is_racy_stat

    externs: dict[str, dict[str, typing.Any]] = {}
    deferred: dict[str, dict[str, typing.Any]] = {}
    called: set[str] = set()
    aliases: set[str] = set()
    raw_writes: set[tuple[str, bool]] = set()
    file_strs = files_with_ext_strs(src_dir, {".c", ".h"})
    use_cache = len(file_strs) >= _FACTS_CACHE_MIN_FILES
    cache_path = _facts_cache_path(src_dir, collect_written) if use_cache else None
    cached_files = _load_facts_cache(cache_path) if cache_path is not None else {}
    next_cache: dict[str, list[typing.Any]] = {}
    cache_dirty = False

    cursor_writes: typing.Any = None
    cursor_no_writes: typing.Any = None
    file_scope_containers = FILE_SCOPE_CONTAINERS
    preproc_branches = PREPROC_BRANCH_TYPES
    os_stat = os.stat
    decl_cache: dict[tuple[bytes, bool], tuple[bool, dict[str, typing.Any] | None]] = {}
    decl_cache_get = decl_cache.get
    called_bytes_cache: dict[bytes, str] = {}
    called_bytes_get = called_bytes_cache.get
    externs_setdefault = externs.setdefault
    deferred_setdefault = deferred.setdefault
    called_update = called.update
    aliases_update = aliases.update
    raw_writes_add = raw_writes.add

    for src_str in file_strs:
        try:
            st = os_stat(src_str)
            stamp: list[int] | None = [st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size]
        except OSError:
            stamp = None

        hit = cached_files.get(src_str) if stamp is not None else None
        if hit is not None and isinstance(hit, list) and len(hit) == 6 and hit[0] == stamp:
            next_cache[src_str] = hit
            for name, info in hit[1]:
                externs_setdefault(name, info)
            for name, info in hit[2]:
                if name not in externs:
                    deferred_setdefault(name, info)
            if hit[3]:
                called_update(hit[3])
            if hit[4]:
                aliases_update(hit[4])
            if hit[5]:
                for w_name, w_ptr in hit[5]:
                    raw_writes_add((w_name, w_ptr))
            continue

        cache_dirty = True
        src_file = Path(src_str)
        try:
            raw_bytes = src_file.read_bytes()
        except OSError:
            raw_text = read_source_text(src_file)[0]
        else:
            # Decode the bytes already in hand; a BOM used to re-open the file.
            if raw_bytes.isascii():
                raw_text = raw_bytes.decode("ascii")
            else:
                encoding = detect_source_encoding(raw_bytes)
                raw_text = raw_bytes.decode(encoding, errors="replace")

        text = _strip_comment_blocks_fast(raw_text)
        if not text or text.isspace():
            if (
                cache_path is not None
                and stamp is not None
                and not is_racy_stat(stamp[1])
                and not is_racy_stat(stamp[2])
            ):
                next_cache[src_str] = [stamp, [], [], [], [], []]
            continue

        masked = mask_msvc_syntax(text)
        if "spec" in masked and (
            "__declspec" in masked
            or "_declspec" in masked
            or "spec(" in masked
            or "spec " in masked
        ):
            masked = _DECLSPEC_RE.sub(lambda m: " " * len(m.group(0)), masked)
        tree, masked_bytes = parse_c_source(masked)
        raw = masked_bytes if masked is text else text.encode("utf-8", errors="surrogateescape")
        has_define = "define" in text
        want_writes = collect_written and ("=" in text or "++" in text or "--" in text)
        if want_writes:
            if cursor_writes is None:
                cursor_writes = QueryCursor(_facts_query(True))
            cursor = cursor_writes
        else:
            if cursor_no_writes is None:
                cursor_no_writes = QueryCursor(_facts_query(False))
            cursor = cursor_no_writes
        captures = cursor.captures(tree.root_node)

        file_called: set[str] = set()
        file_called_add = file_called.add
        for fn in captures.get("call", ()):
            fb = raw[fn.start_byte : fn.end_byte]
            fn_name = called_bytes_get(fb)
            if fn_name is None:
                fn_name = fb.decode("utf-8", errors="replace")
                called_bytes_cache[fb] = fn_name
            file_called_add(fn_name)
        called_update(file_called)

        file_raw_writes: set[tuple[str, bool]] = set()
        if want_writes:
            seen_ident_writes: set[bytes] = set()
            file_rw_add = file_raw_writes.add
            for lhs in captures.get("assign_lhs", ()):
                if lhs.type == "identifier":
                    lb = raw[lhs.start_byte : lhs.end_byte]
                    if lb not in seen_ident_writes:
                        seen_ident_writes.add(lb)
                        w_name = called_bytes_get(lb)
                        if w_name is None:
                            w_name = lb.decode("utf-8", errors="replace")
                            called_bytes_cache[lb] = w_name
                        file_rw_add((w_name, False))
                else:
                    target = _write_target(lhs, raw)
                    if target is not None:
                        file_rw_add(target)
            for arg in captures.get("update_arg", ()):
                if arg.type == "identifier":
                    ab = raw[arg.start_byte : arg.end_byte]
                    if ab not in seen_ident_writes:
                        seen_ident_writes.add(ab)
                        w_name = called_bytes_get(ab)
                        if w_name is None:
                            w_name = ab.decode("utf-8", errors="replace")
                            called_bytes_cache[ab] = w_name
                        file_rw_add((w_name, False))
                else:
                    target = _write_target(arg, raw)
                    if target is not None:
                        file_rw_add(target)
            raw_writes.update(file_raw_writes)

        file_aliases: set[str] = set()
        if has_define and file_called:
            for pdef in captures.get("pdef", ()):
                p = pdef.parent
                in_cond = False
                while p is not None:
                    if p.type in preproc_branches:
                        in_cond = True
                        break
                    p = p.parent
                if not in_cond:
                    continue
                name_node = pdef.child_by_field_name("name")
                val_node = pdef.child_by_field_name("value")
                if name_node is not None and val_node is not None:
                    source_name = node_text(name_node, raw)
                    if source_name in file_called:
                        target_val = node_text(val_node, raw).strip()
                        if is_safe_c_ident(target_val):
                            file_aliases.add(target_val)
            aliases_update(file_aliases)

        file_externs: dict[str, dict[str, typing.Any]] = {}
        file_deferred: dict[str, dict[str, typing.Any]] = {}
        for decl in captures.get("decl", ()):
            p = decl.parent
            if p is not None and p.type == "translation_unit":
                at_file_scope = True
            elif p is not None and p.type == "compound_statement":
                if raw.find(b"extern", decl.start_byte, decl.end_byte) < 0:
                    continue
                at_file_scope = False
            else:
                at_file_scope = True
                nested = False
                while p is not None:
                    ptype = p.type
                    if ptype in ("declaration", "type_definition"):
                        nested = True
                        break
                    if ptype not in file_scope_containers:
                        at_file_scope = False
                    p = p.parent
                if nested:
                    continue
                if not at_file_scope and raw.find(b"extern", decl.start_byte, decl.end_byte) < 0:
                    continue
            if decl.has_error:
                continue
            dkey = (raw[decl.start_byte : decl.end_byte], at_file_scope)
            cached_decl = decl_cache_get(dkey)
            if cached_decl is not None:
                c_is_ext, c_info = cached_decl
                if c_info is not None:
                    c_name = c_info["name"]
                    if c_is_ext:
                        file_externs.setdefault(c_name, c_info)
                    elif c_name not in file_externs:
                        file_deferred.setdefault(c_name, c_info)
                continue
            tmp_ext: dict[str, dict[str, typing.Any]] = {}
            tmp_def: dict[str, dict[str, typing.Any]] = {}
            _record_declaration(
                decl,
                raw,
                at_file_scope,
                tmp_ext,
                tmp_def,
                node_text,
            )
            if tmp_ext:
                c_name, c_info = next(iter(tmp_ext.items()))
                decl_cache[dkey] = (True, c_info)
                file_externs.setdefault(c_name, c_info)
            elif tmp_def:
                c_name, c_info = next(iter(tmp_def.items()))
                decl_cache[dkey] = (False, c_info)
                if c_name not in file_externs:
                    file_deferred.setdefault(c_name, c_info)
            else:
                decl_cache[dkey] = (False, None)

        for name, info in file_externs.items():
            externs_setdefault(name, info)
        for name, info in file_deferred.items():
            if name not in externs:
                deferred_setdefault(name, info)

        if (
            cache_path is not None
            and stamp is not None
            and not is_racy_stat(stamp[1])
            and not is_racy_stat(stamp[2])
        ):
            next_cache[src_str] = [
                stamp,
                list(file_externs.items()),
                list(file_deferred.items()),
                sorted(file_called),
                sorted(file_aliases),
                [[n, ptr] for n, ptr in sorted(file_raw_writes)],
            ]

    if cache_path is not None and (cache_dirty or len(next_cache) != len(cached_files)):
        _save_facts_cache(cache_path, next_cache)

    for name, info in deferred.items():
        externs_setdefault(name, info)

    written: set[str] = set()
    if collect_written:
        for name, is_pointee in raw_writes:
            if _counts_as_written_object(name, is_pointee, externs):
                written.add(name)

    return externs, called, aliases, written


_KNOWN_TYPES = {
    "ENT": "int",
    "Record*": "int*",
    "SlotEntry": "int",
    "WORD*": "unsigned short*",
    "WORD": "unsigned short",
    "DWORD": "unsigned int",
    "LPVOID": "void*",
    "LPDWORD": "unsigned int*",
    "dispatch_fn": "int",
    "handler_func": "int",
    "undefined *": "void*",
    "undefined*": "void*",
    "uint": "unsigned int",
    "ushort": "unsigned short",
    "ushort*": "unsigned short*",
    "uint*": "unsigned int*",
    "ulong": "unsigned long",
    "ulong*": "unsigned long*",
    "uchar": "unsigned char",
    "uchar*": "unsigned char*",
}

_C_PRIMITIVES = {
    "int",
    "char",
    "short",
    "long",
    "float",
    "double",
    "void",
    "unsigned",
    "signed",
    "const",
}

_DECLSPEC_RE = re.compile(r"\b(?:__declspec|_declspec|spec)\s*\([^()]*\)")
_WS_RUN_RE = re.compile(r"\s+")
_UINT_RE = re.compile(r"\buint\b")
_USHORT_RE = re.compile(r"\bushort\b")
_ULONG_RE = re.compile(r"\bulong\b")
_UCHAR_RE = re.compile(r"\buchar\b")
_STRUCT_PTR_RE = re.compile(r"struct\s+\w+\*")
_STRUCT_RE = re.compile(r"struct\s+\w+")
_UNRESOLVED_SYMBOL_RE = re.compile(
    r"error LNK20(?:01|19): unresolved external symbol (\S+)"
    # Borland TLINK32: Error: Unresolved external '_name' referenced from module a.c
    r"|Error: Unresolved external '([^'\s]+)'"
)
_TYPE_WORDS = _C_PRIMITIVES | {"volatile"}


def simplify_type_for_stub(type_str: str) -> str:
    """Map structs/typedefs to C89 basics — the stub TU includes only ``time.h``.

    ``__declspec`` and a ``spec()`` macro are stripped: a stub defines the
    symbol, and dllimport would hide that definition. An empty type is the
    old implicit ``int``. A word that is not a C type becomes ``int``, or
    ``void*`` when the declarator is a pointer.
    """
    type_str = _DECLSPEC_RE.sub(" ", type_str)
    type_str = _WS_RUN_RE.sub(" ", type_str).strip()
    if not type_str:
        return "int"
    type_str = _UINT_RE.sub("unsigned int", type_str)
    type_str = _USHORT_RE.sub("unsigned short", type_str)
    type_str = _ULONG_RE.sub("unsigned long", type_str)
    type_str = _UCHAR_RE.sub("unsigned char", type_str)
    if _STRUCT_PTR_RE.match(type_str):
        return "void*"
    if _STRUCT_RE.match(type_str):
        return "int"
    if type_str in _KNOWN_TYPES:
        return _KNOWN_TYPES[type_str]
    base = type_str.rstrip("*").strip()
    tokens = base.split()
    if len(tokens) == 1 and tokens[0] not in _C_PRIMITIVES:
        return "void*" if "*" in type_str else "int"
    words = [tok for tok in type_str.replace("*", " ").split() if tok]
    if any(word not in _TYPE_WORDS for word in words):
        return "void*" if "*" in type_str else "int"
    return type_str


def declares_const_object(type_text: str) -> bool:
    """True when *type_text* makes the declared object itself const.

    ``const char*`` points at const characters; the pointer object stays
    writable, so that stub belongs in ``.data``. ``char* const`` does not.
    """
    const_at = type_text.rfind("const")
    if const_at < 0:
        return False
    return const_at > type_text.rfind("*")


def const_object_type(type_text: str) -> str:
    """Qualify the declared object const without changing its initializer.

    ``int`` becomes ``const int``; ``int*`` becomes ``int* const``, so a
    pointer stub lands in ``.rdata`` while its pointee stays writable.
    """
    if declares_const_object(type_text):
        return type_text
    star_at = type_text.rfind("*")
    if star_at < 0:
        return f"const {type_text}".strip()
    before = type_text[: star_at + 1].rstrip()
    after = type_text[star_at + 1 :].strip()
    return " ".join(part for part in (before, "const", after) if part)


def _param_inner(params_str: str) -> str:
    """The parameter list with its outer whitespace and parentheses removed."""
    inner = params_str.strip()
    if inner.startswith("("):
        inner = inner[1:]
    if inner.endswith(")"):
        inner = inner[:-1]
    return inner.strip()


def simplify_params_for_stub(params_str: str) -> str:
    """Simplify each parameter type. Names and ``...`` stay put."""
    inner = _param_inner(params_str)
    if not inner or inner == "void":
        return "(void)"
    parsed = _parse_param_list_nodes(params_str)
    if parsed is None:
        return "(void)"
    items, _used = parsed
    if not items:
        return "(void)"
    simplified: list[str] = []
    for type_text, name, is_variadic in items:
        if is_variadic or (type_text == "void" and name is None and len(items) == 1):
            simplified.append(type_text)
            continue
        simple = simplify_type_for_stub(type_text)
        simplified.append(f"{simple} {name}" if name else simple)
    return "(" + ", ".join(simplified) + ")"


def ensure_param_names(params_str: str) -> str:
    """MSVC6 requires parameter names in definitions, not just types.

    ``(int, char*, void*)`` -> ``(int a, char* b, void* c)``; leaves
    already-named params and ``(void)`` untouched.
    """
    inner = _param_inner(params_str)
    if not inner or inner in ("void", "..."):
        return params_str
    parsed = _parse_param_list_nodes(params_str)
    if parsed is None:
        return params_str
    items, used_names = parsed
    param_names = "abcdefghijklmnop"
    result_parts: list[str] = []
    for i, (type_text, name, is_variadic) in enumerate(items):
        if is_variadic or (type_text == "void" and name is None and len(items) == 1):
            result_parts.append(type_text)
            continue
        if name is None:
            stem = param_names[i] if i < len(param_names) else f"p{i}"
            gen = stem
            suffix = 1
            while gen in used_names:
                gen = f"{stem}_{suffix}"
                suffix += 1
            used_names.add(gen)
            result_parts.append(f"{type_text} {gen}")
        else:
            result_parts.append(f"{type_text} {name}")

    return "(" + ", ".join(result_parts) + ")"


def make_return_value(ret_type: str) -> str | None:
    """Appropriate return value for a stub function (None for void)."""
    rt = ret_type.strip()
    if rt == "void":
        return None
    if "*" in rt:
        return "(void*) 0"
    if rt == "float":
        return "0.0f"
    if rt == "double":
        return "0.0"
    return "0"


# --- generation ---------------------------------------------------------------

_GUESS_FUNCTION_RE = re.compile(
    r"(func_|FUN_|sub_|cleanup_|check_|compute_|create_|find_|free_|get_|"
    r"search_|setup_|locked_|rand_|crt_|debug_|log_|assert_|game_|stream_|"
    r"mem_|write_|entity_|another_|compress_|classify|RecvGameSavegame|"
    r"FreeCommandBuffer|FreeHeapBlockWithRuntimeLock|WriteFileBufferLocked|"
    r"RandomBelow)"
)


def _guess_function(name: str) -> bool:
    """No extern info: guess from naming conventions whether *name* is a function."""
    return bool(_GUESS_FUNCTION_RE.match(name))


#: Keys a ``--specials`` document and one ``[specials.<symbol>]`` table may hold.
_SPECIALS_KEYS = frozenset({"specials", "bss_arrays", "bss_tail_size", "keep_stub_exceptions"})
_SPECIAL_ENTRY_KEYS = frozenset({"decl", "impl", "kind"})


def _is_count(value: typing.Any) -> bool:
    """A non-negative TOML integer (``bool`` is an ``int`` subclass, not one)."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _load_specials(path: Path) -> dict[str, typing.Any]:
    """The ``--specials`` document at *path*, or ``ValueError`` naming the bad field.

    The schema is the one the module docstring shows: ``bss_arrays`` an array
    of ``[name, size]`` pairs, ``bss_tail_size`` a non-negative integer,
    ``keep_stub_exceptions`` an array of strings, and each
    ``[specials.<symbol>]`` a table with a string ``impl`` and optional string
    ``decl``/``kind``.  An unknown key is refused too: the selected-update
    digest serializes the whole document as JSON.
    """

    import tomllib

    def bad(field: str, expected: str) -> ValueError:
        return ValueError(f"{path}: {field} must be {expected}")

    try:
        doc = load_tomllib(path)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"{path}: {exc}") from exc
    unknown = sorted(set(doc) - _SPECIALS_KEYS)
    if unknown:
        raise ValueError(f"{path}: unknown key(s) {unknown}")
    if "bss_tail_size" in doc and not _is_count(doc["bss_tail_size"]):
        raise bad("bss_tail_size", "a non-negative integer")
    arrays = doc.get("bss_arrays", [])
    if not isinstance(arrays, list):
        raise bad("bss_arrays", "an array of [name, size] pairs")
    for n, row in enumerate(arrays):
        if not (
            isinstance(row, list)
            and len(row) == 2
            and isinstance(row[0], str)
            and _is_count(row[1])
        ):
            raise bad(f"bss_arrays[{n}]", "a [name, size] pair")
    exceptions = doc.get("keep_stub_exceptions", [])
    if not isinstance(exceptions, list) or not all(isinstance(e, str) for e in exceptions):
        raise bad("keep_stub_exceptions", "an array of strings")
    entries = doc.get("specials", {})
    if not isinstance(entries, dict):
        raise bad("specials", "a table")
    for symbol, entry in entries.items():
        where = f"specials.{symbol}"
        if not isinstance(entry, dict):
            raise bad(where, "a table")
        unknown = sorted(set(entry) - _SPECIAL_ENTRY_KEYS)
        if unknown:
            raise ValueError(f"{path}: {where} has unknown key(s) {unknown}")
        if not isinstance(entry.get("impl"), str):
            raise bad(f"{where}.impl", "a string")
        for key in ("decl", "kind"):
            if key in entry and not isinstance(entry[key], str):
                raise bad(f"{where}.{key}", "a string")
    return doc


def generate_stubs(
    unresolved: Iterable[str],
    extern_info: dict[str, dict[str, typing.Any]],
    specials: dict[str, typing.Any] | None = None,
    footer: str = "",
    called: Iterable[str] | None = None,
    conditional_callable_aliases: Iterable[str] | None = None,
    const_symbols: Iterable[str] | None = None,
) -> str:
    """The complete stub TU text for *unresolved* symbol names."""
    specials = specials or {}
    called_set: set[str] = set(called) if called is not None else set()
    alias_set = set(conditional_callable_aliases or ())
    const_set: set[str] = set(const_symbols or ())
    special_entries: dict[str, dict[str, typing.Any]] = specials.get("specials", {})
    bss_arrays: list[list[typing.Any]] = specials.get("bss_arrays", [])
    parsed_tail = try_parse_int(specials.get("bss_tail_size", 0) or 0)
    bss_tail = parsed_tail if parsed_tail is not None and parsed_tail >= 0 else 0

    # Several linker symbols can demangle to one C name. A set has no
    # stable choice, and a dict comprehension kept whichever symbol it
    # saw last. The stdcall spelling is the one a C definition can satisfy.
    grouped: dict[str, list[str]] = {}
    for sym in unresolved:
        name = demangle_cdecl(sym)
        if is_safe_c_ident(name):
            grouped.setdefault(name, []).append(sym)
    for name, symbols in grouped.items():
        if len(symbols) > 1 and any(fastcall_arity(symbol) is not None for symbol in symbols):
            raise ValueError(
                f"{name} has conflicting link decorations: {', '.join(sorted(symbols))}; "
                "generate separate stub translation units for these signatures"
            )
    demangled = {name: min(syms, key=_symbol_rank) for name, syms in grouped.items()}
    special_list: list[str] = []
    globals_list: list[str] = []
    functions_list: list[str] = []
    stdcall_list: list[str] = []
    fastcall_list: list[str] = []
    decorated_arity_by_name: dict[str, int] = {}
    string_globals: list[str] = []

    def _variants(name: str) -> tuple[str, str]:
        """Spellings a demangled name may appear under.

        The source may store the C name or one cdecl ``_``. Stripping
        every ``_`` looked ``_foo`` (from ``__foo``) up as ``foo``.
        """
        return (name, "_" + name)

    def _lookup(container: dict[str, typing.Any], name: str) -> typing.Any:
        for key in _variants(name):
            if key in container:
                return container[key]
        return None

    for name in sorted(demangled):
        original = demangled[name]
        if is_import_symbol(original):
            # A stub here would define a fake slot and hide the import library.
            continue
        if name in special_entries:
            special_list.append(name)
            continue
        info = _lookup(extern_info, name)
        if name in alias_set:
            raise ValueError(
                f"{name} may be a conditional callable alias; review its ABI and "
                "supply a --specials entry"
            )
        fast_arity = fastcall_arity(original)
        if fast_arity is not None:
            if (
                info
                and info.get("is_func")
                and info.get("calling_conv") == "__fastcall"
                and _stdcall_param_slots(info.get("params")) == fast_arity
            ):
                functions_list.append(name)
            else:
                fastcall_list.append(name)
                decorated_arity_by_name[name] = fast_arity
            continue
        arity = stdcall_arity(original)
        if arity is not None and not _extern_matches_stdcall(info, arity):
            stdcall_list.append(name)
            decorated_arity_by_name[name] = arity
            continue
        if name.startswith("s_"):
            string_globals.append(name)
        elif info and info["is_func"]:
            functions_list.append(name)
        elif info and not info["is_func"]:
            globals_list.append(name)
        elif not original.startswith(("_", "@", "?")):
            # Only stdcall names are undecorated (TLINK32: ``WinMain``); a cdecl or data
            # stub gets a ``_`` and never resolves the reference. The arity is unknown.
            stdcall_list.append(name)
            decorated_arity_by_name[name] = 0
        elif any(key in called_set for key in _variants(name)) or _guess_function(name):
            # Called somewhere in the sources, or the name heuristic says
            # function: either way a function stub, whatever the
            # declaration scan says.
            functions_list.append(name)
        else:
            globals_list.append(name)

    lines = [
        "/* Stub definitions for unresolved external symbols.",
        " * AUTO-GENERATED by rebrew build symbol-stubs",
        " * These are NOT part of the Rebrew matching pipeline - rebrew test",
        " * compiles individual files and does not use this file.",
        " *",
        " * DO NOT edit manually. Regenerate with: rebrew build symbol-stubs",
        " */",
        "",
        "/* Stub bodies ignore their parameters; bcc would stop at its 100-warning limit. */",
        "#ifdef __BORLANDC__",
        "#pragma warn -par",
        "#endif",
        "",
        "/* Global variable stubs */",
        "#include <time.h>",
        "",
    ]
    # Explicit zero initializers put writable data placeholders in the
    # MSVC6 object's .bss. A managed .rdata row or const declaration keeps
    # the object read-only when source stores do not require it writable.
    for name in sorted(globals_list):
        info = _lookup(extern_info, name)
        read_only = name in const_set or bool(info and declares_const_object(info["type"]))
        if info:
            var_type = simplify_type_for_stub(info["type"])
            if read_only:
                var_type = const_object_type(var_type)
            if info["is_array"]:
                try:
                    size = parse_c_integer_literal(info["array_size"] or "1")
                except ValueError:
                    size = 1
                size = max(size, 1)
                lines.append(f"{var_type} {name}[{size}] = {{0}};")
            else:
                lines.append(f"{var_type} {name} = 0;")
        else:
            lines.append(f"{'const ' if read_only else ''}int {name} = 0;")
    lines.append("")

    if bss_arrays:
        lines.append("/* Big BSS arrays (non-tentative; see --specials bss_arrays) */")
        for name, size in bss_arrays:
            if not is_safe_c_ident(name):
                continue
            parsed_size = try_parse_int(size)
            if parsed_size is None or parsed_size < 0:
                continue
            lines.append(f"char {name}[0x{parsed_size:x}] = {{0}};")
        lines.append("")

    if bss_tail > 0:
        lines.append("/* BSS tail pad: grows .data VS toward the reference (calibrate-bss) */")
        lines.append(f"unsigned char g_bss_tail[0x{bss_tail:x}] = {{0}};")
        lines.append("")

    if string_globals:
        lines.append("/* String literal globals */")
        for name in sorted(string_globals):
            info = _lookup(extern_info, name)
            decl_size = info["array_size"] if info and info["is_array"] else "1"
            read_only = name in const_set or bool(info and declares_const_object(info["type"]))
            qualifier = "const " if read_only else ""
            lines.append(f'{qualifier}char {name}[{decl_size}] = "";')
        lines.append("")

    if special_list:
        lines.append("/* Special forwarding stubs */")
        for name in sorted(special_list):
            spec = special_entries[name]
            if spec.get("decl"):
                lines.append(spec["decl"])
                lines.append("")
            lines.append(spec["impl"])
            lines.append("")

    lines.append("/* Function stubs */")
    for convention, names in (("__stdcall", stdcall_list), ("__fastcall", fastcall_list)):
        for name in sorted(names):
            # N counts all argument bytes; fastcall puts the first two int slots in registers.
            count = decorated_arity_by_name[name]
            raw_params = "(void)" if count == 0 else "(" + ", ".join(["int"] * count) + ")"
            params = ensure_param_names(raw_params)
            lines.append(f"int {convention} {name}{params}")
            lines.append("{")
            lines.append("\treturn 0;")
            lines.append("}")
            lines.append("")
    for name in sorted(functions_list):
        info = _lookup(extern_info, name)
        if info and info["is_func"]:
            ret_type = simplify_type_for_stub(info["type"])
            cc = info["calling_conv"] or "__cdecl"
            if demangled[name].startswith("_") and stdcall_arity(demangled[name]) is None:
                # A stale extern must not turn a requested cdecl symbol into a decorated one.
                cc = "__cdecl"
            params = info["params"] if info["params"] else "(void)"
            params = simplify_params_for_stub(params)
            params = ensure_param_names(params)
            ret_val = make_return_value(ret_type)
            if ret_val is None:
                lines.append(f"void {cc} {name}{params}")
                lines.append("{")
                lines.append("}")
            else:
                lines.append(f"{ret_type} {cc} {name}{params}")
                lines.append("{")
                lines.append(f"\treturn {ret_val};")
                lines.append("}")
        else:
            lines.append(f"int __cdecl {name}(void)")
            lines.append("{")
            lines.append("\treturn 0;")
            lines.append("}")
        lines.append("")

    # One search over the joined text instead of a regex call per line:
    # \b word boundaries mean a match never spans a newline, so this is the
    # same predicate as the per-line ``any``.
    if _WINAPI_MACRO_RE.search("\n".join(lines)):
        # Those words are macros. A definition that uses the bare word is a
        # syntax error unless this TU defines them.
        include_at = lines.index("#include <time.h>") + 1
        lines[include_at:include_at] = [
            "",
            "/* WINAPI, CALLBACK and APIENTRY are macros. The stub TU does not",
            " * include the header that defines them. */",
            "#ifndef WINAPI",
            "#define WINAPI __stdcall",
            "#endif",
            "#ifndef CALLBACK",
            "#define CALLBACK __stdcall",
            "#endif",
            "#ifndef APIENTRY",
            "#define APIENTRY __stdcall",
            "#endif",
        ]

    if footer:
        lines.append(footer.rstrip("\n"))
        lines.append("")

    return "\n".join(lines) + "\n"


# --- build integration ---------------------------------------------------------


def _defined_symbols(text: str, extern_vars: typing.Any = None) -> set[str]:
    """Names this stub TU defines (functions and file-scope data definitions).

    *extern_vars* shares a caller's already-parsed extern walk; computing
    it here would re-parse *text* (the function_filter keeps
    find_extern_variables off its memo).
    """
    from rebrew.c_syntax.parser import find_c_function_definitions

    funcs = {name for name, _line in find_c_function_definitions(text)}
    if extern_vars is None:
        extern_vars = find_extern_variables(
            text, include_definitions=True, function_filter=lambda _line: False
        )
    data_vars = {v.name for v in extern_vars if v.is_definition}
    return funcs | data_vars


def _data_definition_texts(text: str, extern_vars: typing.Any = None) -> dict[str, str]:
    """Map each file-scope data definition name in *text* to its declaration text.

    *extern_vars* shares a caller's already-parsed extern walk (see
    :func:`_defined_symbols`).
    """
    if extern_vars is None:
        extern_vars = find_extern_variables(
            text, include_definitions=True, function_filter=lambda _line: False
        )
    return {v.name: v.declaration for v in extern_vars if v.is_definition and v.declaration}


def _recover_interrupted_build(
    cmake_path: Path, cmake_backup: Path, exclude_file: Path | None
) -> None:
    """Undo what a killed ``_run_build`` left behind, before patching again.

    Without this a rerun would read the blanked ``CMakeLists.txt`` as the
    original (and fail: nothing left to blank) and never restore the
    ``.c.off`` stub TU.
    """
    if cmake_backup.exists():
        Path(cmake_backup).replace(cmake_path)
        console.print(f"[yellow]Restored {cmake_path.name} from an interrupted run[/yellow]")
    if exclude_file is not None and not exclude_file.exists():
        off = exclude_file.with_suffix(_EXCLUDED_SUFFIX)
        if off.exists():
            off.rename(exclude_file)
            console.print(f"[yellow]Restored {exclude_file.name} from an interrupted run[/yellow]")


def _run_build(
    root: Path,
    build_cmd: str,
    exclude_file: Path | None,
    cmake_stub_var: str | None,
    json_mode: bool = False,
) -> str:
    """Run *build_cmd* in *root*, returning combined output.

    *exclude_file* is renamed away for the duration (``.off``) and restored
    afterwards; *cmake_stub_var* temporarily blanks a ``set(NAME "path")``
    line in ``CMakeLists.txt`` so the stub TU drops out of the link.
    Attempt both restores in ``finally`` and report failures. A later run
    checks for interrupted-build backups before patching again.
    *build_cmd* is argv-split (no shell): operators who need pipes or
    redirection should ``2>&1 | rebrew build symbol-stubs`` instead of embedding
    shell metacharacters in ``--build-cmd``.
    """
    with _build_root_thread_lock(root):
        from rebrew.metadata.locking import file_transaction

        with file_transaction(root, "CMakeLists.txt"):
            return _run_build_locked(root, build_cmd, exclude_file, cmake_stub_var, json_mode)


def _run_build_locked(
    root: Path,
    build_cmd: str,
    exclude_file: Path | None,
    cmake_stub_var: str | None,
    json_mode: bool = False,
) -> str:
    """Body of :func:`_run_build`, called under the per-root build lock."""
    try:
        argv = safe_shlex_split(build_cmd)
    except ValueError as exc:
        error_exit(f"invalid --build-cmd: {exc}", json_mode=json_mode)
    if not argv:
        error_exit("--build-cmd is empty", json_mode=json_mode)

    cmake_path = root / "CMakeLists.txt"
    cmake_backup = cmake_path.with_name(cmake_path.name + _CMAKE_BACKUP_SUFFIX)
    _recover_interrupted_build(cmake_path, cmake_backup, exclude_file)
    # newline="": the backup/restore below must round-trip a CRLF
    # CMakeLists.txt byte-for-byte; universal-newline reads would strip the
    # CRs and atomic_write_text would then restore an LF-only file.
    # One open: a probing exists() stat before the read was a second syscall.
    try:
        original_cmake: str | None = cmake_path.read_text(encoding="utf-8", newline="")
    except FileNotFoundError:
        original_cmake = None
    patched_cmake: str | None = None
    renamed: tuple[Path, Path] | None = None

    try:
        if exclude_file is not None and exclude_file.exists():
            excluded = exclude_file.with_suffix(_EXCLUDED_SUFFIX)
            exclude_file.rename(excluded)
            # Recorded only after the rename lands, so the ``finally`` restore
            # never chases a file that was never created.
            renamed = (exclude_file, excluded)

        if cmake_stub_var and original_cmake is not None:
            patched = re.sub(
                rf'^(\s*set\(\s*{re.escape(cmake_stub_var)}\s+)"[^"]*"',
                r'\1""',
                original_cmake,
                count=1,
                flags=re.MULTILINE,
            )
            if patched != original_cmake:
                # Backup first: a kill before the ``finally`` restore leaves
                # it for the next run to put back.
                atomic_write_text(cmake_backup, original_cmake, encoding="utf-8")
                atomic_write_text(cmake_path, patched, encoding="utf-8")
                # Recorded only once both writes are on disk; a failed
                # backup write must not turn the restore into a
                # FileNotFoundError that hides the real failure.
                patched_cmake = patched
            else:
                error_exit(
                    f"--cmake-stub-var {cmake_stub_var}: no 'set({cmake_stub_var} \"...\")' "
                    f"line found in {cmake_path}",
                    json_mode=json_mode,
                )

        try:
            # Group kill: make/cmake children must not outlive a timeout.
            result: subprocess.CompletedProcess[str] = run_process_group(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=600,
                cwd=root,
            )
        except subprocess.TimeoutExpired:
            # A hung build must surface as a clean error, not a raw traceback.
            error_exit(f"build timed out after 600s: {build_cmd}", json_mode=json_mode)
        return result.stdout + result.stderr
    finally:
        # Each restore gets its own guard: a failed first restore must not
        # skip the second (which would leave the source tree renamed), and a
        # restore error must not replace the build failure it is cleaning up
        # after. The interrupted-build recovery on the next run is the
        # backstop, but the operator has to be told the tree is left patched.
        if patched_cmake is not None:
            try:
                Path(cmake_backup).replace(cmake_path)
            except OSError as exc:
                console.print(
                    f"[red]error:[/red] could not restore {cmake_path} from "
                    f"{cmake_backup.name}: {exc}"
                )
                # Only fail the command when nothing else is propagating: the
                # build error is the more useful one to report.
                if sys.exc_info()[0] is None:
                    error_exit(f"restore of {cmake_path} failed: {exc}", json_mode=json_mode)
        if renamed is not None:
            try:
                renamed[1].rename(renamed[0])
            except OSError as exc:
                console.print(
                    f"[red]error:[/red] could not restore {renamed[1].name} "
                    f"to {renamed[0].name}: {exc}"
                )
                if sys.exc_info()[0] is None:
                    error_exit(f"restore of {renamed[0].name} failed: {exc}", json_mode=json_mode)


#: Linker options whose value is an output file. ``--relink`` points each at a
#: temporary directory so probing never replaces the target's artifacts.
_RELINK_OUTPUT_OPTIONS = (
    "/out:",
    "/implib:",
    "/pdb:",
    "/map:",
    "-out:",
    "-implib:",
    "-pdb:",
    "-map:",
)


def _quote_rsp_token(token: str) -> str:
    return f'"{token}"' if any(ch.isspace() for ch in token) else token


def _run_relink(link_txt: Path, exclude_object: str, json_mode: bool = False) -> str:
    """Rerun CMake's link command for one target without *exclude_object*.

    *link_txt* is ``<build>/CMakeFiles/<target>.dir/link.txt``; it runs from
    ``<build>``, as CMake runs it. A response file naming the object is
    replaced by a filtered copy, and every output option is redirected into
    a temporary directory under ``<build>`` that is removed afterwards.
    Removing a source from a CMake Makefile target instead rewrites the
    target's ``flags.make``, which every object depends on, so the next
    build recompiles all of them. Returns the combined linker output.
    """
    import shutil
    import tempfile

    try:
        lines = [line for line in link_txt.read_text(encoding="utf-8").splitlines() if line.strip()]
    except OSError as exc:
        error_exit(f"cannot read --relink {link_txt}: {exc}", json_mode=json_mode)
    if len(lines) != 1:
        error_exit(
            f"--relink {link_txt} holds {len(lines)} commands; expected one link command",
            json_mode=json_mode,
        )
    try:
        argv = safe_shlex_split(lines[0], raise_on_error=True)
    except ValueError as exc:
        error_exit(f"invalid link command in {link_txt}: {exc}", json_mode=json_mode)
    build_dir = link_txt.resolve().parents[2]
    scratch = Path(tempfile.mkdtemp(prefix=".rebrew-relink-", dir=build_dir))
    try:
        removed = 0
        redirected = False
        relinked: list[str] = []
        for index, token in enumerate(argv):
            lowered = token.lower()
            option = next((o for o in _RELINK_OUTPUT_OPTIONS if lowered.startswith(o)), None)
            if option is not None and len(token) > len(option):
                name = Path(token[len(option) :].replace("\\", "/")).name
                relinked.append(token[: len(option)] + str(scratch / name))
                redirected = redirected or option.endswith("out:")
                continue
            if Path(token.replace("\\", "/")).name == exclude_object:
                removed += 1
                continue
            rsp = build_dir / token[1:] if token.startswith("@") else None
            if rsp is not None and rsp.is_file():
                items = safe_shlex_split(rsp.read_text(encoding="utf-8"), raise_on_error=True)
                kept = [
                    item for item in items if Path(item.replace("\\", "/")).name != exclude_object
                ]
                if len(kept) != len(items):
                    removed += len(items) - len(kept)
                    copy = scratch / f"{index}-{rsp.name}"
                    copy.write_text(
                        " ".join(_quote_rsp_token(i) for i in kept) + "\n", encoding="utf-8"
                    )
                    relinked.append(f"@{copy}")
                    continue
            relinked.append(token)
        if removed != 1:
            error_exit(
                f"--exclude-object {exclude_object} matched {removed} link inputs in {link_txt}; "
                "expected exactly one",
                json_mode=json_mode,
            )
        if not redirected:
            error_exit(
                f"--relink {link_txt} names no /out: option to redirect; refusing to "
                "overwrite the target's output",
                json_mode=json_mode,
            )
        try:
            result: subprocess.CompletedProcess[str] = run_process_group(
                relinked,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=600,
                cwd=build_dir,
            )
        except subprocess.TimeoutExpired:
            error_exit(f"relink timed out after 600s: {link_txt}", json_mode=json_mode)
        except OSError as exc:
            error_exit(f"cannot run the link command in {link_txt}: {exc}", json_mode=json_mode)
        return result.stdout + result.stderr
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def build_data_definition(row: dict[str, typing.Any]) -> str:
    """One zero-initialised C definition for a managed data row.

    Pure scaffold helper: ``name``, ``type``, ``size`` and ``storage_kind``
    decide the text. Literals are linker-owned by their string use, aliases
    and layout spans are views without a backing object definition, so
    neither gets a definition. Size is checked only when the element size
    is known (``int``, ``char``, pointers, arrays of them and the other
    integer widths); an unknown type emits its scalar spelling.
    """
    storage_kind = row.get("storage_kind") or "object"
    name = row.get("name")
    type_text = row.get("type")
    size = row.get("size")
    if not isinstance(name, str) or not is_safe_c_ident(name):
        raise ValueError(f"missing or invalid data name: {name!r}")
    if storage_kind == "literal":
        raise ValueError(f"{name} is a compiler literal, linker-owned by its string use in source")
    if storage_kind in {"alias", "span"}:
        raise ValueError(
            f"{name} is a view without a backing object definition (storage_kind={storage_kind})"
        )
    if storage_kind == "import":
        raise ValueError(f"{name} is a linker-owned import slot, not a definition")
    if storage_kind != "object":
        raise ValueError(f"{name}: invalid storage_kind {storage_kind!r}")
    if not isinstance(type_text, str) or not type_text.strip():
        raise ValueError(f"{name}: missing type")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise ValueError(f"{name}: missing or invalid size {size!r}")
    type_text = " ".join(type_text.split())

    base, dims = array_type_shape(type_text)
    if "[" in type_text and not dims:
        raise ValueError(f"{name}: missing or inconsistent type {type_text!r}")
    if any(not isinstance(d, int) or d <= 0 for d in dims):
        raise ValueError(f"{name}: missing or inconsistent type {type_text!r}")
    elem_size: int | None = 4 if "*" in base else _KNOWN_ELEM_SIZES.get(base)
    if elem_size is None:
        if dims:
            raise ValueError(f"{name}: missing or inconsistent type {type_text!r} for size {size}")
        return f"{base} {name} = 0;"
    dims_int: list[int] = [d for d in dims if isinstance(d, int)]
    total = elem_size
    for d in dims_int:
        total *= d
    if total != size:
        raise ValueError(f"{name}: size {size} does not equal type size {total} for {type_text!r}")
    bounds = "".join(f"[0x{d:x}]" if d >= 16 else f"[{d}]" for d in dims_int)
    if dims:
        return f"{base} {name}{bounds} = {{0}};"
    return f"{base} {name} = 0;"


# Elem sizes 32-bit target knows well enough to check a row against.
_KNOWN_ELEM_SIZES = {
    "char": 1,
    "signed char": 1,
    "unsigned char": 1,
    "short": 2,
    "short int": 2,
    "signed short": 2,
    "unsigned short": 2,
    "unsigned short int": 2,
    "int": 4,
    "signed int": 4,
    "unsigned int": 4,
    "long": 4,
    "long int": 4,
    "unsigned long": 4,
    "unsigned long int": 4,
    "signed long int": 4,
}


def _update_selected_stubs(
    content: str, specs: dict[str, typing.Any], symbols: list[str]
) -> tuple[str, list[dict[str, str]]]:
    """Update selected definitions, or append explicitly reviewed functions."""
    from rebrew.c_syntax.parser import (
        find_declarator_name,
        find_function_name_in_node,
        parse_c_source,
    )

    def definitions(source: str) -> dict[str, list[typing.Any]]:
        tree, data = parse_c_source(source)
        found: dict[str, list[typing.Any]] = {}
        pending = [(tree.root_node, True)]
        while pending:
            node, top = pending.pop()
            name: str | None
            if node.type in {"preproc_def", "preproc_function_def"}:
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    name = data[name_node.start_byte : name_node.end_byte].decode(
                        "utf-8", errors="surrogateescape"
                    )
                    found.setdefault(name, []).append((node, False, 1))
                continue
            if node.type in {"type_definition", "enumerator"}:
                decls = (
                    node.children_by_field_name("declarator")
                    if node.type == "type_definition"
                    else [node.child_by_field_name("name")]
                )
                for decl in decls:
                    name = find_function_name_in_node(decl, data) if decl is not None else None
                    if name:
                        found.setdefault(name, []).append((node, False, 1))
                if node.type == "type_definition":
                    pending.extend((child, False) for child in node.named_children)
                continue
            if node.type == "function_definition":
                decl = node.child_by_field_name("declarator")
                name = find_function_name_in_node(decl, data) if decl is not None else None
                if name:
                    found.setdefault(name, []).append((node, top, 1))
                continue
            if node.type == "declaration":
                decls = node.children_by_field_name("declarator")
                for decl in decls:
                    name = find_declarator_name(decl, data) or find_function_name_in_node(
                        decl, data
                    )
                    if name:
                        found.setdefault(name, []).append((node, top, len(decls)))
                continue
            pending.extend(
                (child, node.type == "translation_unit") for child in node.named_children
            )
        return found

    if len(symbols) != len(set(symbols)):
        raise ValueError("selected symbols must be distinct")
    existing = definitions(content)
    raw = content.encode("utf-8", errors="surrogateescape")
    replacements = []
    changes = []
    for symbol in symbols:
        if not is_safe_c_ident(symbol):
            raise ValueError(f"invalid symbol: {symbol}")
        matches = existing.get(symbol, [])
        if len(matches) > 1 or (matches and (not matches[0][1] or matches[0][2] != 1)):
            raise ValueError(f"expected one unambiguous top-level definition: {symbol}")
        node = matches[0][0] if matches else None
        old = (
            raw[node.start_byte : node.end_byte].decode("utf-8", errors="surrogateescape")
            if node is not None
            else ""
        )
        if old.lstrip().startswith("extern "):
            raise ValueError(f"not a definition: {symbol}")
        spec = specs.get("specials", {}).get(symbol, {})
        impl = spec.get("impl")
        if not isinstance(impl, str):
            raise ValueError(f"missing special implementation: {symbol}")
        impl = impl.strip()
        new_defs = definitions(impl)
        if node is None and (spec.get("kind") != "function" or not impl):
            raise ValueError(f"adding {symbol} requires a reviewed function implementation")
        if impl:
            new_tree, _ = parse_c_source(impl)
            nodes = [n for n in new_tree.root_node.named_children if n.type != "comment"]
            if (
                len(nodes) != 1
                or nodes[0].type != (node.type if node is not None else "function_definition")
                or nodes[0].has_error
                or (
                    node is None
                    and _STATIC_PREFIX_RE.search(
                        impl[: nodes[0].child_by_field_name("body").start_byte]
                    )
                )
                or impl.startswith("extern ")
                or len(new_defs.get(symbol, [])) != 1
                or len(new_defs) != 1
                or new_defs[symbol][0][2] != 1
            ):
                raise ValueError(f"special must define only {symbol}")
        if node is not None:
            replacements.append(
                (node.start_byte, node.end_byte, impl.encode("utf-8", errors="surrogateescape"))
            )
        else:
            suffix = ("" if not raw or raw.endswith(b"\n") else "\n") + impl + "\n"
            replacements.append(
                (len(raw), len(raw), suffix.encode("utf-8", errors="surrogateescape"))
            )
        changes.append(
            {
                "symbol": symbol,
                "action": "add" if node is None else "replace" if impl else "remove",
                "before": old,
                "after": impl,
            }
        )
    for start, end, replacement in sorted(replacements, reverse=True):
        raw = raw[:start] + replacement + raw[end:]
    return raw.decode("utf-8", errors="surrogateescape"), changes


def _publish_selected_stubs(
    target: Path, original: bytes, content: bytes, specials: Path, spec: bytes
) -> None:
    """Stage the original and publish without overwriting a concurrent path."""
    import tempfile

    from rebrew.metadata.coordinated import CoordinatedStage
    from rebrew.metadata.locking import file_transaction

    target = target.absolute()
    with file_transaction(target.parent, target.name):
        if target.is_symlink() or not target.is_file() or not file_bytes_equal(target, original):
            raise ValueError("output changed since preview")
        mode = target.stat().st_mode & 0o777
        fd, name = tempfile.mkstemp(prefix=".rebrew-stubs-", dir=target.parent)
        os.close(fd)
        backup = Path(name)
        stage = CoordinatedStage([target])
        moved = False
        try:
            Path(target).replace(backup)
            moved = True
            stage[target] = backup
            if not file_bytes_equal(backup, original) or backup.stat().st_mode & 0o777 != mode:
                raise ValueError("output changed during staging")
            if specials.is_symlink() or not file_bytes_equal(specials, spec):
                raise ValueError("specials changed during update")
            stage.publish(target, content, mode=mode)
            if (
                not file_bytes_equal(backup, original)
                or backup.stat().st_mode & 0o777 != mode
                or not stage.is_unchanged_publication(target)
                or specials.is_symlink()
                or not file_bytes_equal(specials, spec)
            ):
                raise ValueError("selected update inputs changed during publication")
        except BaseException as publication_error:
            restored = True
            if moved:
                try:
                    restored = publish_new_file(backup, target)
                except OSError as restore_error:
                    # The backup is the only remaining copy of the file the
                    # publication moved aside.  Deleting it here, or letting
                    # the restore error replace the publication error, loses
                    # both the cause and the bytes.
                    raise ValueError(
                        f"stub publication failed ({publication_error}); "
                        f"the original could not be restored ({restore_error}) "
                        f"and is retained at {backup}"
                    ) from publication_error
            if not restored:
                raise ValueError(
                    f"output preserved; original retained at {backup}"
                ) from publication_error
            backup.unlink(missing_ok=True)
            raise
        else:
            # Only after publication checked out: an unlink failure here is a
            # leftover temp, not a reason to roll the published file back.
            backup.unlink(missing_ok=True)


#: Bound on linker output read from stdin: an unbounded ``read()`` lets a
#: misbehaving build command exhaust memory; the parse only needs the
#: unresolved-symbol lines, and oversize input is refused like ops requests.
_MAX_LINKER_OUTPUT_BYTES = 64 << 20


@app.callback(invoke_without_command=True)
def main(
    output: Path = typer.Option(
        Path("src/symbol_stubs.c"), "--output", "-o", help="Output TU path"
    ),
    source_dir: Path | None = typer.Option(
        None, "--source-dir", help="Directory of reversed sources (.c and .h extern decl scan)"
    ),
    module: str | None = typer.Option(
        None,
        "--module",
        help="Target module whose data rows decide read-only placement "
        "(default: every module; a name writable in any stays writable)",
    ),
    reference: Path | None = typer.Option(
        None,
        "--reference",
        help="Reference image whose sections classify each data row VA "
        "(default: the row's stored section)",
    ),
    library_csv: Path | None = typer.Option(
        None, "--library-csv", help="Functions CSV to filter CRT library symbols"
    ),
    build_cmd: str | None = typer.Option(
        None,
        "--build-cmd",
        help="Build argv to run for LNK2001/2019 or TLINK32 output (no shell; pipe for redirects)",
    ),
    exclude_file: Path | None = typer.Option(
        None,
        "--exclude-file",
        help="With --build-cmd: temporarily rename this TU out of the build (.off)",
    ),
    cmake_stub_var: str | None = typer.Option(
        None,
        "--cmake-stub-var",
        help="With --build-cmd: blank 'set(VAR \"...\")' in CMakeLists.txt for the build",
    ),
    log: Path | None = typer.Option(
        None, "--log", help="Read linker output from this file instead of building/stdin"
    ),
    relink: Path | None = typer.Option(
        None,
        "--relink",
        help="CMake <build>/CMakeFiles/<target>.dir/link.txt to rerun without --exclude-object "
        "(link only; outputs go to a temporary directory)",
    ),
    exclude_object: str | None = typer.Option(
        None,
        "--exclude-object",
        help="With --relink: object file name to leave out of the link (e.g. symbol_stubs.c.obj)",
    ),
    specials: Path | None = typer.Option(
        None, "--specials", help="TOML with forwarding stubs, BSS arrays, pad size, and exceptions"
    ),
    footer: Path | None = typer.Option(
        None, "--footer", help="Text file appended verbatim (e.g. a _fltused marker)"
    ),
    update_symbol: list[str] | None = typer.Option(
        None,
        "--update-symbol",
        help="Update a definition or add a reviewed function from specials (repeatable)",
    ),
    update_data_symbol: list[str] | None = typer.Option(
        None,
        "--update-data-symbol",
        help="Append a zero-init data definition from the managed data row (repeatable)",
    ),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Generate a stub TU for unresolved linker symbols."""
    from rebrew.config import load_config
    from rebrew.workspace.config import walk_up_to_root

    root = Path.cwd()
    # Data rows, and their row-relative `file` paths, live in the project's
    # metadata directory, which need not be the directory the command runs in.
    project_root = walk_up_to_root(root)
    metadata_dir = load_config(project_root).metadata_dir if project_root is not None else root
    if (relink is None) != (exclude_object is None):
        error_exit(
            "--relink and --exclude-object must be given together",
            json_mode=json_output,
            kind="usage",
        )
    if relink is not None and (build_cmd or log is not None):
        error_exit(
            "--relink cannot be combined with --build-cmd or --log",
            json_mode=json_output,
            kind="usage",
        )
    if dry_run and build_cmd:
        error_exit(
            "--dry-run cannot run --build-cmd; pass --log or pipe linker output instead",
            json_mode=json_output,
            kind="usage",
        )

    if update_symbol or update_data_symbol:
        import hashlib
        import json

        from rebrew.metadata.data import load_data_metadata

        selector = "--update-symbol" if update_symbol else "--update-data-symbol"
        if update_symbol and specials is None:
            error_exit("--update-symbol requires --specials", json_mode=json_output)
        build_inputs = {
            "--build-cmd": build_cmd,
            "--log": log,
            "--relink": relink,
            "--source-dir": source_dir,
            "--library-csv": library_csv,
            "--footer": footer,
            "--exclude-file": exclude_file,
            "--cmake-stub-var": cmake_stub_var,
            "--module": module,
            "--reference": reference,
        }
        conflicting = [flag for flag, value in build_inputs.items() if value]
        if conflicting:
            error_exit(
                f"{', '.join(conflicting)} cannot be combined with {selector}"
                " (selected updates take only --specials and the output TU)",
                json_mode=json_output,
                kind="usage",
            )
        target = output if output.is_absolute() else root / output
        try:
            original = target.read_bytes().decode("utf-8", errors="surrogateescape")
            selected_spec: dict[str, typing.Any] = {}
            spec_bytes = b""
            if specials is not None:
                if specials.is_symlink():
                    raise ValueError("specials must not be a symlink")
                spec_bytes = specials.read_bytes()
                selected_spec = _load_specials(specials)
                if specials.is_symlink() or not file_bytes_equal(specials, spec_bytes):
                    raise ValueError("specials changed while loading")
            content, changes = _update_selected_stubs(original, selected_spec, update_symbol or [])
            data_rows: list[tuple[str, typing.Any, typing.Any, typing.Any]] = []
            if update_data_symbol:
                if len(update_data_symbol) != len(set(update_data_symbol)):
                    raise ValueError("selected data symbols must be distinct")
                if set(update_data_symbol) & set(update_symbol or []):
                    raise ValueError("selected symbols must be distinct across options")
                wanted_data = set(update_data_symbol)
                target_resolved = target.resolve()
                resolved_files: dict[str, Path] = {}
                rows_by_name: dict[str, list[tuple[tuple[str, int], dict[str, typing.Any]]]] = {}
                for key, row in load_data_metadata(metadata_dir, deepcopy=False).items():
                    row_name = row.get("name")
                    if not isinstance(row_name, str) or row_name not in wanted_data:
                        continue
                    stored_file = row.get("file")
                    if isinstance(stored_file, str) and stored_file:
                        resolved_row = resolved_files.get(stored_file)
                        if resolved_row is None:
                            row_path = Path(stored_file)
                            if not row_path.is_absolute():
                                row_path = metadata_dir / row_path
                            resolved_row = row_path.resolve()
                            resolved_files[stored_file] = resolved_row
                        if resolved_row != target_resolved:
                            continue
                    rows_by_name.setdefault(row_name, []).append((key, row))
                # One extern walk serves both: _defined_symbols and
                # _data_definition_texts each re-parsed *content* (the
                # function_filter keeps find_extern_variables off its memo).
                _content_vars = find_extern_variables(
                    content, include_definitions=True, function_filter=lambda _line: False
                )
                defined = _defined_symbols(content, _content_vars)
                existing_definitions = _data_definition_texts(content, _content_vars)
                # Accumulate suffixes, join once after the loop: ``content +=``
                # per symbol recopied the whole stub file each time.
                suffix_parts = [content]
                for symbol in update_data_symbol:
                    if not is_safe_c_ident(symbol):
                        raise ValueError(f"invalid symbol: {symbol}")
                    matches = rows_by_name.get(symbol, [])
                    if len(matches) != 1:
                        keys = ", ".join(
                            sorted(f"{module}.0x{va:08x}" for (module, va), _ in matches)
                        )
                        raise ValueError(
                            f"expected one unique data row: {symbol} (candidates: {keys})"
                        )
                    row = matches[0][1]
                    definition = build_data_definition(row)
                    data_rows.append(
                        (symbol, row.get("type"), row.get("size"), row.get("storage_kind"))
                    )
                    if symbol in defined:
                        # Convergent rerun: the definition this command would
                        # append is already present verbatim (modulo whitespace),
                        # so a retry after a lost response is a no-op. A different
                        # definition still refuses rather than silently keeping it.
                        existing = existing_definitions.get(symbol)
                        if existing is None or " ".join(existing.split()) != " ".join(
                            definition.split()
                        ):
                            raise ValueError(f"already defined: {symbol}")
                        changes.append(
                            {
                                "symbol": symbol,
                                "action": "unchanged",
                                "before": definition,
                                "after": definition,
                            }
                        )
                        continue
                    defined.add(symbol)
                    suffix = (
                        "" if not suffix_parts[-1] or suffix_parts[-1].endswith("\n") else "\n"
                    ) + definition
                    if not suffix.endswith("\n"):
                        suffix += "\n"
                    suffix_parts.append(suffix)
                    changes.append(
                        {
                            "symbol": symbol,
                            "action": "add",
                            "before": "",
                            "after": definition,
                        }
                    )
                content = "".join(suffix_parts)
            digest = hashlib.sha256(
                json.dumps(
                    [original, selected_spec, update_symbol, sorted(data_rows), update_data_symbol],
                    sort_keys=True,
                ).encode()
            ).hexdigest()
            if not dry_run:
                if expected_digest != digest:
                    raise ValueError("selected update digest does not match preview")
                _publish_selected_stubs(
                    target,
                    original.encode("utf-8", errors="surrogateescape"),
                    content.encode("utf-8", errors="surrogateescape"),
                    specials if specials is not None else Path(os.devnull),
                    spec_bytes,
                )
        except (OSError, ValueError) as exc:
            error_exit(str(exc), json_mode=json_output)
        result = {
            "digest": digest,
            "changes": changes,
            "written": not dry_run,
            "output": str(target),
        }
        print_report(result, json_output=json_output)
        return
    if expected_digest:
        error_exit(
            "--expected-digest requires --update-symbol or --update-data-symbol",
            json_mode=json_output,
        )

    if relink is not None and exclude_object is not None:
        console.print(f"[dim]relinking without {exclude_object}: {relink}[/dim]")
        linker_output = _run_relink(
            relink if relink.is_absolute() else root / relink, exclude_object, json_output
        )
    elif build_cmd:
        console.print(f"[dim]building: {build_cmd}[/dim]")
        if exclude_file is not None and not exclude_file.is_absolute():
            exclude_file = root / exclude_file
        linker_output = _run_build(
            root, build_cmd, exclude_file, cmake_stub_var, json_mode=json_output
        )
    elif log is not None:
        linker_output = log.read_text(encoding="utf-8", errors="replace")
    else:
        linker_output_bytes = sys.stdin.buffer.read(_MAX_LINKER_OUTPUT_BYTES + 1)
        if len(linker_output_bytes) > _MAX_LINKER_OUTPUT_BYTES:
            error_exit(
                f"linker output exceeds {_MAX_LINKER_OUTPUT_BYTES} bytes",
                json_mode=json_output,
            )
        linker_output = linker_output_bytes.decode("utf-8", errors="replace")
    unresolved = parse_unresolved_symbols(linker_output)
    if not unresolved:
        error_exit(
            "no unresolved symbols found — is the build configured without "
            "the stub TU? (see --build-cmd/--exclude-file/--cmake-stub-var)",
            json_mode=json_output,
        )

    spec_dict: dict[str, typing.Any] = {}
    if specials is not None:
        try:
            spec_dict = _load_specials(specials)
        except (OSError, ValueError) as exc:
            error_exit(str(exc), json_mode=json_output)

    if library_csv is not None:
        library_symbols = load_library_symbols(library_csv)
        exceptions = set(spec_dict.get("keep_stub_exceptions", []))
        stubbed: set[str] = set()
        skipped = 0
        for sym in unresolved:
            demangled = demangle_cdecl(sym)
            if sym in exceptions or demangled in exceptions:
                stubbed.add(sym)
            elif sym in library_symbols or demangled in library_symbols:
                skipped += 1
            else:
                stubbed.add(sym)
        if skipped:
            console.print(f"[dim]skipped {skipped} library symbols (provided by CRT lib)[/dim]")
        unresolved = stubbed
        if not unresolved:
            error_exit("all unresolved symbols are library symbols", json_mode=json_output)

    src = (root / source_dir) if source_dir is not None else root / "src"
    if not src.is_dir():
        error_exit(f"source directory not found: {src}", json_mode=json_output)
    # The reference section decides storage, and a caller store rules out
    # read-only storage. Writes reached only through &symbol or a callee are
    # not visible in the source scan.
    ranges = section_ranges(root / reference) if reference is not None else None
    rdata_symbols = collect_rdata_symbols(metadata_dir, module, ranges)
    extern_info, called, conditional_aliases, written_symbols = collect_source_facts(
        src, collect_written=bool(rdata_symbols)
    )
    const_symbols = rdata_symbols - written_symbols

    footer_text = read_source_text(footer)[0] if footer is not None else ""
    try:
        content = generate_stubs(
            unresolved,
            extern_info,
            spec_dict,
            footer_text,
            called=called,
            conditional_callable_aliases=conditional_aliases,
            const_symbols=const_symbols,
        )
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)

    # Symbols the existing output defines that this run does not reproduce.
    # Regeneration is by design (the TU is generated), but silently dropping
    # hand-carried stubs breaks the link (LNK2001) with no trace of why.
    target = output if output.is_absolute() else root / output
    dropped: list[str] = []
    if target.exists():
        old_symbols = _defined_symbols(target.read_text(encoding="utf-8", errors="replace"))
        dropped = sorted(old_symbols - _defined_symbols(content))
        if dropped and not json_output:
            console.print(
                f"[yellow]warning:[/] {len(dropped)} symbol(s) defined in "
                f"{target.name} are not reproduced by this run and will be dropped: "
                + ", ".join(dropped[:8])
                + (" …" if len(dropped) > 8 else "")
            )
            console.print(
                "[dim]carry them via --specials/--footer, or keep the existing file[/dim]"
            )

    payload: dict[str, typing.Any] = {
        "unresolved": len(unresolved),
        "externs": len(extern_info),
        "dropped_existing": dropped,
        "generated": content,
        "written": not dry_run,
    }
    if not dry_run:
        atomic_write_text(target, content, encoding="utf-8")
        payload["output"] = str(target)
    if json_output:
        json_print(payload)
        return
    if dry_run:
        print(content)
        return
    console.print(f"[green]build symbol-stubs:[/] wrote {target} ({len(unresolved)} symbols)")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
