"""prove.py — Symbolic equivalence prover for rebrew.

Uses angr and Z3 to compare x86 return registers and selected four-byte
memory values under the configured argument constraints, loop bounds, and
external-call models. This comparison can succeed for functions with
different register allocation or instruction order.

Architecture
~~~~~~~~~~~~
1. Extract function bytes from the target binary and the compiled object.
2. Load both into separate angr Projects using the ``blob`` backend
3. Take the calling convention, arg count, and return width from the parsed
   annotation's ``prototype`` (the raw declaration line in the C source; it is
   derived, never stored in rebrew-functions.toml)
4. Hook IAT-indirect calls with Win32 API-aware SimProcedures (constrained
   return values) to prevent path explosion from API calls.  An import with
   no model, also called through its jump thunk, fails the proof closed.
5. Apply user-specified argument constraints from ``prove_constraints``
   metadata (e.g. "arg3 is a pointer to a 24-byte struct")
6. Run symbolic execution on both with ``LoopSeer`` and timeout limits
7. Use Z3 to look for a difference in the modeled return registers or watched
   memory. For ``void`` functions, compare watched memory only.

angr is an optional dependency.  Import is guarded with a clear error
message directing users to ``uv tool install --reinstall 'rebrew[prove] @ git+https://github.com/maci0/rebrew.git@vX.Y.Z'``.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Never, cast, override
lazy import functools
lazy import math
lazy import struct
lazy import time
lazy import warnings
lazy from bisect import bisect_left
lazy from collections.abc import Callable
lazy from pathlib import Path

import typer
lazy from typer._click import globals as typer_click_globals

if TYPE_CHECKING:
    import angr  # only for annotations; runtime import is lazy

lazy import io

from rebrew import __version__
from rebrew.cli import (
    EXIT_ERROR,
    EXIT_MISMATCH,
    EXIT_OK,
    SOURCE_HELP,
    TTY_REQUIRED_KIND,
    WATCH_FILE_HELP,
    TargetOption,
    all_items_option,
    console,
    ensure_watch_terminal,
    error_exit,
    json_print,
    option_default,
    parse_va,
    require_config,
    require_non_negative,
    require_source_arg,
)
lazy from rebrew.angr_analysis import angr_available as angr_available
lazy from rebrew.binary.analysis import capstone_handle
lazy from rebrew.c_syntax.parser import (
    mask_comments_and_literals,
    mask_msvc_syntax,
    node_text,
    parse_c_source,
)
lazy from rebrew.compare.coff_reloc import build_iat_region, build_name_to_va, smart_reloc_compare
lazy from rebrew.compiler.compile import compile_to_obj
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.formats.binary_loader import extract_raw_bytes
lazy from rebrew.formats.import_table import parse_import_table
lazy from rebrew.matcher.parsers import (
    parse_obj_relocs_full,
    parse_obj_symbol_and_relocs,
    parse_obj_symbol_bytes,
)
lazy from rebrew.matching.prove_simprocs import CRITICAL_SECTION_STEPS, get_win32_simprocs
lazy from rebrew.matching.prove_writes import WriteObservations, global_ranges
lazy from rebrew.metadata.bindings import (
    find_source_binding_by_symbol,
    read_source_bindings,
    resolve_symbol,
)
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import (
    parse_int_literal,
    safe_shlex_split,
    try_parse_int,
    untrusted_ident,
    warnings_filters_locked,
)
lazy from rebrew.workspace.status import NEAR_MATCH_CANDIDATE_STATUSES

log = logging.getLogger(__name__)
_RETURN_SENTINEL = 0xBAADF00D

# ---------------------------------------------------------------------------
# Guarded angr import
# ---------------------------------------------------------------------------

# These commands install the extra into the uv tool environment that
# ``rebrew doctor`` and ``rebrew prove`` import.
# Pinned to this release's tag: an unpinned ``git+`` URL resolves the
# moving default branch (README pins the same form; see
# tests/test_packaging.py::test_extra_install_hints_name_the_distribution).
PROVE_TOOL_INSTALL = (
    "uv tool install --reinstall 'rebrew[prove] @ "
    f"git+https://github.com/maci0/rebrew.git@v{__version__}'"
)
PROVE_CHECKOUT_INSTALL = "uv tool install --reinstall --editable '/path/to/rebrew[prove]'"
_ANGR_MISSING_MSG = (
    "angr is required for 'rebrew prove'.  Install it with:\n"
    f"  {PROVE_TOOL_INSTALL}\n"
    "  From a checkout, install the extra into that same tool environment:\n"
    f"  {PROVE_CHECKOUT_INSTALL}"
)


def _require_angr() -> None:
    """Raise a clear error if angr cannot be imported."""
    try:
        import angr  # ruff: ignore[unused-import] -- real import: proves the install works
    except ImportError as exc:
        raise ImportError(_ANGR_MISSING_MSG) from exc


# ---------------------------------------------------------------------------
# Win32 API SimProcedures
# ---------------------------------------------------------------------------
#
# Common Win32 APIs that cause path explosion when symbolically executed.
# Each is modelled with an appropriate return value (symbolic, zero, or void).
# Memory-writing APIs (memcpy, memset) are modelled to update symbolic memory.


def _cached_verify_status(cfg: Any, va: int) -> str | None:
    """Return the verify-cache status for *va* (identity-guarded), or None.

    Like ``rebrew status`` and ``rebrew todo``, prefer the measured verify
    result when metadata STATUS lags. The prover's NEAR_MATCHING gate then
    accepts functions the verifier already classified as nearly matching.
    """
    from rebrew.verify.cache import cache_identity_matches, load_verify_cache_raw

    # Read-only: share the memoized document (status/todo do the same) instead
    # of deep-copying every nested entry, and read the one row's status without
    # reconstructing VerifyCacheEntry for the whole cache.
    raw = load_verify_cache_raw(cfg, isolate=False)
    if raw is None:
        return None
    # The whole identity, not just version+target: a cache left by a rebuild
    # of the target binary, or by a different compiler profile, holds verdicts
    # about a different image, and letting them gate prove's acceptance would
    # read another binary's EXACT as this one's.
    if not cache_identity_matches(raw, cfg):
        return None
    entries = raw.get("entries")
    if not isinstance(entries, dict):
        return None
    entry = entries.get(f"0x{va:08x}")
    if not isinstance(entry, dict):
        return None
    status = entry.get("status")
    return status if isinstance(status, str) else None


# ---------------------------------------------------------------------------
# Argument constraint support
# ---------------------------------------------------------------------------


def _apply_arg_constraints(
    state: Any,
    sym_args: list[Any],
    constraints: dict[str, Any],
    *,
    syms: dict[tuple[str, int], Any] | None = None,
) -> None:
    """Apply user-specified constraints to symbolic function arguments.

    *syms* is the per-run symbol table.  Callers that constrain the SAME
    arguments on two states (the equivalence prover's original and compiled
    sides) MUST pass one shared dict: ``claripy.BVS`` mints a fresh variable per
    call even for an identical name, so two independent calls install unrelated
    inputs and Z3 then "proves" a difference that the constraint was supposed to
    remove.  A caller constraining a single state can omit it.

    Constraint spec is a dict like::

        {"arg0": {"type": "pointer", "struct_size": 24},
         "arg1": {"type": "range", "min": 0, "max": 255}}

    Supported types:
        - ``pointer``: Allocate a concrete region and point the arg at it.
          Optional ``struct_size`` (default 32 bytes).  When a ``fields``
          dict is present, specific offsets within the allocated struct are
          initialised to constrained symbolic values (overriding the generic
          fill).  Field types:

          - ``handle``: Non-zero, non-INVALID_HANDLE_VALUE 32-bit symbolic.
          - ``pointer``: Concrete pointer to a secondary allocated region
            filled with symbolic bytes (``size`` subkey, default 32).
          - ``dword``: Unconstrained 32-bit symbolic (already handled by
            the generic fill — listed for completeness).
          - ``word``: Unconstrained 16-bit symbolic (stored as 32-bit LE).
          - ``byte``: Unconstrained 8-bit symbolic (stored as 32-bit LE).
          - ``zero``: Concrete zero (32-bit).
          - ``nonzero``: Non-zero 32-bit symbolic.
          - ``range``: Constrained to [min, max] (unsigned).
          - ``concrete``: A specific concrete value (``value`` subkey).

        - ``range``: Constrain to unsigned [min, max].
        - ``bitmask``: Only bits in ``mask`` may be set.
        - ``null``: Force arg == 0.
        - ``nonzero``: Force arg != 0.
    """
    from angr import claripy

    table: dict[tuple[str, int], Any] = {} if syms is None else syms

    def _sym(name: str, width: int) -> Any:
        """One symbolic variable per (name, width) for the whole run.

        Sharing the object across states makes both sides read the same input.
        Separate ``claripy.BVS`` calls create unrelated variables.
        """
        key = (name, width)
        sym = table.get(key)
        if sym is None:
            sym = claripy.BVS(name, width)
            table[key] = sym
        return sym

    def _constraint_int(value: Any, field: str, default: int) -> int:
        """Strict int for a prove_constraints value (TOML-backed).

        Bare ``int()`` truncated 12.9→12, invented 1 from True, and raised
        OverflowError on inf — escaping the ValueError-only INCONCLUSIVE
        handler in prove_equivalence. try_parse_int accepts hex/decimal
        strings too, matching the watched_vas/concrete readers in this file.
        """
        parsed = try_parse_int(value) if value is not None else default
        if parsed is None:
            raise ValueError(f"{field} must be an integer, got {value!r}")
        return parsed

    for key, spec in constraints.items():
        m = _ARG_KEY_RE.match(key)
        if not m or int(m.group(1)) >= len(sym_args):
            continue
        idx = int(m.group(1))
        arg = sym_args[idx]

        if not isinstance(spec, dict):
            continue
        constraint_type = spec.get("type", "unconstrained")

        if constraint_type == "pointer":
            if len(arg) != 32:
                raise ValueError(f"{key} must be a 32-bit address for a pointer constraint")
            struct_size = _constraint_int(spec.get("struct_size", 32), "struct_size", 32)
            if struct_size < 0:
                raise ValueError(f"struct_size must be non-negative, got {struct_size}")
            alloc_base = 0xA000_0000 + idx * 0x1000
            state.solver.add(arg == alloc_base)
            # Fill the pointed-to region with symbolic bytes in one bulk store
            # (reversed per LE dword matches per-dword endness="Iend_LE" stores).
            if struct_size > 0:
                dwords = [_sym(f"arg{idx}_field_{off:#x}", 32) for off in range(0, struct_size, 4)]
                if len(dwords) == 1:
                    state.memory.store(alloc_base, dwords[0], endness="Iend_LE")
                else:
                    state.memory.store(alloc_base, claripy.Concat(*(d.reversed for d in dwords)))

            # Deep field initialization: override specific offsets with
            # constrained symbolic values when a "fields" dict is present.
            fields = spec.get("fields")
            if fields and isinstance(fields, dict):
                for off_str, field_spec in fields.items():
                    off = parse_int_literal(str(off_str))
                    if not isinstance(field_spec, dict):
                        continue
                    ftype = field_spec.get("type", "dword")
                    addr = alloc_base + off

                    if ftype == "handle":
                        h = _sym(f"arg{idx}_handle_{off:#x}", 32)
                        state.solver.add(h != 0)
                        state.solver.add(h != 0xFFFFFFFF)
                        state.memory.store(addr, h, endness="Iend_LE")
                    elif ftype == "pointer":
                        # Allocate a secondary region for nested pointer
                        nested_base = 0xB000_0000 + idx * 0x1000 + off * 0x100
                        p = claripy.BVV(nested_base, 32)
                        state.memory.store(addr, p, endness="Iend_LE")
                        # Fill nested region with symbolic bytes in one bulk store
                        nested_size = _constraint_int(field_spec.get("size", 32), "size", 32)
                        if nested_size < 0:
                            raise ValueError(f"size must be non-negative, got {nested_size}")
                        if nested_size > 0:
                            nested_dwords = [
                                _sym(f"arg{idx}_nested_{off:#x}_{noff:#x}", 32)
                                for noff in range(0, nested_size, 4)
                            ]
                            if len(nested_dwords) == 1:
                                state.memory.store(nested_base, nested_dwords[0], endness="Iend_LE")
                            else:
                                state.memory.store(
                                    nested_base,
                                    claripy.Concat(*(d.reversed for d in nested_dwords)),
                                )
                    elif ftype == "word":
                        w = _sym(f"arg{idx}_word_{off:#x}", 16)
                        state.memory.store(addr, w.zero_extend(16), endness="Iend_LE")
                    elif ftype == "byte":
                        b = _sym(f"arg{idx}_byte_{off:#x}", 8)
                        state.memory.store(addr, b.zero_extend(24), endness="Iend_LE")
                    elif ftype == "zero":
                        state.memory.store(addr, claripy.BVV(0, 32), endness="Iend_LE")
                    elif ftype == "nonzero":
                        nz = _sym(f"arg{idx}_nz_{off:#x}", 32)
                        state.solver.add(nz != 0)
                        state.memory.store(addr, nz, endness="Iend_LE")
                    elif ftype == "range":
                        r = _sym(f"arg{idx}_range_{off:#x}", 32)
                        lo = _constraint_int(field_spec.get("min", 0), "min", 0)
                        hi = _constraint_int(field_spec.get("max", 0xFFFF_FFFF), "max", 0xFFFF_FFFF)
                        state.solver.add(claripy.UGE(r, lo))
                        state.solver.add(claripy.ULE(r, hi))
                        state.memory.store(addr, r, endness="Iend_LE")
                    elif ftype == "concrete":
                        val = parse_int_literal(str(field_spec.get("value", 0)))
                        state.memory.store(addr, claripy.BVV(val, 32), endness="Iend_LE")
                    # "dword" is already handled by the generic fill above

        elif constraint_type == "range":
            max_value = (1 << len(arg)) - 1
            lo = max(0, _constraint_int(spec.get("min", 0), "min", 0))
            hi = min(max_value, _constraint_int(spec.get("max", max_value), "max", max_value))
            if lo > hi:
                state.solver.add(claripy.BoolV(False))
            else:
                state.solver.add(claripy.UGE(arg, lo), claripy.ULE(arg, hi))

        elif constraint_type == "bitmask":
            mask = parse_int_literal(str(spec.get("mask", (1 << len(arg)) - 1)))
            state.solver.add((arg & ~mask) == 0)

        elif constraint_type == "null":
            state.solver.add(arg == 0)

        elif constraint_type == "nonzero":
            state.solver.add(arg != 0)


# ---------------------------------------------------------------------------
# Prototype parsing
# ---------------------------------------------------------------------------

# Calling conventions and MSVC qualifiers recognised in C prototypes.
# ``mask_msvc_syntax`` blanks these out before tree-sitter parses the C
# declaration, so we extract the function's own convention from the slice
# preceding the function's parameter list.
_CC_TOKEN_RE = re.compile(
    r"\b(__vectorcall|__thiscall|__fastcall|__clrcall|__stdcall|__cdecl"
    r"|REBREW_NAKED|APIENTRY|CALLBACK|WINAPI)\b"
)

#: ``arg<N>`` constraint key.
_ARG_KEY_RE = re.compile(r"arg(\d+)$")

#: MSVC stdcall symbol ``_Name@N``: the callee takes exactly N bytes of stack
#: arguments (``ret imm16`` bounds N).
_STDCALL_SYMBOL_RE = re.compile(r"^_[^@]+@(\d{1,5})$")
_MAX_STDCALL_ARG_BYTES = 0xFFFF


def _import_called(symbol: str, imports: frozenset[str]) -> str | None:
    """The import a relocation's *symbol* names (``_Sleep@4`` → ``Sleep``), or None."""
    for name in (symbol, symbol.removeprefix("_").partition("@")[0]):
        if name in imports:
            return name
    return None


_FIXED_WIDTH_INT_RE = re.compile(r"(u?)int(8|16|32|64)_t")
_SCOPED_NAME_RE = re.compile(r"(?:[A-Za-z_]\w*::)+")

#: ``esp`` at function entry; the incoming arguments sit above it.
_STACK_TOP = 0x7FFF0000
#: Lowest stack address: the default 1 MiB Win32 stack reserve below the top.
_STACK_FLOOR = _STACK_TOP - 0x100000
#: Most addresses one symbolic store may reach before the memory a stub can
#: read counts as unbounded.
_MAX_WRITE_TARGETS = 64
#: ``state.globals`` key of the ``(address, width)`` ranges the function
#: stored to, or None once a store could not be bounded.
_WRITTEN_KEY = "rebrew_prove_written"


def _extract_func_declarator(declarator: Any) -> tuple[Any | None, bool]:
    """Walk *declarator* to find the function's own ``function_declarator``.

    Returns ``(func_declarator, is_pointer_return)``.  Handles pointer returns
    (``void *foo(void)``) and functions returning function pointers
    (``int (*ret_fn(int a))(int, int)``).
    """
    is_pointer_return = False
    func_decl: Any = None
    cur = declarator
    while cur is not None:
        if cur.type == "pointer_declarator":
            is_pointer_return = True
            cur = cur.child_by_field_name("declarator")
        elif cur.type == "parenthesized_declarator":
            cur = cur.named_children[0] if cur.named_children else None
        elif cur.type == "function_declarator":
            func_decl = cur
            inner = cur.child_by_field_name("declarator")
            if inner is not None and inner.type in {
                "parenthesized_declarator",
                "pointer_declarator",
            }:
                cur = inner
            else:
                break
        else:
            break
    return func_decl, is_pointer_return


@dataclass(frozen=True, slots=True)
class _Scalar:
    width: int
    signed: bool = False
    pointer: bool = False

    def sim_type(self, angr: Any) -> Any:
        """Build the angr type only when the proof engine is requested."""
        types = angr.sim_type
        if self.pointer:
            return types.SimTypePointer(types.SimTypeBottom())
        name = {8: "SimTypeChar", 16: "SimTypeShort", 32: "SimTypeInt", 64: "SimTypeLongLong"}[
            self.width
        ]
        return getattr(types, name)(signed=self.signed)


@dataclass(frozen=True, slots=True)
class _Signature:
    cc: str
    args: tuple[_Scalar, ...]
    result: _Scalar | None
    implicit_this: bool


_SIGNATURE_CACHE: dict[str, _Signature] = {}
_SIGNATURE_CACHE_MAX = 256


def _integer_type(text: str) -> _Scalar:
    words = text.split()
    unsigned = "unsigned" in words
    base = " ".join(w for w in words if w not in ("unsigned", "signed"))
    widths = {
        "": 32,
        "int": 32,
        "long": 32,
        "long int": 32,
        "char": 8,
        "short": 16,
        "short int": 16,
        "long long": 64,
        "long long int": 64,
        "__int8": 8,
        "__int16": 16,
        "__int32": 32,
        "__int64": 64,
    }
    if text == "char":
        raise ValueError("plain char signedness depends on compiler flags")
    if text and base in widths:
        return _Scalar(widths[base], not unsigned)
    fixed = _FIXED_WIDTH_INT_RE.fullmatch(text)
    if fixed:
        return _Scalar(int(fixed[2]), not fixed[1])
    if text in ("size_t", "uintptr_t", "ptrdiff_t", "intptr_t"):
        return _Scalar(32, text in ("ptrdiff_t", "intptr_t"))
    raise ValueError(f"unsupported x86 ABI type {text!r}")


def _proof_signature(proto: str) -> _Signature:
    cached = _SIGNATURE_CACHE.get(proto)
    if cached is not None:
        return cached
    stripped = proto.strip()
    if not stripped:
        raise ValueError("missing or malformed function prototype")

    stripped = mask_comments_and_literals(stripped)
    src = stripped if stripped.endswith((";", "}")) else f"{stripped};"
    masked = mask_msvc_syntax(src)
    tree, masked_bytes = parse_c_source(masked)

    children = tree.root_node.named_children
    if len(children) != 1 or children[0].type not in {"declaration", "function_definition"}:
        raise ValueError("expected one function prototype")
    stmt = children[0]

    func_decl, is_pointer_return = _extract_func_declarator(stmt.child_by_field_name("declarator"))
    if func_decl is None:
        raise ValueError("missing or malformed function prototype")

    param_list = func_decl.child_by_field_name("parameters")
    if param_list is None:
        raise ValueError("missing or malformed function prototype")

    # Extract calling convention from original source bytes before the
    # function's own parameter list (ignoring any convention inside a
    # function-pointer parameter).  mask_msvc_syntax preserves byte offsets.
    orig_bytes = src.encode("utf-8", errors="surrogateescape")
    header_prefix = orig_bytes[: param_list.start_byte].decode("utf-8", errors="surrogateescape")
    cc_matches = _CC_TOKEN_RE.findall(header_prefix)
    cc = (cc_matches[-1] if cc_matches else "__cdecl").lstrip("_").lower()

    type_node = stmt.child_by_field_name("type")
    ret_type = node_text(type_node, masked_bytes).strip() if type_node is not None else ""

    # The C parser recovers a C++ qualified name as an ERROR before the declarator.
    errors = [c for c in stmt.named_children if c.type == "ERROR"]
    scoped = len(errors) == 1 and bool(
        _SCOPED_NAME_RE.fullmatch(node_text(errors[0], masked_bytes))
    )
    if (stmt.has_error and not scoped) or param_list.has_error:
        raise ValueError("malformed function prototype")
    if cc not in {"cdecl", "stdcall", "winapi", "callback", "apientry", "thiscall", "fastcall"}:
        raise ValueError(f"unsupported calling convention {cc}")
    if scoped and cc != "thiscall":
        raise ValueError("class-qualified prototype without explicit thiscall receiver ABI")
    if "__attribute__" in proto or "__declspec" in proto:
        raise ValueError("unmodeled function attributes")
    ptr = _Scalar(32, pointer=True)
    result = ptr if is_pointer_return else None if ret_type == "void" else _integer_type(ret_type)
    args: list[_Scalar] = []
    parameters = [p for p in param_list.named_children if p.type != "comment"]
    if not parameters and not scoped:
        raise ValueError("unspecified parameter list; use (void) for zero arguments")
    for param in parameters:
        typ = param.child_by_field_name("type")
        if param.type != "parameter_declaration" or typ is None:
            raise ValueError("variadic or unspecified parameter type")
        text = node_text(typ, masked_bytes)
        decl = param.child_by_field_name("declarator")
        if decl is None and text == "void" and len(parameters) == 1:
            break
        if decl is not None and decl.type != "identifier":
            if decl.type not in {
                "pointer_declarator",
                "abstract_pointer_declarator",
                "array_declarator",
                "abstract_array_declarator",
                "function_declarator",
                "abstract_function_declarator",
            }:
                raise ValueError("unsupported parameter declarator")
            args.append(ptr)
        else:
            # tree-sitter parses an unnamed MSVC 'unsigned __int64' suffix as an identifier.
            if decl is not None and node_text(decl, masked_bytes) in {
                "__int8",
                "__int16",
                "__int32",
                "__int64",
            }:
                text += " " + node_text(decl, masked_bytes)
            args.append(_integer_type(text))
    if cc == "thiscall" and not scoped and (not args or not args[0].pointer):
        raise ValueError("unqualified thiscall requires an explicit receiver pointer")
    sig = _Signature(cc, tuple(args), result, scoped)
    if len(_SIGNATURE_CACHE) >= _SIGNATURE_CACHE_MAX:
        _SIGNATURE_CACHE.pop(next(iter(_SIGNATURE_CACHE)))
    _SIGNATURE_CACHE[proto] = sig
    return sig


def _mem_value(state: Any, va: int) -> Any:
    """Load a 32-bit value at *va* from *state*, or ``None`` if unmapped.

    ``None`` means "this state does not map that address", which the
    comparison treats as a difference when only one side maps it.
    """
    try:
        return state.memory.load(va, 4)
    except Exception as exc:
        from angr import errors

        if isinstance(exc, errors.SimMemoryMissingError):
            return None
        raise _ProveError(f"INCONCLUSIVE: cannot read watched VA 0x{va:x}: {exc}") from exc


def _compare_state_pairs(
    states_orig: list[Any],
    states_comp: list[Any],
    check_edx: bool,
    watched_vas: list[int],
    check_eax: bool = True,
    return_width: int = 32,
) -> tuple[bool, str]:
    """Check return registers (EAX, optionally EDX) and watched memory equal.

    For each (orig, comp) terminal-state pair, a solver is built from the
    union of both states' constraints plus the disjunction "something
    differs" (registers and/or any watched-VA memory).  A satisfiable solver
    means that pair *can* differ → not equivalent.  Watched VAs compare 4
    bytes of memory at the same address on both sides; an address unmapped in
    both states is skipped (nothing to compare), unmapped in exactly one is a
    real difference.

    ``check_eax=False`` skips the EAX/EDX comparison entirely — used for
    ``void`` functions, where the return register is undefined at exit and
    the compiled value is arbitrary junk.  Callers must supply ``watched_vas``
    in that case (see :func:`prove_equivalence`), otherwise there is nothing
    to compare and the proof would be trivially true.
    """
    from angr import claripy

    reg_name = {8: "al", 16: "ax"}.get(return_width, "eax")
    regs_label = ""
    if check_eax:
        regs_label = reg_name.upper() + ("+EDX" if check_edx else "")
    mem_label = f"+mem({len(watched_vas)} VA)" if watched_vas else ""
    both_label = f"{regs_label}{mem_label}".lstrip("+") or "nothing"

    try:
        orig_memory = [[_mem_value(s, va) for va in watched_vas] for s in states_orig]
        comp_memory = [[_mem_value(s, va) for va in watched_vas] for s in states_comp]
    except _ProveError as exc:
        return False, str(exc)

    comp_regs = [
        (
            getattr(s.regs, reg_name) if check_eax else None,
            s.regs.edx if (check_eax and check_edx) else None,
        )
        for s in states_comp
    ]
    paired_compiled: set[int] = set()
    for s_orig, mem_orig in zip(states_orig, orig_memory, strict=True):
        paired = False
        eax_orig = getattr(s_orig.regs, reg_name) if check_eax else None
        edx_orig = s_orig.regs.edx if (check_eax and check_edx) else None
        orig_constraints = s_orig.solver.constraints
        can_differ = False
        diff_desc = ""
        for comp_index, s_comp in enumerate(states_comp):
            eax_comp, edx_comp = comp_regs[comp_index]
            mem_comp = comp_memory[comp_index]
            comp_constraints = s_comp.solver.constraints

            try:
                diff_terms: list[Any] = []
                if check_eax:
                    if check_edx:
                        diff_terms.append(claripy.Or(eax_orig != eax_comp, edx_orig != edx_comp))
                    else:
                        diff_terms.append(eax_orig != eax_comp)
                for m_orig, m_comp in zip(mem_orig, mem_comp, strict=True):
                    if m_orig is None and m_comp is None:
                        continue  # unmapped on both sides — nothing to compare
                    if m_orig is None or m_comp is None:
                        diff_terms.append(claripy.BoolV(True))  # mapped on one side only
                        break
                    diff_terms.append(m_orig != m_comp)

                has_constraints = bool(orig_constraints or comp_constraints)
                if not has_constraints:
                    if not diff_terms:
                        return False, "INCONCLUSIVE: no observable value on a feasible return path"
                    diff_expr = diff_terms[0] if len(diff_terms) == 1 else claripy.Or(*diff_terms)
                    paired = True
                    paired_compiled.add(comp_index)
                    is_false_fn = getattr(diff_expr, "is_false", None)
                    if callable(is_false_fn) and is_false_fn():
                        different = False
                        solver = None
                    else:
                        solver = claripy.Solver()
                        solver.add(diff_expr)
                        different = solver.satisfiable()
                else:
                    solver = claripy.Solver()
                    for expr in orig_constraints:
                        solver.add(expr)
                    for expr in comp_constraints:
                        solver.add(expr)
                    if not solver.satisfiable():
                        continue
                    if not diff_terms:
                        return False, "INCONCLUSIVE: no observable value on a feasible return path"
                    paired = True
                    paired_compiled.add(comp_index)
                    diff_expr = diff_terms[0] if len(diff_terms) == 1 else claripy.Or(*diff_terms)
                    is_false_fn = getattr(diff_expr, "is_false", None)
                    if callable(is_false_fn) and is_false_fn():
                        different = False
                    else:
                        solver.add(diff_expr)
                        different = solver.satisfiable()
            except claripy.ClaripyError as exc:
                return False, f"Unable to compare terminal states ({both_label}): {exc}"

            if different:
                can_differ = True
                try:
                    # One batch_eval call, one model: all counterexample values
                    # come from a single satisfying assignment, so the message
                    # is internally consistent (no independent solves).
                    assert solver is not None
                    mem_pairs = list(zip(watched_vas, mem_orig, mem_comp, strict=True))
                    exprs: list[Any] = []
                    if check_eax:
                        exprs += [eax_orig, eax_comp]
                        if check_edx:
                            exprs += [edx_orig, edx_comp]
                    for _va, m_o, m_c in mem_pairs:
                        if m_o is not None:
                            exprs.append(m_o)
                        if m_c is not None:
                            exprs.append(m_c)
                    vals = solver.batch_eval(exprs, 1)[0]
                    it = iter(vals)
                    desc_parts: list[str] = []
                    regs_same = True  # no register compared, nothing differs
                    if check_eax:
                        eax_o, eax_c = next(it), next(it)
                        if check_edx:
                            edx_o, edx_c = next(it), next(it)
                            regs_same = eax_o == eax_c and edx_o == edx_c
                            reg_part = (
                                f"{reg_name.upper()}={eax_o} vs {eax_c}, EDX={edx_o} vs {edx_c}"
                            )
                        else:
                            regs_same = eax_o == eax_c
                            reg_part = f"{reg_name.upper()}={eax_o} vs {eax_c}"
                        if not regs_same:
                            desc_parts.append(reg_part)
                    # Report the first differing watched VA when EAX agrees
                    # or the comparison omits EAX.
                    if watched_vas and regs_same:
                        for va, m_o, m_c in mem_pairs:
                            if m_o is None and m_c is None:
                                continue  # unmapped on both sides — not a difference
                            if m_o is None or m_c is None:
                                desc_parts.append(f"mem[0x{va:x}] mapped on one side only")
                                break
                            v_o, v_c = next(it), next(it)
                            if v_o != v_c:
                                desc_parts.append(f"mem[0x{va:x}]={v_o} vs {v_c}")
                                break
                    diff_desc = f"; {', '.join(desc_parts)}" if desc_parts else ""
                except Exception as exc:  # model extraction is best-effort
                    log.debug("counterexample model extraction failed: %s", exc, exc_info=True)
                    diff_desc = f" (difference detail unavailable: {exc})"
                break

        if can_differ:
            return False, (
                f"Z3 found a satisfying assignment where {both_label} differs "
                f"(checked {len(states_orig)} x {len(states_comp)} state pairs){diff_desc}"
            )

        if not paired:
            return False, "INCONCLUSIVE: an original return has no compatible compiled return"

    if not states_orig or len(paired_compiled) != len(states_comp):
        return False, "INCONCLUSIVE: incomplete terminal-state comparison"
    return True, (
        f"Proven equivalent ({both_label}; {len(states_orig)} original state(s), "
        f"{len(states_comp)} compiled state(s))"
    )


def _blob_may_have_loop(blob: bytes) -> bool:
    """Return False only when *blob* is a provably acyclic x86-32 DAG.

    Skips angr's ``LoopSeer`` (and its expensive ``CFGFast`` + ``LoopFinder``
    pass) for straight-line and strictly forward-branching functions. Any
    undecodable byte, backward/out-of-blob branch, indirect jump, ``loop*``
    instruction, intra-blob call, or missing Capstone returns True so
    ``LoopSeer`` still runs conservatively.
    """
    if not blob:
        return False
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32
    except ImportError:
        return True
    md = capstone_handle(CS_ARCH_X86, CS_MODE_32, detail=False)
    blob_len = len(blob)
    pos = 0
    for addr, size, mnem, op_str in md.disasm_lite(blob, 0):
        if addr != pos:
            return True
        pos = addr + size
        if mnem.startswith("loop"):
            return True
        if mnem.startswith("j"):
            try:
                target = int(op_str, 0)
            except ValueError:
                return True
            if target <= addr or target >= blob_len:
                return True
        elif mnem == "call" and size == 5 and blob[addr] == 0xE8:
            disp = int.from_bytes(blob[addr + 1 : addr + 5], "little", signed=True)
            target = (addr + 5 + disp) & 0xFFFFFFFF
            if 0 <= target < blob_len:
                return True
    return pos != blob_len


def _run_simulation(
    proj: angr.Project,
    state: angr.SimState[Any, Any],
    *,
    loop_bound: int,
    timeout: int,
    clock: Callable[[], float] | None = None,
    may_have_loop: bool = True,
) -> tuple[list[Any], str | None]:
    """Return confirmed function returns and any reason path coverage is incomplete."""
    import angr  # lazy import (angr is an optional extra)

    incomplete: list[str] = []

    def _check_address_coverage(current: Any) -> None:
        event = current.inspect.attrs
        selected = event.address_concretization_result
        if incomplete or selected is None:
            return
        address = event.address_concretization_expr
        if current.solver.satisfiable(extra_constraints=tuple(address != va for va in selected)):
            incomplete.append(
                f"address concretization omitted possible {event.address_concretization_action} targets"
            )

    state.inspect.b(
        angr.state_plugins.inspect.EventType.ADDRESS_CONCRETIZATION,
        when=angr.BP_AFTER,
        action=_check_address_coverage,
    )
    sm = proj.factory.simgr(state, save_unconstrained=True)
    if may_have_loop:
        sm.use_technique(angr.exploration_techniques.LoopSeer(bound=loop_bound))

    # Step-based timeout: angr's broad except handlers swallow SIGALRM,
    # so we step manually and check the monotonic clock each iteration
    # (wall-clock steps from NTP must not shrink or expand the budget).

    now = clock if clock is not None else time.monotonic
    # A huge programmatic timeout (10**320 s) overflows the float addition
    # to OverflowError; saturate to +inf (unbounded) like sweep's deadline.
    # NaN reads as unbounded too (nan comparisons are always false).
    try:
        deadline = now() + timeout
    except OverflowError:
        deadline = float("inf")
    if not math.isfinite(deadline):  # inf or NaN: unbounded
        deadline = float("inf")
    timed_out = False

    while sm.active:
        if now() > deadline:
            timed_out = True
            break
        sm.step()

    returns = [
        s for s in sm.deadended if s.addr == _RETURN_SENTINEL and s.history.jumpkind == "Ijk_Ret"
    ]
    if timed_out:
        incomplete.append("timed out")
    if spinning := sm.stashes.get("spinning"):
        incomplete.append(f"{len(spinning)} path(s) exceeded the loop bound")
    if sm.errored:
        incomplete.append(f"{len(sm.errored)} execution error(s): {sm.errored[0].error}")
    if sm.unconstrained:
        incomplete.append(f"{len(sm.unconstrained)} unconstrained exit(s)")
    if len(sm.deadended) != len(returns):
        incomplete.append("execution stopped outside a function return")
    return returns, ", ".join(incomplete) or None


def _find_call_sites(blob: bytes) -> list[int]:
    """Return offsets of direct external (``E8 rel32``) calls in *blob*.

    These are the calls that correspond to the compiled blob's reloc'd call
    sites and therefore need stub patching.  The filter excludes:
      * indirect calls (``FF /2``, e.g. IAT calls) — handled separately via
        the seeded IAT stubs;
      * intra-blob calls whose target lands inside the blob — these are
        internal control flow (same-TU helpers) and must not be stubbed;
      * a bare byte scan for 0xE8, which would also match the byte inside
        register-relative immediates (e.g. ``lea eax,[ebp-0x118]`` decodes
        as ``8d 85 e8 fe ff ff``).

    Linear disassembly from offset 0 uses capstone's instruction boundaries
    so only genuine ``call`` opcodes are considered; failures degrade to no
    patching rather than risking a corrupted displacement write.
    """
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32
    except ImportError:
        return []
    md = capstone_handle(CS_ARCH_X86, CS_MODE_32, detail=False)
    blob_len = len(blob)
    sites: list[int] = []
    for addr, size, mnem, _op_str in md.disasm_lite(blob, 0):
        if mnem != "call" or size != 5 or blob[addr] != 0xE8:
            continue
        disp = int.from_bytes(blob[addr + 1 : addr + 5], "little", signed=True)
        target = (addr + 5 + disp) & 0xFFFFFFFF
        if not (0 <= target < blob_len):
            sites.append(addr)
    return sites


def _fingerprint_args(solver: Any, args: tuple[Any, ...]) -> str:
    """Hashable fingerprint of stub arguments for per-call-site return sharing.

    Concrete args hash by value; symbolic args by their AST structure, which
    distinguishes distinct formulas (``strcmp(a, b)`` vs ``strcmp(c, d)``)
    while equating the same formula across both projects.  Python ``hash``
    on claripy ASTs is identity-based (two same-named ``BVS`` differ), so
    the key is structural: ``(op, name-or-value, children)``.
    """
    from angr import claripy

    def _key(a: Any) -> Any:
        if isinstance(a, claripy.ast.BV):
            if not a.symbolic:
                return ("BVV", solver.eval(a, 1)[0])
            # Per-site counter: index the formula's variables canonically so
            # the same constraint shape on two projects fingerprints equal.
            # The BVS name minifies as "<label>_<counter>_<bits>"; the label
            # is the stable part (the counter differs per process), and
            # distinct names within one formula stay distinct (strcmp(a, b)
            # vs strcmp(a, a)), as do different ops and concrete leaves.
            names = sorted(a.variables)

            def _label(var: str) -> str:
                stem, _, _ = var.rpartition("_")
                mid, _, _ = stem.rpartition("_")
                return mid or stem

            canon = {_label(name): f"v{i}_{_label(name)}" for i, name in enumerate(names)}

            def _node(n: Any) -> Any:
                if isinstance(n, claripy.ast.BV):
                    if not n.symbolic:
                        return ("BVV", solver.eval(n, 1)[0])
                    if n.op == "BVS":
                        leaf = next(iter(n.variables), str(n.args[0]))
                        return ("BVS", canon.get(_label(leaf), leaf))
                    return (n.op,) + tuple(
                        _node(c) if isinstance(c, claripy.ast.Base) else c for c in n.args
                    )
                return ("py", repr(n))

            return _node(a)
        return ("py", repr(a))

    parts: list[str] = []
    for a in args:
        try:
            parts.append(repr(_key(a)))
        except Exception:
            parts.append(f"r:{a!r}")
    return "|".join(parts)


def _record_write(state: Any) -> None:
    """``mem_write`` breakpoint: add the store's byte range to the state's record."""
    written = state.globals.get(_WRITTEN_KEY, ())
    event = state.inspect.attrs
    condition = event.mem_write_condition
    if written is None or (condition is not None and state.solver.is_false(condition)):
        return
    length = event.mem_write_length
    if length is None:
        # byte_width 0 would ZeroDivisionError mid-simulation (the broad
        # handler in _run_simulation's caller then discards the whole
        # proof as a generic failure), and a bool/non-int width silently
        # mis-scales the byte length; both leave the store unbounded,
        # like prove_writes._observe. type() rejects bool.
        byte_width: Any = getattr(state.arch, "byte_width", 0)
        if type(byte_width) is not int or byte_width <= 0:
            state.globals[_WRITTEN_KEY] = None
            return
        length = len(event.mem_write_expr) // byte_width
    address = event.mem_write_address
    # type() rejects bool: isinstance(True, int) is True and would record
    # a 1-byte write; a float/negative width from a corrupt or fake
    # solver must not reach range(width) in _fingerprint_memory, where
    # range(-8) is empty and the store would vanish from the fingerprint.
    widths = [length] if type(length) is int else state.solver.eval_upto(length, 2)
    if len(widths) == 1 and (type(widths[0]) is not int or widths[0] <= 0):
        state.globals[_WRITTEN_KEY] = None
        return
    if isinstance(address, bool):
        state.globals[_WRITTEN_KEY] = None
        return
    targets = (
        [address]
        if type(address) is int
        else state.solver.eval_upto(address, _MAX_WRITE_TARGETS + 1)
    )
    if (
        len(widths) != 1
        or len(targets) > _MAX_WRITE_TARGETS
        or any(type(t) is not int for t in targets)
    ):
        state.globals[_WRITTEN_KEY] = None
        return
    state.globals[_WRITTEN_KEY] = written + tuple((t, widths[0]) for t in targets)


def _fingerprint_memory(state: Any, args: tuple[Any, ...]) -> str | None:
    """Fingerprint the stored bytes a stub called with *args* could read.

    Memory nothing stored to is the initial state, the same in both
    functions, so only stored bytes can differ: every store outside the
    stack, and the live frame above the return address when an argument
    may point into it (a symbolic one counts when any of its values may)
    or a store outside the stack could hold such a pointer. The dead stack
    below the call is never read. None when a store could not be bounded
    or ``esp`` is symbolic.
    """
    written = state.globals.get(_WRITTEN_KEY, ())
    if written is None or state.regs.esp.symbolic:
        return None
    live = state.solver.eval(state.regs.esp) + 4
    outside_iv: list[tuple[int, int]] = []
    frame_iv: list[tuple[int, int]] = []
    for address, width in written:
        if width <= 0:
            continue
        start = address & 0xFFFFFFFF
        end = start + width
        if end <= 0x100000000:
            spans = ((start, end),)
        else:
            spans = ((start, 0x100000000), (0, end & 0xFFFFFFFF))
        for lo, hi in spans:
            if lo < _STACK_FLOOR:
                outside_iv.append((lo, min(hi, _STACK_FLOOR)))
            if hi > live:
                frame_iv.append((max(lo, live), hi))

    intervals = outside_iv
    if frame_iv and (outside_iv or any(state.solver.max(arg) >= live for arg in args)):
        intervals = outside_iv + frame_iv
    runs: list[tuple[int, int]] = []
    if intervals:
        intervals.sort()
        cur_lo, cur_hi = intervals[0]
        for lo, hi in intervals[1:]:
            if lo <= cur_hi:
                cur_hi = max(cur_hi, hi)
            else:
                runs.append((cur_lo, cur_hi - cur_lo))
                cur_lo, cur_hi = lo, hi
        runs.append((cur_lo, cur_hi - cur_lo))
    contents = tuple(state.memory.load(start, width) for start, width in runs)
    return f"{runs!r}:{_fingerprint_args(state.solver, contents)}"


_U32_LE = struct.Struct("<I")


def _pack_iat_runs(iat_stub_map: dict[int, int]) -> list[tuple[int, bytes]]:
    """Coalesce contiguous 4-byte IAT slots into packed little-endian byte runs."""
    if not iat_stub_map:
        return []
    pack_u32 = _U32_LE.pack
    items = sorted(iat_stub_map.items())
    runs: list[tuple[int, bytes]] = []
    run_start, first_stub = items[0]
    run_end = run_start + 4
    buf = bytearray(pack_u32(first_stub))
    for iat_addr, stub_addr in items[1:]:
        if iat_addr == run_end:
            buf.extend(pack_u32(stub_addr))
            run_end += 4
        else:
            runs.append((run_start, bytes(buf)))
            run_start = iat_addr
            run_end = iat_addr + 4
            buf = bytearray(pack_u32(stub_addr))
    runs.append((run_start, bytes(buf)))
    return runs


def prove_equivalence(
    original_bytes: bytes,
    compiled_bytes: bytes,
    reloc_offsets: dict[int, str] | None,
    prototype: str,
    *,
    timeout: int = 60,
    loop_bound: int = 10,
    binary_path: Path | None = None,
    arg_constraints: dict[str, Any] | None = None,
    start_offset: int = 0,
    end_offset: int = 0,
    check_edx: bool = False,
    check_eax: bool = True,
    watched_vas: list[int] | None = None,
    dir32_watched: dict[int, int] | None = None,
    stub_thunks: bool = False,
    write_observations: WriteObservations | None = None,
    clock: Callable[[], float] | None = None,
) -> tuple[bool, str]:
    """Compare return registers and watched memory for two x86 blobs under the modeled paths.

    Args:
        original_bytes: Raw bytes from the target binary.
        compiled_bytes: Raw bytes from the compiled .obj.
        reloc_offsets: Relocation offsets in the compiled blob (offset → symbol name).
        prototype: C prototype string for argument setup.
        timeout: Seconds before giving up.
        loop_bound: Max loop iterations for angr's LoopSeer.
        binary_path: Path to the target PE binary (for IAT-based API hooking).
        arg_constraints: Per-argument constraints from metadata (see _apply_arg_constraints).
        start_offset: Start byte offset within the function (for block-level proving).
        end_offset: End byte offset within the function (for block-level proving).
        check_edx: Also compare EDX register in addition to EAX.  Auto-enabled
            when the prototype's return type is 64-bit (``long long``, ``__int64``,
            ``int64_t``, ``uint64_t``).
        check_eax: Compare AL, AX, or EAX according to the return width. Set to False for ``void``
            functions, whose EAX at exit is undefined junk.  When False, at
            least one ``watched_vas`` is required — otherwise the proof has
            nothing to compare and is refused (it would be trivially true).
        watched_vas: Optional list of virtual addresses whose first 4 bytes must
            also compare equal across state pairs (memory side effects).  VAs
            unmapped in both states are skipped; unmapped in one is a difference.
        dir32_watched: DIR32 relocation offsets in the compiled blob that must be
            patched to absolute target VAs (offsets whose symbol resolved into
            ``watched_vas``).  Each offset is patched to ``symbol_va + addend``
            so the compiled side reads and writes the same watched globals as the
            original (whose linked operands are already correct).
        stub_thunks: Also stub every absolute address the compiled blob
            references through a DIR32 that LIEF did not classify as an import,
            so a pointer reached through an internal ``jmp`` stub or a
            table-driven dispatch terminates instead of dead-ending the CFG at
            address 0.  Adds no stub for an address inside the blob itself (an
            intra-function data reference, not a thunk).
        write_observations: Collect observed destinations without issuing a proof verdict.
        clock: Time source for both sides' step budgets (the default is the
            monotonic wall clock), so a replayed proof is bounded by virtual
            time and lands on the same path coverage on every run.

    Returns:
        (proven, message), with True when the modeled observations agree.

    """
    try:
        signature = _proof_signature(prototype)
    except ValueError as exc:
        return False, f"INCONCLUSIVE: {exc}"
    check_eax = check_eax and signature.result is not None
    if not check_eax and not watched_vas and write_observations is None:
        return False, (
            "Function returns void and no --watch-va was given — there is nothing to "
            "compare (EAX is undefined at exit for void functions). Pass --watch-va for "
            "each global the function writes."
        )

    import angr
    from angr import claripy

    # Build IAT address → stub address map from LIEF import data (if binary_path given).
    # This seeds concrete call targets for the original binary's IAT-indirect calls,
    # preventing angr from creating 256+ symbolic successors.
    STUB_BASE = 0xDEAD0000
    iat_stub_map_orig: dict[int, int] = {}  # IAT_addr -> stub_addr
    iat_api_names: dict[int, str] = {}  # stub_addr -> API name
    import_stubs: dict[int, str] = {}  # stub_addr -> the import named in its refusal
    if binary_path is not None:
        try:
            for iat_va, api_name in parse_import_table(binary_path).items():
                if not iat_va:
                    continue
                stub_addr = (STUB_BASE + len(iat_stub_map_orig) * 4) & 0xFFFFFFFF
                iat_stub_map_orig[iat_va] = stub_addr
                import_stubs[stub_addr] = api_name or f"the unnamed import at 0x{iat_va:08x}"
                if api_name:
                    iat_api_names[stub_addr] = api_name
        except Exception:
            log.debug("Import table scan failed (best-effort)", exc_info=True)

    # --stub-thunks: additionally stub every absolute address the compiled blob
    # references via DIR32 relocs that LIEF did NOT list as an import.  A
    # thunk reached through a pointer LIEF did not classify (an internal jmp
    # stub, a table-driven dispatch) dead-ends the CFG the same way an IAT
    # slot does: the compiled side reads the slot, gets zero-fill, and jumps
    # to 0.  Missing-import instrumentation often misses these.
    if stub_thunks and reloc_offsets:
        extra_thunk_vas: list[int] = []
        for offset, _sym_name in sorted(reloc_offsets.items()):
            # DIR32: the 4 bytes at *offset* hold the absolute target (the
            # compiled .obj holds the addend; the symbol name is the linker
            # hint).  A plausible thunk address is outside the blob and not
            # already in the LIEF import map.
            if 0 <= offset <= len(compiled_bytes) - 4:
                va = struct.unpack("<I", compiled_bytes[offset : offset + 4])[0]
                # Base is 0 for both blobs: an absolute address inside the blob
                # is an intra-function data/string reference, not a thunk.
                if va and va >= len(compiled_bytes) and va not in iat_stub_map_orig:
                    extra_thunk_vas.append(va)
        for va in dict.fromkeys(extra_thunk_vas):
            stub_addr = (STUB_BASE + len(iat_stub_map_orig) * 4) & 0xFFFFFFFF
            iat_stub_map_orig.setdefault(va, stub_addr)

    check_edx = check_edx or (signature.result is not None and signature.result.width == 64)
    sym_args = [claripy.BVS(f"arg_{i}", arg.width) for i, arg in enumerate(signature.args)]
    call_args = sym_args.copy()
    call_types = [arg.sim_type(angr) for arg in signature.args]
    if signature.implicit_this:
        call_args.insert(0, claripy.BVS("this", 32))
        call_types.insert(0, _Scalar(32, pointer=True).sim_type(angr))
    widened = {
        i + int(signature.implicit_this): (
            sym.sign_extend(32 - arg.width) if arg.signed else sym.zero_extend(32 - arg.width)
        )
        for i, (arg, sym) in enumerate(zip(signature.args, sym_args, strict=True))
        if arg.width < 32
    }

    cc_mod = angr.calling_conventions
    cc_map: dict[str, type] = {
        "cdecl": cc_mod.SimCCCdecl,
        "stdcall": cc_mod.SimCCStdcall,
        "winapi": cc_mod.SimCCStdcall,
        "callback": cc_mod.SimCCStdcall,
        "apientry": cc_mod.SimCCStdcall,
        "thiscall": cc_mod.SimCCMicrosoftThiscall,
        "fastcall": cc_mod.SimCCMicrosoftFastcall,
    }
    cc_cls = cc_map[signature.cc]
    from angr.sim_type import SimTypeBottom, SimTypeFunction

    arg_proto = SimTypeFunction(
        call_types, signature.result.sim_type(angr) if signature.result else SimTypeBottom()
    )

    def _setup_state(proj: angr.Project) -> angr.SimState[Any, Any]:
        """Create an initial state with symbolic arguments placed per calling convention.

        Uses angr's ``call_state`` with the matching x86 ``SimCC`` class to
        initialise the stack frame, push ``RETURN_SENTINEL``, and place
        register/stack arguments.  Enables zero-fill for uninitialized memory
        and registers to prevent symbolic pollution from globals, statics, and
        scratch registers.
        """
        convention = cc_cls(proj.arch)
        state: angr.SimState[Any, Any] = proj.factory.call_state(
            0,
            *call_args,
            cc=convention,
            prototype=arg_proto,
            ret_addr=_RETURN_SENTINEL,
            stack_base=_STACK_TOP,
            add_options={
                angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
                angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        # call_state places only the declared bytes; x86 widens small arguments to 32 bits.
        if widened:
            locations = convention.arg_locs(arg_proto)
            for i, word in widened.items():
                locations[i].refine(4, arch=proj.arch).set_value(state, word, stack_base=_STACK_TOP)
        state.regs.ebp = state.regs.esp
        return state

    def _make_project(blob: bytes) -> angr.Project:

        return angr.Project(
            io.BytesIO(blob),
            main_opts={"backend": "blob", "arch": "x86", "base_addr": 0, "entry_point": 0},
            auto_load_libs=False,
        )

    # Stub region: stubs for LIEF-derived IAT entries come first,
    # followed by stubs for COFF reloc call targets in the compiled blob.
    stub_offset_base = len(iat_stub_map_orig)  # reloc stubs start here
    stub_hooks: list[int] = list(iat_stub_map_orig.values())
    # Reloc stubs whose symbol names the stack argument words (stdcall ``@N``).
    stub_arg_words: dict[int, int] = {}
    import_names = frozenset(iat_api_names.values())

    # Each COFF IMAGE_REL_I386_REL32 relocation holds a 4-byte near-call displacement. In a raw
    # blob, angr may follow it anywhere inside or outside the blob, causing path explosion.
    # Patch compiled displacements at their authoritative COFF offsets to unique harmless stubs
    # (STUB_BASE + i*4). Hook each stub as ReturnUnconstrained in both projects to prove
    # structural near-matches despite relocation-only differences.
    #
    # Pair the original blob's direct external (E8) calls with compiled relocated calls only
    # when counts match: call k on each side routes to the same stub, so it observes the same
    # return value.
    #
    # A count mismatch is INCONCLUSIVE. Writing compiled offsets into the original blob proved
    # corrupted bytes: a REL32 displacement inside a push immediate gave false "EAX differs"
    # counterexamples (m_AllocTracked's g_array_ptr==0 fatal path returned the malloc stub vs 0).
    patched_comp = bytearray(compiled_bytes)
    patched_orig = bytearray(original_bytes)

    if reloc_offsets:
        # Direct relative calls whose target falls outside the blob: these
        # correspond to the compiled blob's reloc'd calls.  Indirect IAT
        # calls (FF /2) are handled by the seeded IAT stubs and intra-blob
        # calls must not be stubbed.
        orig_call_sites = _find_call_sites(original_bytes)
        reloc_call_offsets = [
            off
            for off in sorted(reloc_offsets)
            if 1 <= off <= len(compiled_bytes) - 4 and compiled_bytes[off - 1] == 0xE8
        ]
        order_pair = len(orig_call_sites) == len(reloc_call_offsets)
        if not order_pair:
            return False, (
                "INCONCLUSIVE: external call-site counts differ between the "
                f"original ({len(orig_call_sites)}) and compiled ({len(reloc_call_offsets)}) "
                "blobs — no sound call-site pairing exists (patching the original "
                "at compiled offsets would corrupt its instruction stream). "
                "Narrow the range with --start-offset/--end-offset or prove with "
                "--watch-va for the differing side effect."
            )
        orig_call_k = 0  # next orig call site to pair by order
        for i, (offset, sym_name) in enumerate(sorted(reloc_offsets.items())):
            if 0 <= offset <= len(compiled_bytes) - 4:
                stub_addr = (STUB_BASE + (stub_offset_base + i) * 4) & 0xFFFFFFFF
                stdcall = _STDCALL_SYMBOL_RE.match(sym_name)
                arg_bytes = int(stdcall[1]) if stdcall else -1
                if 0 <= arg_bytes <= _MAX_STDCALL_ARG_BYTES and arg_bytes % 4 == 0:
                    stub_arg_words[stub_addr] = arg_bytes // 4
                # REL32 target equals offset+4 plus displacement; displacement equals
                # stub_addr minus (offset+4), mod 2^32
                disp = (stub_addr - (offset + 4)) & 0xFFFFFFFF
                patched_comp[offset : offset + 4] = struct.pack("<I", disp)
                imported = _import_called(sym_name, import_names)
                if imported is not None and offset >= 1 and compiled_bytes[offset - 1] == 0xE8:
                    # A call through the import's jump thunk: the IAT slot's model or refusal.
                    iat_api_names[stub_addr] = import_stubs[stub_addr] = imported
                if (
                    offset >= 1
                    and compiled_bytes[offset - 1] == 0xE8
                    and orig_call_k < len(orig_call_sites)
                ):
                    # Order-paired mode: patch the original blob's k-th
                    # external call with the same stub.  Capstone reports
                    # the call opcode address; the REL32 displacement
                    # follows one byte later.
                    o_off = orig_call_sites[orig_call_k] + 1
                    if o_off + 4 <= len(original_bytes):
                        o_disp = (stub_addr - (o_off + 4)) & 0xFFFFFFFF
                        patched_orig[o_off : o_off + 4] = struct.pack("<I", o_disp)
                        orig_call_k += 1
                # DIR32 data references need no patch on the original side:
                # real-VA reads zero-fill and pushed string operands are
                # ignored by the stubs.
                stub_hooks.append(stub_addr)

    # DIR32 data references whose symbol resolved into watched_vas must point
    # at the real target VA (memory side effects).  Apply after the stub pass
    # above so watched sites override the neutralisation.
    #
    # The compiled blob's obj operand holds the *addend* (e.g. 0x38 for
    # ``g_office_slots + 0x38``): the linked value is symbol_va + addend,
    # so the addend must be preserved or every g+offset store would be
    # rewritten to the symbol base.  The original blob's native operand
    # already holds the linked absolute address, so it needs no patch:
    # writing compiled-blob offsets into it would corrupt the instruction
    # stream whenever the two layouts differ (e.g. 334B vs 372B).
    if dir32_watched:
        for offset, va in sorted(dir32_watched.items()):
            if 0 <= offset <= len(compiled_bytes) - 4:
                addend = struct.unpack("<I", compiled_bytes[offset : offset + 4])[0]
                patched_comp[offset : offset + 4] = struct.pack("<I", (va + addend) & 0xFFFFFFFF)

    if end_offset > 0 or start_offset > 0:
        eff_end = end_offset if end_offset > 0 else len(patched_orig)
        eff_end_comp = end_offset if end_offset > 0 else len(patched_comp)
        if start_offset < 0 or eff_end <= start_offset:
            return False, f"Slice [{start_offset}:{eff_end}] is empty or inverted"
        if start_offset >= len(patched_orig) or eff_end > len(patched_orig):
            return (
                False,
                f"Slice [{start_offset}:{eff_end}] out of range for original ({len(patched_orig)}B)",
            )
        if start_offset >= len(patched_comp) or eff_end_comp > len(patched_comp):
            return (
                False,
                f"Slice [{start_offset}:{eff_end_comp}] out of range for compiled ({len(patched_comp)}B)",
            )
        patched_orig = bytearray(patched_orig[start_offset:eff_end])
        patched_comp = bytearray(patched_comp[start_offset:eff_end_comp])
        if reloc_offsets:
            adjusted_relocs: dict[int, str] = {}
            for off, sym in reloc_offsets.items():
                if start_offset <= off < eff_end:
                    adjusted_relocs[off - start_offset] = sym
            reloc_offsets = adjusted_relocs if adjusted_relocs else None
        # Stub hooks all point at the external STUB_BASE region (never inside
        # the blob), so none are sliced away: keep them all.

    patched_orig_bytes = bytes(patched_orig)
    patched_comp_bytes = bytes(patched_comp)
    try:
        proj_orig = _make_project(patched_orig_bytes)
        proj_comp = _make_project(patched_comp_bytes)
    except Exception as exc:
        return False, f"Failed to create angr projects: {exc}"

    # Return-value symbols keyed by (stub address, argument fingerprint). Each
    # reloc stub is one order-paired call site, so sharing its return across
    # projects for equal arguments keeps reloc wrappers provable. angr passes
    # ``run(*args)`` no arguments, so they are read from the stack using the
    # argument size only a stdcall ``_Name@N`` symbol states; any other call
    # returns a fresh value per function, like an import, since an
    # argument-less key equates differing calls (D-engines10-045). The key also
    # holds memory the callee could read (:func:`_fingerprint_memory`), since
    # one buffer address can hold different contents; unboundable readable
    # memory gets a fresh value (D-engines14-805).
    shared_stub_returns: dict[tuple[int, str, str], Any] = {}

    class SharedReturnStub(angr.SimProcedure):
        """SimProcedure returning a shared 32-bit BV per (stub, stack arguments, memory).

        Concrete values hash by value, symbolic ones by formula structure
        (:func:`_fingerprint_args`).
        """

        ARGS_MISMATCH = True

        @override
        def run(self, *args: Any, **kwargs: Any) -> Any:
            stub_addr = self.addr
            assert stub_addr is not None  # angr sets addr before invoking run()
            esp = cast("claripy.ast.BV", self.state.regs.esp)  # arguments follow the return address
            stack_args = tuple(
                self.state.memory.load(esp + 4 * (1 + i), 4, endness="Iend_LE")
                for i in range(stub_arg_words[stub_addr])
            )
            memory = _fingerprint_memory(self.state, stack_args)
            if memory is None:
                return self.state.solver.BVS("external_ret", 32)
            key = (stub_addr, _fingerprint_args(self.state.solver, stack_args), memory)
            bv = shared_stub_returns.get(key)
            if bv is None:
                bv = claripy.BVS(f"shared_ret_0x{stub_addr:x}", 32)
                shared_stub_returns[key] = bv
            return bv

    class UnsharedReturnStub(angr.SimProcedure):
        """A fresh 32-bit return per call of an external function nothing models."""

        ARGS_MISMATCH = True

        @override
        def run(self, *args: Any, **kwargs: Any) -> Any:
            return self.state.solver.BVS("external_ret", 32)

    class RefuseUnmodelledImport(angr.SimProcedure):
        """An import nothing models: what it writes or changes is unknown, so the state
        errors (the proof is INCONCLUSIVE) instead of dropping its effects."""

        import_name = ""

        @override
        def run(self, *args: Any, **kwargs: Any) -> Never:
            raise angr.errors.SimProcedureError(
                f"{self.import_name} is an import prove has no model for"
            )

    # Hook all stub addresses on both blobs.  Prefer specific Win32
    # SimProcedures (constrained return values) over a generic stub to reduce
    # path explosion from API calls.  An import's return is never shared
    # between the two projects: the stubs see no arguments, so two calls that
    # pass different arguments would otherwise return the same value and prove
    # equivalent (D-engines10-045).  A function whose result depends on one
    # stays unproven.
    unshared_stubs = frozenset(s for s in stub_hooks if s not in stub_arg_words)
    win32_procs = get_win32_simprocs()
    _path_terminator = angr.SIM_PROCEDURES["stubs"]["PathTerminator"]
    with warnings_filters_locked(), warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for stub_addr in stub_hooks:
            api_name = iat_api_names.get(stub_addr, "")
            if api_name and api_name in win32_procs:
                if api_name in {"lstrlenA", "lstrlenW"}:
                    ret_proc_orig = win32_procs[api_name](
                        cc=cc_mod.SimCCStdcall(proj_orig.arch), null_is_empty=True
                    )
                    ret_proc_comp = win32_procs[api_name](
                        cc=cc_mod.SimCCStdcall(proj_comp.arch), null_is_empty=True
                    )
                elif api_name in CRITICAL_SECTION_STEPS:
                    # The model reads its section argument, so it pops it as the import does.
                    ret_proc_orig = win32_procs[api_name](cc=cc_mod.SimCCStdcall(proj_orig.arch))
                    ret_proc_comp = win32_procs[api_name](cc=cc_mod.SimCCStdcall(proj_comp.arch))
                else:
                    ret_proc_orig = win32_procs[api_name]()
                    ret_proc_comp = win32_procs[api_name]()
            elif stub_addr in import_stubs:
                refusal = type(
                    "RefuseUnmodelledImport",
                    (RefuseUnmodelledImport,),
                    {"import_name": import_stubs[stub_addr]},
                )
                ret_proc_orig = refusal()
                ret_proc_comp = refusal()
            elif stub_addr in unshared_stubs:
                ret_proc_orig = UnsharedReturnStub()
                ret_proc_comp = UnsharedReturnStub()
            else:
                ret_proc_orig = SharedReturnStub()
                ret_proc_comp = SharedReturnStub()
            try:
                proj_comp.hook(stub_addr, ret_proc_comp, length=1)
                proj_orig.hook(stub_addr, ret_proc_orig, length=1)
            except Exception:
                log.debug("Failed to hook stub at 0x%x (%s)", stub_addr, api_name, exc_info=True)

        # Hook the return sentinel address so states that reach it land in
        # deadended (clean termination) instead of unconstrained.
        try:
            proj_comp.hook(_RETURN_SENTINEL, _path_terminator(), length=0)
            proj_orig.hook(_RETURN_SENTINEL, _path_terminator(), length=0)
        except Exception:
            log.debug("Failed to hook return sentinel", exc_info=True)

    # Seed IAT/thunk slot memory in BOTH initial states so indirect calls
    # (via register or memory) resolve to our stubs on both sides.  The
    # compiled .obj calls an import thunk the same way the original does; if
    # only the original had its slots seeded, the compiled side read zero-fill
    # and jumped to 0 → no terminal state ("No terminal states reached").
    state_orig = _setup_state(proj_orig)
    state_comp = _setup_state(proj_comp)
    if iat_stub_map_orig:
        iat_runs = _pack_iat_runs(iat_stub_map_orig)
        for state in (state_orig, state_comp):
            for run_start, run_bytes in iat_runs:
                state.memory.store(run_start, run_bytes)

    # Apply user-specified argument constraints to reduce path explosion.  ONE
    # symbol table for both states: fresh per-state field symbols made the two
    # sides read unrelated inputs, so an identical pair was reported NOT PROVEN
    # with a bogus field-value counterexample.
    if arg_constraints:
        arg_syms: dict[tuple[str, int], Any] = {}
        try:
            _apply_arg_constraints(state_orig, sym_args, arg_constraints, syms=arg_syms)
            _apply_arg_constraints(state_comp, sym_args, arg_constraints, syms=arg_syms)
        except ValueError as exc:
            return False, f"INCONCLUSIVE: invalid argument constraint: {exc}"

    if write_observations is not None:
        write_observations.attach(state_orig, state_comp)
    if stub_arg_words:
        # After the setup stores, which both states share, so only the
        # function's own stores are recorded.  Before the store, as in
        # prove_writes: after it angr may have pinned a symbolic address.
        for state in (state_orig, state_comp):
            state.inspect.b(
                angr.state_plugins.inspect.EventType.MEM_WRITE,
                when=angr.BP_BEFORE,
                action=_record_write,
            )

    orig_has_loop = _blob_may_have_loop(patched_orig_bytes)
    comp_has_loop = _blob_may_have_loop(patched_comp_bytes)
    try:
        states_orig, incomplete_orig = _run_simulation(
            proj_orig,
            state_orig,
            loop_bound=loop_bound,
            timeout=timeout,
            clock=clock,
            may_have_loop=orig_has_loop,
        )
        states_comp, incomplete_comp = _run_simulation(
            proj_comp,
            state_comp,
            loop_bound=loop_bound,
            timeout=timeout,
            clock=clock,
            may_have_loop=comp_has_loop,
        )
    except Exception as exc:
        return False, f"Symbolic execution failed: {exc}"

    incomplete = "; ".join(
        f"{side}: {reason}"
        for side, reason in (("original", incomplete_orig), ("compiled", incomplete_comp))
        if reason
    )
    if not states_orig or not states_comp:
        return (
            False,
            f"INCONCLUSIVE: No terminal states reached on one or both sides. {incomplete}".rstrip(),
        )
    if incomplete and (write_observations is not None or "timed out" in incomplete):
        return False, f"INCONCLUSIVE: path coverage is incomplete ({incomplete})"

    if write_observations is not None:
        write_observations.completed = True
        return False, "Observed writes on the modeled execution paths."

    # Compare return register(s) and (optionally) watched-VA memory across all
    # terminal state pairs: see _compare_state_pairs for the equivalence rule.
    watched = list(watched_vas or [])
    proven, message = _compare_state_pairs(
        states_orig,
        states_comp,
        check_edx,
        watched,
        check_eax=check_eax,
        return_width=signature.result.width if signature.result else 32,
    )
    if proven and incomplete:
        return False, f"INCONCLUSIVE: path coverage is incomplete ({incomplete})"
    if (
        not proven
        and unshared_stubs
        and any(
            addr in unshared_stubs
            for state in (*states_orig, *states_comp)
            for addr in state.history.bbl_addrs
        )
    ):
        message += (
            " (an import, or an external function without a stdcall argument size, was called: "
            "its return is not shared between the two functions, "
            "so a result that depends on it is not proven)"
        )
    return proven, message


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew prove src/mygame/calculate_physics.c  # Prove equivalence\n\n"
    "  rebrew prove 0x01006364  # Find by VA\n\n"
    "  rebrew prove my_func  # Find by symbol name\n\n"
    "  rebrew prove src/mygame/func.c --dry-run  # Do not update metadata\n\n"
    "  rebrew prove src/mygame/func.c --watch  # Re-prove on every save\n\n"
    "  rebrew prove --all  # Prove all eligible functions\n\n"
    "  # Prove a specific block\n"
    "  rebrew prove my_func --start-offset 0 --end-offset 48\n\n"
    "[bold]How it works:[/bold]\n\n"
    "  1. Checks effective NEAR_MATCHING/SIZE_MISMATCH status (metadata or verify cache).\n"
    "     Single-function mode also accepts a STUB with nonempty BLOCKER or nonzero BLOCKER_DELTA.\n\n"
    "  2. Extracts target bytes from the configured binary and compiles the C source\n\n"
    "  3. For a whole function, handles existing byte matches as EXACT or RELOC\n\n"
    "  4. Loads both byte blobs into angr's symbolic execution engine\n\n"
    "  5. Compares return registers and watched memory via Z3; void functions need watched memory\n\n"
    "  6. If proven: updates the eligible function STATUS to PROVEN\n\n"
    f"[dim]angr is a heavy optional dependency (~500 MB). Install with: {PROVE_TOOL_INSTALL.replace('[prove]', r'\[prove]')}[/dim]"
)

app = typer.Typer(
    help="Prove semantic equivalence of eligible functions via symbolic execution.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


@app.callback(invoke_without_command=True)
def main(
    source: str = typer.Argument(None, help=SOURCE_HELP + " (omit with --all)"),
    all_sources: bool = all_items_option("eligible NEAR_MATCHING or SIZE_MISMATCH function"),
    ceiling_only: bool = typer.Option(
        False,
        "--ceiling",
        help=("With --all, restrict to GA_CEILING functions. Requires --all. Excludes --max-delta"),
    ),
    max_delta: int | None = typer.Option(
        None,
        "--max-delta",
        help="With --all, skip recorded byte deltas above this limit. Unknown deltas remain eligible. Excludes --ceiling",
    ),
    timeout: int = typer.Option(60, "--timeout", help="Seconds before giving up"),
    loop_bound: int = typer.Option(10, "--loop-bound", help="Max loop iterations for angr"),
    start_offset: int = typer.Option(
        0, "--start-offset", help="Start byte offset within one function (0-based). Excludes --all"
    ),
    end_offset: int = typer.Option(
        0,
        "--end-offset",
        help="End byte offset within one function (0 means the full function). Excludes --all",
    ),
    check_edx: bool = typer.Option(
        False,
        "--check-edx",
        help="Also compare EDX register (forced on when return type is 64-bit)",
    ),
    watch_va: list[str] | None = typer.Option(
        None,
        "--watch-va",
        help="Also compare 4 bytes of memory at this VA (hex, repeatable; adds to prove_constraints.watched_vas)",
    ),
    suggest_watch: bool = typer.Option(
        False,
        "--suggest-watch",
        help="Report observed writes to known globals without recording a verdict",
    ),
    stub_thunks: bool = typer.Option(
        False,
        "--stub-thunks",
        help="Stub every absolute thunk address the compiled blob references via "
        "DIR32 (including thunks LIEF did not list as imports), seeding both "
        "sides' IAT slots so indirect thunk calls terminate instead of dead-ending "
        "the CFG at address 0",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    watch: bool = typer.Option(False, "--watch", help=WATCH_FILE_HELP),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Prove semantic equivalence of an eligible function via symbolic execution."""
    if option_default(watch, False) and option_default(json_output, False):
        error_exit("--watch is terminal-only; omit --json", json_mode=True, kind=TTY_REQUIRED_KIND)
    if option_default(watch, False):
        ensure_watch_terminal(json_mode=option_default(json_output, False))
    suggest_watch = option_default(suggest_watch, False)
    all_sources = option_default(all_sources, False)
    ceiling_only = option_default(ceiling_only, False)
    max_delta = option_default(max_delta, None)
    start_offset = option_default(start_offset, 0)
    end_offset = option_default(end_offset, 0)
    timeout = require_non_negative(option_default(timeout, 60), "--timeout", json_mode=json_output)
    loop_bound = require_non_negative(
        option_default(loop_bound, 10), "--loop-bound", json_mode=json_output
    )
    start_offset = require_non_negative(start_offset, "--start-offset", json_mode=json_output)
    end_offset = require_non_negative(end_offset, "--end-offset", json_mode=json_output)
    if ceiling_only and max_delta is not None:
        error_exit(
            "--ceiling and --max-delta are mutually exclusive (ceiling functions are a fixed set)",
            json_mode=json_output,
            kind="usage",
        )
    if (ceiling_only or max_delta is not None) and not all_sources:
        error_exit("--ceiling and --max-delta require --all", json_mode=json_output, kind="usage")
    if all_sources and (start_offset or end_offset):
        error_exit(
            "--start-offset and --end-offset cannot be combined with --all",
            json_mode=json_output,
            kind="usage",
        )
    # angr logs an ERROR about its optional unicorn engine at import. Silence
    # angr's logger so no run (even one the status guard rejects) leaks it;
    # the level is process-wide, so it is restored when this command ends.
    angr_logger = logging.getLogger("angr")
    typer_click_globals.get_current_context().call_on_close(
        functools.partial(angr_logger.setLevel, angr_logger.level)
    )
    angr_logger.setLevel(logging.CRITICAL)
    try:
        _require_angr()
    except ImportError as e:
        error_exit(str(e), json_mode=json_output)

    cfg = require_config(target=target, json_mode=json_output)

    # Use the same hexadecimal address syntax as every other VA selector.
    watch_va_ints: list[int] | None = None
    if watch_va:
        watch_va_ints = []
        for _v in watch_va:
            _va = parse_va(_v, json_mode=json_output)
            if not (0 <= _va <= 0xFFFFFFFF):
                error_exit(
                    f"Invalid watch VA: {_v!r} (expected 0..0xFFFFFFFF)",
                    json_mode=json_output,
                    code=EXIT_ERROR,
                )
            watch_va_ints.append(_va)

    if all_sources:
        if watch:
            error_exit("--watch cannot be combined with --all", json_mode=json_output, kind="usage")
        _run_all_batch(
            cfg,
            timeout,
            loop_bound,
            dry_run,
            json_output,
            check_edx=check_edx,
            watch_va=watch_va_ints,
            max_delta=max_delta,
            ceiling_only=ceiling_only,
            stub_thunks=stub_thunks,
            suggest_watch=suggest_watch,
        )
        return

    if source is None:
        error_exit("Either provide a source file or use --all", json_mode=json_output)
    was_va_arg = source.strip().lower().startswith("0x")
    source_path = require_source_arg(cfg, source, json_mode=json_output)

    if watch:
        from rebrew.utils import watch_files

        def _retest() -> None:
            # Re-run the full single-function prove path; --watch must not nest. Forward every
            # CLI param: direct main() re-entry receives a truthy OptionInfo for each omission
            # (docs/DEVELOPMENT.md).
            main(
                source=source,
                all_sources=all_sources,
                ceiling_only=ceiling_only,
                max_delta=max_delta,
                timeout=timeout,
                loop_bound=loop_bound,
                stub_thunks=stub_thunks,
                start_offset=start_offset,
                end_offset=end_offset,
                check_edx=check_edx,
                watch_va=watch_va,
                suggest_watch=suggest_watch,
                dry_run=dry_run,
                watch=False,
                json_output=json_output,
                target=target,
            )

        watch_files([source_path], _retest)
        return

    # Parse annotation: use multi-parser with metadata_dir so STATUS/CFLAGS/SIZE
    # are read from rebrew-functions.toml (where volatile metadata lives).
    annotations = read_source_bindings(
        source_path,
        target_name=target_module(cfg),
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
    )
    ann = None
    if was_va_arg:
        # `rebrew prove 0x<va>` on a multi-function file targets THAT function,
        # not the first NEAR_MATCHING one. A VA the resolved file does not
        # annotate errors (same rule as diff, match, and diagnose near).
        try:
            want_va = parse_va(source, json_mode=json_output)
        except typer.Exit:
            want_va = None
        if want_va is not None:
            ann = next((a for a in annotations if a.va == want_va), None)
            if ann is None:
                error_exit(
                    f"No annotation for VA {source} in {source_path.name} — the "
                    "resolved file covers different functions",
                    json_mode=json_output,
                )
    if ann is None and not was_va_arg and not Path(source).exists():
        ann = find_source_binding_by_symbol(annotations, source)
    if ann is None:
        for a in annotations:
            if a.status == "NEAR_MATCHING":
                ann = a
                break
    if ann is None and annotations:
        ann = annotations[0]  # fallback to first for error reporting
    if ann is None:
        error_exit(f"No metadata found in {source_path}", json_mode=json_output)

    if suggest_watch:
        report = _watch_report(
            cfg,
            source_path,
            ann,
            timeout,
            loop_bound,
            global_ranges(cfg),
            start_offset=start_offset,
            end_offset=end_offset,
            stub_thunks=stub_thunks,
        )
        if json_output:
            json_print(report)
        else:
            _print_watch_report(report)
        if not report["completed"]:
            raise typer.Exit(code=EXIT_MISMATCH)
        return

    # Effective-status overlay: the metadata STATUS can lag the verify cache
    # (e.g. a flag-sweep that found the gap but did not promote).  A cached
    # NEAR_MATCHING/SIZE_MISMATCH is the measured truth: prove must not
    # refuse a function the verifier already classified as nearly matching.
    effective_status = ann.status
    if effective_status not in NEAR_MATCH_CANDIDATE_STATUSES:
        cached = _cached_verify_status(cfg, ann.va)
        if cached in NEAR_MATCH_CANDIDATE_STATUSES:
            effective_status = cached

    # A blocker-documented STUB is a developed function parked at a wall (its
    # bytes differ structurally but it is semantically implemented), which is
    # exactly the prove contract. A bare STUB (intake placeholder, no blocker)
    # has nothing to prove and stays rejected.
    blocker = getattr(ann, "blocker", "") or ""
    blocker_delta = getattr(ann, "blocker_delta", 0) or 0
    if effective_status == "STUB" and not (blocker or blocker_delta):
        from rebrew.metadata.functions import load_metadata

        stored = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True).get(
            (ann.module, ann.va), {}
        )
        blocker = stored.get("blocker", "") or ""
        blocker_delta = stored.get("blocker_delta", 0) or 0
    blocker_documented = effective_status == "STUB" and bool(blocker or blocker_delta)
    if effective_status not in NEAR_MATCH_CANDIDATE_STATUSES and not blocker_documented:
        error_exit(
            f"Status is '{ann.status}', expected NEAR_MATCHING or SIZE_MISMATCH "
            "(or a blocker-documented STUB). "
            "PROVEN is reserved for functions whose bytes differ structurally "
            "but are semantically equivalent. RELOC/EXACT functions already match "
            "byte-for-byte — symbolic prove adds no information.",
            json_mode=json_output,
        )

    try:
        inputs = _prepare_prove_inputs(
            cfg,
            source_path,
            ann,
            watch_va_ints,
            start_offset=start_offset,
            end_offset=end_offset,
            check_edx=check_edx,
        )
    except _AlreadyMatched as m:
        new_status = m.new_status
        if not dry_run:
            _promote_already_matched(cfg, ann, new_status, m.measured_inputs)
        early: dict[str, Any] = {
            "schema_version": 1,
            "source": str(source_path),
            "symbol": resolve_symbol(ann, source_path),
            "va": f"0x{ann.va:08x}",
            "size": ann.size,
            "previous_status": ann.status,
            "proven": False,
            "already_matched": True,
            "message": (
                f"Bytes already match after reloc accounting — "
                f"{'would set' if dry_run else 'set'} STATUS → {new_status}"
            ),
            "action": "would_update" if dry_run else "updated",
            "new_status": new_status,
        }
        if json_output:
            json_print(early)
        else:
            console.print(
                f"[green]Bytes already match[/green] — "
                f"{'would set' if dry_run else 'STATUS →'} "
                f"[bold]{new_status}[/bold] (not PROVEN). "
                f"Symbolic prove not needed."
            )
        raise typer.Exit(code=EXIT_OK) from None
    except _ProveError as e:
        error_exit(str(e), json_mode=json_output)

    symbol = inputs.symbol
    va = inputs.va
    size = inputs.size
    target_bytes = inputs.target_bytes
    obj_bytes = inputs.obj_bytes
    effective_check_edx = inputs.effective_check_edx
    edx_auto_detected = inputs.edx_auto_detected
    arg_constraints = inputs.arg_constraints
    prototype = inputs.prototype

    if not json_output:
        console.print(
            f"[bold]Proving equivalence:[/bold] {untrusted_ident(source_path.name)} "
            f"(0x{va:08x}, {len(target_bytes)}B vs {len(obj_bytes)}B)"
        )
        console.print(
            f"  Prototype: {untrusted_ident(prototype or '(none — assuming void f(void))')}"
        )
        console.print(f"  Timeout: {timeout}s, loop bound: {loop_bound}")
        if inputs.skip_regs:
            console.print(
                "  Registers: none [dim](void — EAX undefined at exit; watching memory only)[/dim]"
            )
        elif effective_check_edx:
            note = " [dim](auto-detected 64-bit return)[/dim]" if edx_auto_detected else ""
            console.print(f"  Registers: EAX+EDX{note}")
        if start_offset or end_offset:
            # end_offset 0 means "through the end" (same rule as the slice
            # gate below). Subtracting the sentinel printed ``(-10B)`` for
            # ``--start-offset 10`` alone.
            eff_end = end_offset if end_offset > 0 else len(target_bytes)
            end_label = str(end_offset) if end_offset > 0 else "end"
            span = max(0, eff_end - start_offset)
            console.print(f"  Slice: [{start_offset}:{end_label}] ({span}B)")
        if arg_constraints:
            console.print(f"  Constraints: {untrusted_ident(', '.join(arg_constraints.keys()))}")

    proven, message = _prove_with_inputs(
        cfg,
        inputs,
        timeout=timeout,
        loop_bound=loop_bound,
        start_offset=start_offset,
        end_offset=end_offset,
        check_edx=check_edx,
        watched_vas=inputs.watched_vas,
        stub_thunks=stub_thunks,
    )

    result: dict[str, Any] = {
        "schema_version": 1,
        "source": str(source_path),
        "symbol": symbol,
        "va": f"0x{va:08x}",
        "size": size,
        "previous_status": ann.status,
        "proven": proven,
        "message": message,
        "target_bytes_len": len(target_bytes),
        "compiled_bytes_len": len(obj_bytes),
        "check_edx": effective_check_edx,
        "skip_regs": inputs.skip_regs,
    }
    if edx_auto_detected:
        result["auto_detected"] = True
    sliced = bool(start_offset or end_offset)
    if sliced:
        result["slice"] = {"start": start_offset, "end": end_offset}

    if proven and sliced:
        # PROVEN is the whole function's equivalence (docs/MATCH_TYPES.md);
        # a slice that agrees is reported, not recorded.
        result["action"] = "none"
        result["new_status"] = ann.status
    elif proven and not dry_run:
        from rebrew.metadata.functions import update_source_status

        # Keep the blocker: PROVEN is not a byte match, and the next
        # verify/test replaces PROVEN with the byte verdict, which must
        # still carry the documented blocker.
        if not update_source_status(
            cfg.metadata_dir, "PROVEN", ann.module, va, clear_blockers=False, updated_by="prove"
        ):
            # A refused promotion (parked SKIP) records nothing.  Keep the
            # counterexample NOTE, which still describes the last failure,
            # and say so instead of reporting a promotion that did not land.
            result["action"] = "none"
            result["new_status"] = ann.status
            result["promotion_refused"] = True
        else:
            _clear_prove_counterexample(cfg, ann)
            result["action"] = "updated"
            result["new_status"] = "PROVEN"
    elif proven and dry_run:
        result["action"] = "would_update"
        result["new_status"] = "PROVEN"
    else:
        result["action"] = "none"
        result["new_status"] = ann.status
        if not dry_run:
            _record_prove_counterexample(cfg, ann, message)

    if json_output:
        json_print(result)
    elif proven:
        console.print(f"[green bold]PROVEN:[/green bold] {untrusted_ident(message)}")
        if sliced:
            console.print(
                "[dim]STATUS unchanged: a slice proof does not prove the whole function[/dim]"
            )
        elif dry_run:
            console.print("[dim]--dry-run: STATUS not updated[/dim]")
        else:
            console.print(f"[green]STATUS updated: {untrusted_ident(ann.status)} → PROVEN[/green]")
    else:
        console.print(f"[yellow bold]NOT PROVEN:[/yellow bold] {untrusted_ident(message)}")
        console.print(
            f"[dim]STATUS unchanged — function remains {untrusted_ident(ann.status)}[/dim]"
        )

    if not proven:
        if message.startswith("Slice [") and "out of range" in message:
            # Argument error, not a legitimate mismatch: report as EXIT_ERROR.
            error_exit(message, json_mode=json_output, code=EXIT_ERROR)
        raise typer.Exit(code=EXIT_MISMATCH)


# ---------------------------------------------------------------------------
# Batch mode
# ---------------------------------------------------------------------------


def _resolve_watched_dir32(
    obj_path: str | Path,
    symbol: str,
    cfg: ProjectConfig,
    watched_set: set[int],
    name_to_va: dict[str, int] | None = None,
) -> dict[int, int]:
    """Map DIR32 reloc offsets whose symbol resolves into *watched_set* → that VA.

    Only DIR32 (IMAGE_REL_I386_DIR32, 0x06) absolute data references can point
    at watched globals.  Symbol lookup uses the C name: ``hook@@12`` is
    ``hook`` and ``__foo`` is ``_foo``.
    The caller patches each offset with ``VA + addend`` (the obj operand is
    the addend), and the original blob needs no patch — its linked operand
    already holds the absolute address.  Best-effort: any failure yields
    ``{}`` (no DIR32 patches). The caller still compares watched addresses.

    Pass the run's already-built *name_to_va*; rebuilding it here re-scans and
    re-parses every source file, which a batch would do once per function.
    """
    if not watched_set:
        return {}
    try:
        if name_to_va is None:
            name_to_va = build_name_to_va(cfg)
    except Exception:
        # Watched addresses are still compared, but compiled references stay unpatched.
        log.warning(
            "prove watched-VA name resolution failed for %s — DIR32 patches skipped",
            symbol,
            exc_info=True,
        )
        return {}
    out: dict[int, int] = {}
    try:
        records = parse_obj_relocs_full(obj_path, symbol)
    except Exception:  # best-effort
        log.warning(
            "prove watched-VA reloc parse failed for %s — DIR32 patches skipped",
            symbol,
            exc_info=True,
        )
        return {}
    from rebrew.source.c_rename import c_name_from_symbol

    for rec in records:
        if rec.format != "coff-i386" or rec.type != 0x06:  # IMAGE_REL_I386_DIR32
            continue
        # Exact spelling first. ``hook@@12`` is ``hook``. One leading ``_``
        # left that relocation unwatched. ``__foo`` is ``_foo``, not ``foo``.
        va = name_to_va.get(rec.symbol)
        if va is None:
            c_name = c_name_from_symbol(rec.symbol)
            if c_name:
                va = name_to_va.get(c_name)
        if va in watched_set:
            out[rec.offset] = va
    return out


class _ProveError(Exception):
    """Preparation failed (compile, extraction, missing symbol) — not a proof result."""


class _AlreadyMatched(Exception):
    """Bytes match after relocation accounting — RELOC/EXACT, prove not needed."""

    def __init__(self, new_status: str, measured_inputs: dict[str, str] | None) -> None:
        super().__init__(new_status)
        self.new_status = new_status
        self.measured_inputs = measured_inputs


def _promote_already_matched(
    cfg: Any, ann: Any, new_status: str, measured_inputs: dict[str, str] | None
) -> None:
    """Record an ALREADY_MATCHED verdict in metadata AND the verify cache.

    Both holders must move together: ``status.effective_status`` lets a
    cached verdict outrank the metadata STATUS, so a metadata-only promotion
    to EXACT/RELOC would leave ``rebrew status`` reporting the stale
    pre-prove verdict until the next full verify.  A byte match needs no
    match_count/total, so the percent goes in directly.
    """
    from rebrew.metadata.functions import update_source_status
    from rebrew.verify.cache import patch_verify_cache_entries

    if not update_source_status(
        cfg.metadata_dir, new_status, ann.module, ann.va, updated_by="prove"
    ):
        # The two holders only move together: patching the cache to a STATUS
        # the store refused would make the cache outrank the metadata
        # permanently, so leave both at the pre-prove verdict.
        log.warning(
            "promotion policy refused %s for %s 0x%x: the function is parked "
            "or classified as a documented STUB, so the verify cache is left alone",
            new_status,
            ann.module,
            ann.va,
        )
        return

    try:
        patch_verify_cache_entries(
            cfg,
            [
                {
                    "va": ann.va,
                    "status": new_status,
                    "match_percent": 100.0,
                    "delta": 0,
                    "inputs": measured_inputs,
                    "size": ann.size,
                }
            ],
        )
    except Exception:  # metadata already promoted; a cache failure must not fail the prove flow
        log.warning(
            "verify-cache patch failed for %s 0x%x (status may be stale)",
            ann.module,
            ann.va,
            exc_info=True,
        )


@dataclass(slots=True)
class _ProveInputs:
    """Prepared inputs shared by the single-file CLI path and batch mode."""

    symbol: str
    va: int
    size: int
    target_bytes: bytes
    obj_bytes: bytes
    reloc_offsets: dict[int, str] | None
    dir32_watched: dict[int, int] | None
    prototype: str
    arg_constraints: dict[str, Any] | None
    effective_check_edx: bool
    edx_auto_detected: bool
    skip_regs: bool
    watched_vas: list[int]


def _prepare_prove_inputs(
    cfg: ProjectConfig,
    source_path: Path,
    ann: Any,
    watch_va: list[int] | None,
    *,
    start_offset: int = 0,
    end_offset: int = 0,
    check_edx: bool = False,
    name_to_va: dict[str, int] | None = None,
    observed_globals: dict[int, tuple[str, int]] | None = None,
    known_globals: dict[int, tuple[str, int]] | None = None,
) -> _ProveInputs:
    """Extract target bytes, compile the source, and detect early matches.

    Raises ``_ProveError`` on prep failure or ``_AlreadyMatched`` when the
    compiled bytes already match after relocation accounting (callers then
    promote to RELOC/EXACT instead of proving).
    """
    symbol = resolve_symbol(ann, source_path)
    va = ann.va
    size = ann.size

    if not size:
        raise _ProveError(f"SIZE metadata is missing or zero in {source_path}")

    target_bytes = extract_raw_bytes(cfg.target_binary, va, size)
    if not target_bytes:
        raise _ProveError(f"Failed to extract target bytes at VA 0x{va:08x} (size {size})")

    from rebrew.compiler.overrides import resolve_compile_overrides

    toolchain, cflags_str = resolve_compile_overrides(
        cfg,
        Path(source_path).resolve().parent,
        getattr(ann, "toolchain", ""),
        getattr(ann, "cflags", ""),
        getattr(ann, "module", ""),
    )
    cflags_list = safe_shlex_split(cflags_str)

    from rebrew.verify.hash import comparison_inputs, comparison_inputs_current

    measured_inputs = comparison_inputs(
        cfg,
        source_path,
        target_bytes,
        toolchain=toolchain,
        cflags=cflags_str,
        module=ann.module,
        va=va,
        context_hash="",
    )

    # Watched VAs for memory side-effect checking: CLI flags + metadata.
    watched_vas: list[int] = list(watch_va or [])
    meta_vas = ann.prove_constraints.get("watched_vas") if ann.prove_constraints else None
    if isinstance(meta_vas, list):
        for _v in meta_vas:
            try:
                _va = _v if isinstance(_v, int) else parse_int_literal(str(_v))
            except (ValueError, TypeError) as exc:
                raise _ProveError(
                    f"Invalid prove_constraints.watched_vas metadata value {_v!r} in "
                    f"{source_path} — fix or remove it (expected int or hex/decimal string)"
                ) from exc
            if not (0 <= _va <= 0xFFFFFFFF):
                raise _ProveError(
                    f"prove_constraints.watched_vas value {_va!r} in {source_path} is "
                    f"outside 0..0xFFFFFFFF"
                )
            watched_vas.append(_va)

    from rebrew.compiler.temp_dirs import writable_temp_dir

    # Build the name→VA map once per function, before either consumer needs it:
    # watched-VA resolution and the RELOC gate below both read it.
    if name_to_va is None and (watched_vas or observed_globals or not (start_offset or end_offset)):
        name_to_va = build_name_to_va(cfg)

    workdir = writable_temp_dir("rebrew_prove_")
    try:
        obj_path, err = compile_to_obj(cfg, source_path, cflags_list, workdir, toolchain=toolchain)
        if obj_path is None:
            raise _ProveError(f"Compile error: {err}")

        if getattr(cfg, "arch", "") in {"mips32", "mips64", "ppc32"}:
            obj_bytes, reloc_offsets, typed_relocs = parse_obj_symbol_and_relocs(obj_path, symbol)
        else:
            obj_bytes, reloc_offsets = parse_obj_symbol_bytes(obj_path, symbol)
            typed_relocs = []
        if obj_bytes is None:
            raise _ProveError(f"Symbol '{symbol}' not found in compiled .obj")
        bases = set(watched_vas)
        if observed_globals is not None:
            bases.update(observed_globals)
        elif watched_vas:
            # An interior watch still needs its allocation's DIR32 relocated.
            # Sorted watches once: each range used to probe every watch linearly.
            watches = sorted(watched_vas)
            for base, (_, size) in (
                known_globals if known_globals is not None else global_ranges(cfg)
            ).items():
                i = bisect_left(watches, base)
                if i < len(watches) and watches[i] < base + size:
                    bases.add(base)
        dir32_watched = _resolve_watched_dir32(obj_path, symbol, cfg, bases, name_to_va)
    finally:
        from rebrew.compiler.temp_dirs import remove_temp_dir

        try:
            remove_temp_dir(workdir)
        except OSError as exc:
            log.warning("could not remove temp dir %s (leaving for stale sweep): %s", workdir, exc)

    # Bytes already match → RELOC, not PROVEN. Slice proofs skip this gate.
    # Pass the same name_to_va DIR32 validation that test/verify use:
    # without it, a function whose compiled absolute addresses differ from
    # the target's globals would be wrongly promoted to RELOC (prove
    # reported ALREADY_MATCHED:RELOC for CreateListenSocket while
    # test/verify correctly classify it NEAR_MATCHING).
    if observed_globals is None and not (start_offset or end_offset):
        if name_to_va is None:
            name_to_va = build_name_to_va(cfg)
        matched, _mc, _tot, _vr, _ir = smart_reloc_compare(
            obj_bytes,
            target_bytes,
            typed_relocs or reloc_offsets,
            name_to_va=name_to_va,
            section_va=va,
            iat_region=build_iat_region(cfg),
        )
        if matched:
            if not comparison_inputs_current(cfg, source_path, measured_inputs):
                measured_inputs = None
            raise _AlreadyMatched("RELOC" if _vr else "EXACT", measured_inputs)

    if getattr(cfg, "arch", "x86_32") != "x86_32":
        raise _ProveError("INCONCLUSIVE: symbolic proof requires the x86-32 ABI")
    prototype = ann.prototype or ""
    arg_constraints = ann.prove_constraints if ann.prove_constraints else None

    try:
        signature = _proof_signature(prototype)
    except ValueError:
        # The engine returns the unsupported signature as an inconclusive verdict.
        signature = None
    wide = bool(signature and signature.result and signature.result.width == 64)
    skip_regs = signature is not None and signature.result is None

    return _ProveInputs(
        symbol=symbol,
        va=va,
        size=size,
        target_bytes=target_bytes,
        obj_bytes=obj_bytes,
        reloc_offsets=reloc_offsets,
        dir32_watched=dir32_watched,
        prototype=prototype,
        arg_constraints=arg_constraints,
        effective_check_edx=check_edx or wide,
        edx_auto_detected=wide and not check_edx,
        skip_regs=skip_regs,
        watched_vas=watched_vas,
    )


def _prove_with_inputs(cfg: ProjectConfig, inputs: _ProveInputs, **kwargs: Any) -> tuple[bool, str]:
    """Run :func:`prove_equivalence` on prepared *_ProveInputs*."""
    return prove_equivalence(
        inputs.target_bytes,
        inputs.obj_bytes,
        inputs.reloc_offsets,
        inputs.prototype,
        binary_path=cfg.target_binary,
        arg_constraints=inputs.arg_constraints,
        check_eax=not inputs.skip_regs,
        dir32_watched=inputs.dir32_watched,
        **kwargs,
    )


def _watch_report(
    cfg: ProjectConfig,
    source: Path,
    ann: Any,
    timeout: int,
    loop_bound: int,
    ranges: dict[int, tuple[str, int]],
    *,
    name_to_va: dict[str, int] | None = None,
    start_offset: int = 0,
    end_offset: int = 0,
    stub_thunks: bool = False,
) -> dict[str, Any]:
    from rebrew.errors import RebrewError

    observed = WriteObservations()
    try:
        inputs = _prepare_prove_inputs(
            cfg,
            source,
            ann,
            None,
            start_offset=start_offset,
            end_offset=end_offset,
            name_to_va=name_to_va,
            observed_globals=ranges,
            known_globals=ranges,
        )
        _, message = _prove_with_inputs(
            cfg,
            inputs,
            timeout=timeout,
            loop_bound=loop_bound,
            start_offset=start_offset,
            end_offset=end_offset,
            stub_thunks=stub_thunks,
            write_observations=observed,
        )
    except (_ProveError, RebrewError, OSError) as exc:
        message = str(exc)
    items = observed.suggestions(ranges)
    return {
        "schema_version": 1,
        "mode": "suggest-watch",
        "action": "none",
        "source": str(source),
        "va": f"0x{ann.va:08x}",
        "completed": observed.completed,
        "message": message,
        "items": items,
        "total": len(items),
        "unresolved_write_events": observed.unresolved,
    }


def _print_watch_report(report: dict[str, Any]) -> None:
    console.print(f"{report['va']} {untrusted_ident(report['message'])}")
    for row in report["items"]:
        sides = ", ".join(side for side in ("original", "compiled") if row[side])
        console.print(
            f"  --watch-va {row['watch_va']}  {untrusted_ident(row['name'])}+{row['offset']:#x} ({sides})"
        )
    for side, count in report["unresolved_write_events"].items():
        if count:
            console.print(f"  {side}: {count} write event(s) with unresolved destination or size")


def _prove_single(
    cfg: ProjectConfig,
    source_path: Path,
    ann: Any,
    timeout: int,
    loop_bound: int,
    dry_run: bool,
    *,
    check_edx: bool = False,
    watched_vas: list[int] | None = None,
    name_to_va: dict[str, int] | None = None,
    stub_thunks: bool = False,
    known_globals: dict[int, tuple[str, int]] | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> tuple[bool, str]:
    """Prove a single function and return (proven, message)."""
    try:
        inputs = _prepare_prove_inputs(
            cfg,
            source_path,
            ann,
            watched_vas,
            check_edx=check_edx,
            name_to_va=name_to_va,
            known_globals=known_globals,
        )
    except _AlreadyMatched as m:
        # Bytes already match → promote to RELOC/EXACT instead of PROVEN.
        if not dry_run:
            _promote_already_matched(cfg, ann, m.new_status, m.measured_inputs)
            _clear_prove_counterexample(cfg, ann, function_entries=function_entries)
        # Sentinel prefix so batch mode can count this separately from failures.
        return False, f"ALREADY_MATCHED:{m.new_status}"
    except _ProveError as e:
        return False, str(e)

    proven, message = _prove_with_inputs(
        cfg,
        inputs,
        timeout=timeout,
        loop_bound=loop_bound,
        check_edx=inputs.effective_check_edx,
        watched_vas=inputs.watched_vas,
        stub_thunks=stub_thunks,
    )

    if proven and not dry_run:
        from rebrew.metadata.functions import update_source_status

        if update_source_status(
            cfg.metadata_dir, "PROVEN", ann.module, ann.va, clear_blockers=False, updated_by="prove"
        ):
            _clear_prove_counterexample(cfg, ann, function_entries=function_entries)
        else:
            log.warning(
                "promotion policy refused PROVEN for %s 0x%x: the function is parked "
                "as SKIP, so the counterexample NOTE is kept",
                ann.module,
                ann.va,
            )
    elif not proven and not dry_run:
        _record_prove_counterexample(cfg, ann, message, function_entries=function_entries)

    return proven, message


def _clear_prove_counterexample(
    cfg: Any, ann: Any, function_entries: dict[tuple[str, int], dict[str, Any]] | None = None
) -> None:
    """Drop a prove-generated counterexample NOTE once the function is PROVEN.

    ``_record_prove_counterexample`` persists failed proves as a NOTE; when a
    later prove succeeds, that stale "EAX differs" note would contradict the
    new PROVEN status.  Only notes this module wrote (prefixed ``prove: ``)
    are removed — a reverser's own note is never touched.
    """
    try:
        from rebrew.metadata.functions import load_metadata, remove_field

        entries = (
            function_entries
            if function_entries is not None
            else load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
        )
        existing = entries.get((ann.module, ann.va), {})
        if str(existing.get("note", "")).startswith("prove: "):
            remove_field(cfg.metadata_dir, ann.va, "note", module=ann.module)
            # Keep a caller-supplied batch snapshot coherent for later calls.
            existing.pop("note", None)
    except Exception:  # best-effort; never fail the prove flow
        log.warning(
            "Could not clear prove counterexample NOTE for 0x%x",
            getattr(ann, "va", 0),
            exc_info=True,
        )
        return


def _record_prove_counterexample(
    cfg: Any,
    ann: Any,
    message: str,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> None:
    """Persist a failed prove's counterexample as a metadata NOTE.

    A Z3 counterexample ("EAX=0 vs 4") gives a concrete difference to investigate.
    Saving it in the function's metadata NOTE makes it visible in
    ``rebrew status`` / ``todo`` / ``describe`` so the reverser sees the
    concrete register difference when they open the function.  Only written
    when the message actually carries a register comparison and the function
    has no note yet (never clobbers a reverser's own note).
    """
    if not any(tok in message for tok in ("EAX", "EDX", "differs")):
        return  # timeout / path explosion / internal error — not a counterexample
    try:
        from rebrew.metadata.functions import load_metadata, update_field

        entries = (
            function_entries
            if function_entries is not None
            else load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
        )
        existing = entries.get((ann.module, ann.va), {})
        if existing.get("note"):
            return
        update_field(
            cfg.metadata_dir,
            ann.va,
            "note",
            f"prove: {message}",
            module=ann.module,
            updated_by="prove",
        )
        # Keep a caller-supplied batch snapshot coherent for later calls.
        # update_field creates the entry when absent; publish it so the
        # next candidate's clear/record sees the note it just wrote
        # instead of re-reading the store (or missing a foreign note).
        existing["note"] = f"prove: {message}"
        if function_entries is not None:
            function_entries[ann.module, ann.va] = existing
    except Exception:  # best-effort; never fail the prove flow
        # Log failed NOTE writes so the missing record can be diagnosed.
        log.warning(
            "Could not persist prove counterexample NOTE for 0x%x",
            getattr(ann, "va", 0),
            exc_info=True,
        )
        return


def _run_all_batch(
    cfg: ProjectConfig,
    timeout: int,
    loop_bound: int,
    dry_run: bool,
    json_output: bool,
    *,
    check_edx: bool = False,
    watch_va: list[int] | None = None,
    max_delta: int | None = None,
    ceiling_only: bool = False,
    stub_thunks: bool = False,
    suggest_watch: bool = False,
) -> None:
    """Batch-prove all NEAR_MATCHING/SIZE_MISMATCH functions.

    *max_delta* excludes functions whose recorded byte delta exceeds the limit.
    Functions without a recorded delta remain eligible.  *ceiling_only* restricts the batch to
    GA_CEILING-documented functions (the register- or encoding-only set
    ``rebrew match run`` marked as the prove lane).
    """
    from rebrew.metadata.functions import GA_CEILING_PREFIX

    sources = list(iter_sources(cfg.reversed_dir, cfg))
    tm = target_module(cfg)

    candidates: list[tuple[Path, Any]] = []
    all_annos: list[Any] = []
    metadata_dir = cfg.metadata_dir
    project_root = getattr(cfg, "root", None)
    from rebrew.metadata.functions import load_metadata

    # Read the store once per walk. Otherwise read_source_bindings repeats
    # resolution and fingerprinting per source.
    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    for src in sources:
        try:
            annos = read_source_bindings(
                src,
                target_name=tm,
                metadata_dir=metadata_dir,
                project_root=project_root,
                function_entries=function_entries,
            )
        except Exception as exc:
            # Dropping the file quietly makes a batch run indistinguishable
            # from one where every function was already out of scope.
            log.warning("Skipping %s: annotation parse failed: %s", src, exc, exc_info=True)
            continue
        all_annos.extend(annos)
        for a in annos:
            if a.status not in NEAR_MATCH_CANDIDATE_STATUSES or not a.size:
                continue
            if ceiling_only and not a.blocker.startswith(GA_CEILING_PREFIX):
                continue
            if max_delta is not None:
                delta = getattr(a, "blocker_delta", None)
                if delta is not None and delta > max_delta:
                    continue  # too far from EXACT — don't burn Z3 time yet
            candidates.append((src, a))

    # Built once per batch: _prepare_prove_inputs would otherwise reload the
    # data store per candidate with watched VAs (and the suggest-watch lane
    # shares the same ranges).
    known_globals = global_ranges(cfg)
    if suggest_watch:
        ranges = known_globals
        name_to_va = build_name_to_va(cfg, annotations=all_annos) if candidates else {}
        reports = [
            _watch_report(
                cfg,
                src,
                ann,
                timeout,
                loop_bound,
                ranges,
                name_to_va=name_to_va,
                stub_thunks=stub_thunks,
            )
            for src, ann in candidates
        ]
        if json_output:
            json_print(
                {
                    "schema_version": 1,
                    "mode": "suggest-watch",
                    "items": reports,
                    "total": len(reports),
                }
            )
        else:
            for report in reports:
                _print_watch_report(report)
        if any(not report["completed"] for report in reports):
            raise typer.Exit(code=EXIT_MISMATCH)
        return

    if not candidates:
        if json_output:
            # Same schema as the non-empty branch: a script reading
            # `schema_version`/`already_matched` must not KeyError on an empty
            # result.
            json_print(
                {
                    "schema_version": 1,
                    "total": 0,
                    "proven": 0,
                    "already_matched": 0,
                    "failed": 0,
                    "results": [],
                }
            )
        else:
            scope = "GA_CEILING " if ceiling_only else ""
            console.print(
                f"[dim]No {scope}NEAR_MATCHING/SIZE_MISMATCH functions found to prove.[/dim]"
            )
        return

    # Build the DIR32 validation map once for the whole batch: per-candidate
    # rebuilds would re-scan every source for every function (O(F×S)).
    name_to_va = build_name_to_va(cfg, annotations=all_annos)

    if not json_output:
        scope = "GA_CEILING " if ceiling_only else ""
        console.print(
            f"\n[bold]Batch proving {len(candidates)} {scope}NEAR_MATCHING/SIZE_MISMATCH function(s)[/bold]"
            + (" [dim](--dry-run)[/dim]" if dry_run else "")
            + "\n"
        )

    proven_count = 0
    failed_count = 0
    already_matched_count = 0
    results_list: list[dict[str, Any]] = []

    for i, (src, ann) in enumerate(candidates, 1):
        symbol = resolve_symbol(ann, src)
        if not json_output:
            console.print(
                f"[bold][{i}/{len(candidates)}][/bold] {untrusted_ident(symbol)} (0x{ann.va:08x})"
            )

        try:
            proven, message = _prove_single(
                cfg,
                src,
                ann,
                timeout,
                loop_bound,
                dry_run,
                check_edx=check_edx,
                watched_vas=watch_va,
                name_to_va=name_to_va,
                stub_thunks=stub_thunks,
                known_globals=known_globals,
                function_entries=function_entries,
            )
        except Exception as exc:
            log.debug("Prove failed for %s", src, exc_info=True)
            proven, message = False, f"Error: {exc}"

        already = isinstance(message, str) and message.startswith("ALREADY_MATCHED:")
        if proven:
            proven_count += 1
            if not json_output:
                action = "would update" if dry_run else "STATUS → PROVEN"
                console.print(f"  [green bold]PROVEN[/green bold] — {action}")
        elif already:
            already_matched_count += 1
            new_st = message.split(":", 1)[1]
            if not json_output:
                action = "would set" if dry_run else "STATUS →"
                console.print(
                    f"  [green]bytes match[/green] — {action} "
                    f"[bold]{untrusted_ident(new_st)}[/bold] (not PROVEN)"
                )
        else:
            failed_count += 1
            if not json_output:
                console.print(f"  [yellow]NOT PROVEN:[/yellow] {untrusted_ident(message)}")

        results_list.append(
            {
                "source": str(src),
                "symbol": symbol,
                "va": f"0x{ann.va:08x}",
                "proven": proven,
                "already_matched": already,
                "message": message,
            }
        )

    if json_output:
        json_print(
            {
                "schema_version": 1,
                "total": len(candidates),
                "proven": proven_count,
                "already_matched": already_matched_count,
                "failed": failed_count,
                "results": results_list,
            }
        )
    else:
        console.print()
        console.print("[bold]Prove Summary[/bold]")
        matching = sum(1 for _, a in candidates if a.status == "NEAR_MATCHING")
        console.print(f"  [bold]{matching} NEAR_MATCHING[/bold] functions tested")
        if proven_count:
            console.print(f"  [green bold]{proven_count}[/green bold] proven equivalent")
        if already_matched_count:
            console.print(
                f"  [green]{already_matched_count}[/green] already matched "
                f"(promoted to RELOC/EXACT)"
            )
        if failed_count:
            console.print(f"  [yellow]{failed_count}[/yellow] not proven")
        if dry_run:
            console.print("  [dim]--dry-run: no STATUS updates written[/dim]")
        console.print()


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
