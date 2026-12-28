"""skeleton.py - Generate .c skeleton file for an uncovered function.

Given a VA address, generates a pure-C skeleton and records the function's
identity (``file``, symbol, name, kind, and size when the store lacks
it) in ``rebrew-functions.toml`` under ``MODULE.0xVA``. The ``.c`` file has
an ADDRESS anchor above the definition. Prints the rebrew test command to verify it.

STATUS is not written. An existing SIZE is left alone.

Usage:
    rebrew skeleton 0x10003da0                    # Generate skeleton
    rebrew skeleton 0x10003da0 --name my_func     # Custom name
    rebrew skeleton 0x10003da0 --output path.c    # Custom output path
    rebrew skeleton --batch 10                    # Generate 10 skeletons at once
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any
lazy import contextlib
lazy import re
lazy import warnings
lazy from operator import itemgetter
lazy from pathlib import Path

if TYPE_CHECKING:
    from rebrew.catalog import FunctionEntry

import typer
lazy from capstone import CS_ARCH_X86, CS_MODE_32

from rebrew.cli import (
    EXIT_ERROR,
    EXIT_OK,
    TargetOption,
    console,
    error_exit,
    json_print,
    option_default,
    parse_va,
    require_config,
)
from rebrew.decompiler import BACKEND_HELP_CHOICES, complete_backends, fetch_decompilation
lazy from rebrew import ghidra
lazy from rebrew.catalog import load_function_structure
lazy from rebrew.config import (
    FUNCTION_STRUCTURE_JSON,
    ConfigError,
    ProjectConfig,
    inventory_path_for,
    target_module,
    validate_http_url,
)
lazy from rebrew.ghidra.client import DEFAULT_MCP_ENDPOINT
lazy from rebrew.metadata.bindings import (
    kind_for_module,
    read_source_bindings,
)
lazy from rebrew.naming import (
    load_existing_vas,
    make_filename,
    sanitize_name,
)
lazy from rebrew.utils import (
    SOURCE_BACKUP_DIRNAME,
    atomic_write_text,
    byte_size,
    c_comment_safe,
    counted,
    read_source_text,
    rel_display_path,
    source_backup,
    source_newline,
    split_source_lines,
    untrusted_ident,
)

logger = logging.getLogger(__name__)

_NO_CDECL_PROFILES: frozenset[str] = frozenset(
    {
        "borland-2.0",
        "borland-3.1",
        "borland-5.5",
        "watcom-2.0-win32",
        "watcom-2.0-win16",
        "gcc-14.2.0",
        "mingw-16.2.0",
        "clang-18.1.8",
    }
)


def _decomp_comment_lines(decomp_code: str, decomp_backend: str) -> list[str]:
    """Wrap decompiler output in a block comment it cannot escape.

    Decompilation is untrusted text: a Ghidra string constant decoded into the
    pseudocode can carry ``*/`` and close the wrapper early, which injects live
    C into a file the next ``rebrew test`` compiles.  Every line goes through
    :func:`c_comment_safe`, the same defense Ghidra names and xref context get.
    """
    return [
        f"/* === Decompilation ({c_comment_safe(decomp_backend)}) === */\n",
        *(f"/* {c_comment_safe(line)} */\n" for line in split_source_lines(decomp_code)),
        "/* === End decompilation === */\n",
    ]


def _render_skeleton(
    xref_context: str | None,
    decomp_code: str | None,
    decomp_backend: str,
    func_name: str,
    ghidra_name: str,
    todo_text: str | None = None,
    decomp_body: bool = False,
    convention_stub: str | None = None,
    convention_note: str | None = None,
    profile: str = "",
) -> str:
    lines: list[str] = []
    if xref_context:
        lines.append(f"{xref_context}\n")
    if decomp_code and decomp_body:
        # Validate the complete implementation before embedding it; population
        # budgets apply only when a matcher later admits it as an extra seed.
        from rebrew.source.c_rename import rename_function_source

        try:
            body = rename_function_source(decomp_code.strip(), func_name)
        except ValueError as exc:
            reason = str(exc)
        else:
            lines.append(f"{body}\n")
            return "".join(lines)
        warnings.warn(
            f"decompiled body for {func_name} failed the C gate: {reason}; "
            "embedded it as a comment instead of as code",
            stacklevel=2,
        )
        lines.extend(_decomp_comment_lines(decomp_code, decomp_backend))
    elif decomp_code:
        lines.extend(_decomp_comment_lines(decomp_code, decomp_backend))
    signature: str | None = None  # the fenced naked stub emits its own bodies
    if convention_stub is not None and convention_stub.startswith("#ifdef REBREW_ALLOW_NAKED"):
        # Fenced naked/fallback stub: each branch needs its own body:
        # a naked function cannot contain C statements.
        _parts = split_source_lines(convention_stub)
        _naked_sig, _fallback_sig = _parts[1], _parts[3]
        lines.append("#ifdef REBREW_ALLOW_NAKED\n")
        lines.append(f"{_naked_sig}\n{{\n")
        lines.append("    /* TODO: naked body, inline asm (this in ecx),")
        if convention_note:
            lines.append(f"       {c_comment_safe(convention_note)} */")
        else:
            lines.append("       end with `ret N` */")
        lines.append("}\n")
        lines.append("#else\n")
        lines.append(f"{_fallback_sig}\n{{\n")
        lines.append("    /* TODO: idiomatic C89 fallback for the comparison build */\n")
        lines.append("    return 0;\n")
        lines.append("}\n")
        lines.append("#endif\n")
    elif convention_stub is not None:
        signature = convention_stub
    elif profile in _NO_CDECL_PROFILES:
        # TCC/bcc32/wcc/gcc: cdecl is the default convention; __cdecl is
        # a syntax error in TCC 3.1 ("Declaration syntax error").
        signature = f"int {func_name}(void)"
    else:
        # MSVC profiles and the historical default: __cdecl.
        signature = f"int __cdecl {func_name}(void)"
    if signature is not None:
        lines.append(f"{signature}\n")
        lines.append("{\n")
        if decomp_code:
            lines.append(f"    /* Ghidra name: {c_comment_safe(ghidra_name)} */\n")
        elif todo_text:
            lines.append(f"    /* TODO: {c_comment_safe(todo_text)} */\n")
            if convention_note:
                lines.append(f"    /* {c_comment_safe(convention_note)} */\n")
            lines.append(f"    /* Ghidra name: {c_comment_safe(ghidra_name)} */\n")
        else:
            lines.append(f"    /* TODO: Implement. Ghidra name: {c_comment_safe(ghidra_name)} */\n")
        lines.append("    return 0;\n")
        lines.append("}\n")
    return "".join(lines)


def generate_skeleton(
    cfg: ProjectConfig,
    va: int,
    ghidra_name: str,
    module: str = "",
    custom_name: str | None = None,
    xref_context: str | None = None,
    decomp_code: str | None = None,
    decomp_backend: str = "",
    decomp_body: bool = False,
    func_lookup: FuncLookup | None = None,
    todo_text: str | None = "Implement based on Ghidra decompilation",
) -> str:
    """Generate the .c file content.

    Args:
        cfg: Project configuration containing the project settings.
        va: Virtual address of the target function.
        ghidra_name: Name of the function imported from Ghidra.
        module: Module name used for the ADDRESS anchor.
        custom_name: Override name for the function, if any.
        xref_context: Fetched caller cross-references, if any.
        decomp_code: Decompilation output to embed as a comment block, if any.
        decomp_backend: Name of the decompiler backend (for the header comment).
        decomp_body: Embed the decompiled body as the initial implementation.
        func_lookup: Prebuilt VA→(name, status) map for tail-call
            resolution, if any; batch callers share one instance across functions.
        todo_text: Comment text for the TODO marker (None for compact format).

    """

    # Determine symbol name.  A custom name gets the same sanitization as a
    # Ghidra name (non-identifier characters, leading digit, length), so
    # `--name "my-func"` cannot emit an invalid C identifier.
    func_name = sanitize_name(custom_name if custom_name else ghidra_name)

    # Calling-convention-aware stub: the skeleton signature should match the
    # target's convention (rebrew binary asm show's inference), not always `int __cdecl
    # f(void)`: for MFC-heavy binaries most functions are thiscall, and a
    # wrong starting signature costs a rewrite per function.
    signature, conv_note = _convention_stub(cfg, va, func_name, func_lookup)

    content = _render_skeleton(
        profile=str(getattr(cfg, "compiler_profile", "")),
        func_name=func_name,
        ghidra_name=ghidra_name,
        xref_context=xref_context,
        decomp_code=decomp_code,
        decomp_backend=decomp_backend or "decompiler",
        todo_text=todo_text,
        decomp_body=decomp_body,
        convention_stub=signature,
        convention_note=conv_note,
    )
    from rebrew.metadata.anchors import add_address_anchor

    address_module = module or target_module(cfg) or cfg.target_name
    return (
        add_address_anchor(
            content, address_module, va, func_name, syntax=getattr(cfg, "address_comments", None)
        )
        if address_module
        else content
    )


def _convention_stub(
    cfg: ProjectConfig, va: int, func_name: str, func_lookup: FuncLookup | None = None
) -> tuple[str | None, str | None]:
    """Return a (signature_line, note) stub for *va* based on its calling
    convention, or ``(None, None)`` to keep the plain ``int __cdecl f(void)``
    default.  Best-effort: returns the default on any disassembly failure.
    Also returns ``(None, note)`` for thunk kinds the skeleton cannot
    reproduce as C — the note is written, the default signature kept.

    Emits:
    - ``void __fastcall f(void *self)`` for thiscall with no stack args
      (ecx=this, plain ``ret``).
    - a naked-asm template for thiscall with stack args (MSVC 5.0 has no
      ``__thiscall`` keyword — the body must be hand-written asm).
    - ``int __stdcall f(int a1, ...)`` for stdcall with N args.
    - the plain default for cdecl, with a note for ctor/EH-guard thunks.
    """
    arch = getattr(cfg, "arch", "")
    if arch not in ("x86_32", "x86_16"):
        return None, None
    try:
        from rebrew.binary.asm import (
            calling_convention,
            disassembled_extent_window,
            next_function_va,
        )

        # The shared extent-based window (asm.disassembled_extent_window)
        # keeps the epilogue's `ret` visible so inference works; we
        # disassemble once here and reuse the insns for the epilogue's
        # arg count.
        insns, _kind = disassembled_extent_window(cfg, va)
        if not insns:
            return None, None
        # Stop at the next function so its return cannot determine this signature.
        conv = calling_convention(insns, next_va=next_function_va(cfg, va))
    except Exception:  # best-effort stub shape
        logger.debug("stub-shape probe failed at 0x%08x", va, exc_info=True)
        return None, None

    # 16-bit targets: word-sized stack args (2 bytes) and the Borland
    # `pascal` keyword for callee-pop (MSVC/Watcom 16-bit use __stdcall).
    word_size = 4 if arch == "x86_32" else 2
    if arch == "x86_16":
        if conv == "stdcall":
            n = _ret_arg_count(insns, word_size)
            args = ", ".join(f"int a{i}" for i in range(1, n + 1))
            profile = str(getattr(cfg, "compiler_profile", ""))
            from rebrew.compiler.toolchain import profile_family

            keyword = "pascal" if profile_family(profile) == "borland" else "__stdcall"
            return (
                f"int {keyword} {func_name}({args or 'void'})",
                None
                if keyword == "pascal"
                else f"{counted(n, 'word arg')} popped by callee (__stdcall)",
            )
        return None, None

    if conv == "thiscall (no stack args)":
        return f"int __fastcall {func_name}(void *self)", None
    if conv == "thiscall":
        n = _ret_arg_count(insns)
        args = ", ".join(f"int a{i}" for i in range(1, n + 1))
        retn = n * 4
        # MSVC 5.0 has no __thiscall: the ONLY way to express thiscall is
        # __declspec(naked) + inline asm (this in ecx).  Fence it: the naked
        # branch is used by round-trip verification builds (REBREW_ALLOW_NAKED),
        # the fallback keeps the comparison build compiling.
        sig = f"int {func_name}(void *self{', ' + args if args else ''})"
        return (
            f"#ifdef REBREW_ALLOW_NAKED\n__declspec(naked) {sig}\n#else\n{sig}\n#endif",
            (
                f"thiscall + {counted(n, 'stack arg')}; MSVC 5.0 has no __thiscall; "
                f"write the body as inline asm (this in ecx) and end with 'ret {retn}'"
            ),
        )
    if conv == "stdcall":
        n = _ret_arg_count(insns)
        args = ", ".join(f"int a{i}" for i in range(1, n + 1))
        return f"int __stdcall {func_name}({args or 'void'})", None
    if conv == "tail call":
        # Forwarding function: the terminating jmp reuses the caller's
        # frame, so the callee's decorated name (@N = bytes of args) gives
        # THIS function's stack-arg count (the stdcall/fastcall forwarding
        # pattern).  Best-effort: falls back to a plain signature + note.
        # A resolved ``name@0`` (zero-arg stdcall callee) is a real answer, so
        # the sentinel is the empty callee name, not ``forwarded == 0``.
        forwarded, callee = _tail_call_arg_count(insns, cfg, func_lookup)
        if callee and forwarded is None:
            return (
                None,
                (
                    f"ends in a tail call to {callee}, whose @N decoration is not "
                    f"a usable stdcall argument-byte count: no arguments inferred"
                ),
            )
        if callee and forwarded is not None:
            args = ", ".join(f"int a{i}" for i in range(1, forwarded + 1))
            return (
                f"int __stdcall {func_name}({args or 'void'})",
                f"ends in a tail call to {callee} ({counted(forwarded, 'stack arg')} forwarded)",
            )
        return (
            None,
            (
                "ends in a tail call; write the body; match the callee's "
                "signature if it takes args (forwarding pattern)"
            ),
        )
    if conv in ("thiscall (ctor thunk)", "thiscall (EH-guard thunk)", "tail-call thunk"):
        return None, f"{conv}: implement as a naked asm tail-jump"
    return None, None


FuncLookup = dict[int, tuple[str, str]]


class _LazyFuncLookup(dict[int, tuple[str, str]]):
    """Build ``build_function_lookup(cfg)`` lazily on first tail-call lookup."""

    __slots__ = ("_cfg", "_loaded")

    def __init__(self, cfg: ProjectConfig) -> None:
        super().__init__()
        self._cfg = cfg
        self._loaded = False

    def ensure_loaded(self) -> None:
        if not self._loaded:
            self._loaded = True
            try:
                from rebrew.binary.asm import build_function_lookup

                self.update(build_function_lookup(self._cfg))
            except Exception:  # best-effort resolution
                logger.debug("function lookup build failed", exc_info=True)


_HEX_ADDR_RE = re.compile(r"0x([0-9a-fA-F]+)")
_DECOR_RE = re.compile(r"@([0-9]+)\s*$")
_ANY_NEWLINE_RE = re.compile(r"\r\n|\r|\n")
#: Most argument bytes a ``name@N`` decoration can count: a stdcall callee pops
#: its arguments with ``ret imm16`` (at most 65,535 bytes), and a fastcall
#: callee also takes two register words.  A larger ``@N`` is not a decoration.
MAX_DECORATED_ARG_BYTES = 0xFFFF + 8


def _tail_call_arg_count(
    insns: list[Any], cfg: ProjectConfig, func_lookup: FuncLookup | None = None
) -> tuple[int | None, str]:
    """Stack-arg count + callee name for a tail-calling function, if the
    jmp target's decorated name (``name@N``) resolves — ``(0, "")`` when
    unknown.  The @N is the callee's argument bytes (stdcall/fastcall), so
    for a frame-forwarding tail jmp it equals the caller's own stack args.
    Scans jmps backward (the window may include the next function's code);
    accepts the first one whose target resolves to a decorated name.

    The empty ``callee`` string is the unresolved sentinel: a resolved
    zero-arg callee returns ``(0, "_name@0")``, which is a real answer (the
    caller must test ``callee``, not the count).  A count of ``None`` with a
    callee means its ``@N`` is not a usable stdcall argument-byte count
    (exceeds ``MAX_DECORATED_ARG_BYTES``, or not a multiple of 4).

    *func_lookup* may carry a prebuilt VA→(name, status) map (see
    ``rebrew.binary.asm.build_function_lookup``); building it scans the whole
    source tree, so batch callers pass one shared instance instead of
    paying a tree scan per instruction."""

    lazy_lookup = func_lookup
    for insn in reversed(insns):
        if insn.mnemonic != "jmp":
            continue
        m = _HEX_ADDR_RE.search(insn.op_str)
        if m is None:
            continue
        target = int(m.group(1), 16)
        if lazy_lookup is None:
            try:
                from rebrew.binary.asm import build_function_lookup

                lazy_lookup = build_function_lookup(cfg)
            except Exception:  # best-effort resolution
                logger.debug("function lookup build failed", exc_info=True)
                return 0, ""
        elif isinstance(lazy_lookup, _LazyFuncLookup):
            lazy_lookup.ensure_loaded()
        name, _status = lazy_lookup.get(target, ("", ""))
        dm = _DECOR_RE.search(name)
        if dm is not None:
            digits = dm.group(1)
            # The digit count is checked first, so int() never sees an unbounded string.
            if len(digits) > len(str(MAX_DECORATED_ARG_BYTES)):
                return None, name
            nbytes = int(digits)
            if nbytes > MAX_DECORATED_ARG_BYTES:
                return None, name
            # MSVC stdcall/fastcall @N is argument bytes in dword units: a
            # non-multiple (``foo@6``) is not a decoration — ``// 4`` would
            # invent one stack arg from six bytes.
            if nbytes % 4 != 0:
                return None, name
            return nbytes // 4, name
    return 0, ""


def _ret_arg_count(insns: list[Any], word_size: int = 4) -> int:
    """Number of stack args implied by the function's ``ret N`` epilogue.

    *word_size* is 4 for x86-32 targets, 2 for 16-bit DOS/NE targets
    (word-sized stack args).  A pop count that is not a whole number of
    words (``ret 6`` on a 4-byte target) implies no usable count: ``//``
    would invent one arg from six bytes and drop the remainder, inventing
    a signature the same way a ``foo@6`` decoration is refused.
    """
    from rebrew.binary.asm import ret_pop_count

    for insn in reversed(insns):
        if insn.mnemonic.startswith("ret"):
            n = ret_pop_count(insn.op_str)
            if not n or word_size <= 0 or n % word_size:
                return 0
            return n // word_size
    return 0


def fetch_xref_context(
    endpoint: str,
    program_path: str,
    va: int,
    *,
    max_callers: int = 5,
) -> str | None:
    """Fetch cross-reference context from Ghidra via ReVa MCP.

    Calls find-cross-references to get callers, then get-decompilation
    on the top callers to provide calling context.

    Returns a formatted comment block string, or None if MCP is unavailable.
    """
    import httpx  # Defer to save ~46 ms on non-MCP startup.

    try:
        with (
            httpx.Client(timeout=ghidra.MCP_REQUEST_TIMEOUT_S, trust_env=False) as client,
            contextlib.ExitStack() as cleanup,
        ):
            session_id = ghidra.init_mcp_session(client, endpoint)
            cleanup.callback(ghidra.end_mcp_session, client, endpoint, session_id)
            xrefs = ghidra.fetch_mcp_tool_raw(
                client,
                endpoint,
                "find-cross-references",
                {
                    "programPath": program_path,
                    "location": f"0x{va:08X}",
                    "direction": "to",
                    "includeFlow": True,
                    "includeData": True,
                    "includeContext": True,
                    "contextLines": 3,
                    "limit": max_callers * 2,
                },
                request_id=1,
                session_id=session_id,
            )

            if not isinstance(xrefs, dict):
                return None
            refs_raw = xrefs.get("referencesTo")
            if not isinstance(refs_raw, list) or not refs_raw:
                return None

            caller_rows: list[tuple[str, str, str]] = []
            seen_callers: set[tuple[str, str]] = set()
            data_rows: list[tuple[str, str, str]] = []
            for ref in refs_raw:
                if not isinstance(ref, dict):
                    continue
                from_address = ref.get("fromAddress")
                if not isinstance(from_address, str) or not from_address:
                    continue

                from_function = ref.get("fromFunction")
                from_symbol = ref.get("fromSymbol")
                function_name = "unknown"
                context = ""
                if isinstance(from_function, dict):
                    name_raw = from_function.get("name")
                    if isinstance(name_raw, str) and name_raw:
                        function_name = name_raw
                    context_raw = from_function.get("context")
                    if isinstance(context_raw, str):
                        context = context_raw.strip()
                if function_name == "unknown" and isinstance(from_symbol, dict):
                    name_raw = from_symbol.get("name")
                    if isinstance(name_raw, str) and name_raw:
                        function_name = name_raw

                if ref.get("isCall") is True:
                    key = (function_name, from_address)
                    if key in seen_callers:
                        continue
                    seen_callers.add(key)
                    caller_rows.append((function_name, from_address, context))
                    continue

                if ref.get("isData") is True:
                    ref_kind = ref.get("referenceType")
                    ref_type = ref_kind if isinstance(ref_kind, str) and ref_kind else "DATA"
                    data_rows.append((function_name, from_address, ref_type))

            if not caller_rows and not data_rows:
                return None

            callers = caller_rows[:max_callers]
            decomp_by_address: dict[str, str] = {}
            for index, (_, caller_addr, _) in enumerate(callers):
                request_id = index + 2
                decomp = ghidra.fetch_mcp_tool_raw(
                    client,
                    endpoint,
                    "get-decompilation",
                    {
                        "programPath": program_path,
                        "functionNameOrAddress": caller_addr,
                        "limit": 30,
                    },
                    request_id=request_id,
                    session_id=session_id,
                )

                decomp_text = ""
                if isinstance(decomp, str):
                    decomp_text = decomp.strip()
                elif isinstance(decomp, dict):
                    for d_key in ("decompilation", "text", "code"):
                        candidate = decomp.get(d_key)
                        if isinstance(candidate, str) and candidate.strip():
                            decomp_text = candidate.strip()
                            break
                if decomp_text:
                    decomp_by_address[caller_addr] = decomp_text

            lines: list[str] = [f"/* === Cross-references ({len(callers)} callers) ===", " *"]
            for idx, (caller_name, caller_addr, caller_context) in enumerate(callers, start=1):
                lines.append(f" * Caller {idx}: {c_comment_safe(caller_name)} ({caller_addr})")
                if caller_context:
                    lines.extend(
                        f" *   {c_comment_safe(ctx_line.strip())}"
                        for ctx_line in split_source_lines(caller_context)
                        if ctx_line.strip()
                    )
                else:
                    lines.append(" *   (no call-site context)")
                lines.append(" *")

            if data_rows:
                lines.append(f" * Data references: {len(data_rows)}")
                for data_name, data_addr, data_type in data_rows:
                    lines.append(
                        f" *   {c_comment_safe(data_name)} ({data_addr}) [{c_comment_safe(data_type)}]"
                    )
                lines.append(" *")

            for caller_name, caller_addr, _ in callers:
                ctext = decomp_by_address.get(caller_addr)
                if not ctext:
                    continue
                lines.append(
                    f" * === Caller: {c_comment_safe(caller_name)} ({caller_addr}) - decompilation ==="
                )
                lines.extend(
                    f" * {c_comment_safe(dec_line)}" for dec_line in split_source_lines(ctext)
                )
                lines.append(" *")

            lines.append(" * === End cross-references ===")
            lines.append(" */")
            return "\n".join(lines)
    except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
        # Sibling decompiler.py warns for the identical failure; a silent
        # None hides "why does my skeleton lack xref context" from the user.
        warnings.warn(
            f"Ghidra MCP cross-reference fetch failed for 0x{va:08x}: {exc}", stacklevel=2
        )
        return None


def generate_test_command(filepath: str, symbol: str, va: int, size: int) -> str:
    """Generate the rebrew test command to verify this function.

    No ``--cflags``: the skeleton's flags are the ones ``test`` already
    resolves from the module preset and the target default, and passing them
    explicitly persists a redundant copy into ``rebrew-functions.toml`` — the
    value lint W029 then reports as redundant.
    """
    return f"rebrew test {filepath} --symbol {symbol} --va 0x{va:08x} --size {size}"


_X86_EXTENT_RETS: frozenset[str] = frozenset(("ret", "retf", "iret", "iretd"))


def _walk_x86_extent_tail(
    md: Any,
    tail: bytes,
    base_va: int,
    start_va: int,
    forward_target: int,
) -> int | None:
    """Continue an x86-32 extent walk over *tail* starting at *start_va*."""
    from rebrew.formats.binary_loader import (
        X86_COND_JUMPS,
        X86_MAX_INSN_BYTES,
        parse_branch_immediate,
    )

    total_tail = len(tail)
    if total_tail == 0:
        return None
    end_va = start_va + total_tail
    x86_cond = X86_COND_JUMPS
    rets = _X86_EXTENT_RETS
    pos = 0
    mv: memoryview | None = None
    for chunk_limit in (512, 4096, total_tail):
        chunk_end = min(total_tail, chunk_limit)
        if pos >= chunk_end:
            continue
        is_final = chunk_end >= total_tail
        next_pos = pos
        stopped_at_boundary = False
        if pos == 0 and is_final:
            buf: bytes | memoryview = tail
        else:
            if mv is None:
                mv = memoryview(tail)
            buf = mv[pos:chunk_end]
        for insn_addr, insn_size, mnem, op_str in md.disasm_lite(buf, start_va + pos):
            rel = insn_addr - start_va
            if not is_final and rel + X86_MAX_INSN_BYTES > chunk_end:
                next_pos = rel
                stopped_at_boundary = True
                break
            if mnem in rets:
                if insn_addr >= forward_target:
                    return (insn_addr + insn_size) - base_va
            elif mnem == "jmp":
                return (insn_addr + insn_size) - base_va
            elif mnem == "int3":
                if insn_addr >= forward_target:
                    return (insn_addr + insn_size) - base_va
            elif mnem in ("ud2", "hlt"):
                return (insn_addr + insn_size) - base_va
            else:
                base_mnem = mnem.rsplit(" ", 1)[-1] if " " in mnem else mnem
                if base_mnem in x86_cond:
                    target = parse_branch_immediate(op_str)
                    if target is not None:
                        if target >= end_va:
                            return None
                        forward_target = max(forward_target, target)
            next_pos = rel + insn_size
        if is_final:
            return None
        if not stopped_at_boundary and next_pos + X86_MAX_INSN_BYTES <= chunk_end:
            return None
        pos = next_pos
    return None


def _stale_size_note(
    cfg: ProjectConfig, va: int, size: int, *, binary_info: Any = None
) -> str | None:
    """Return a warning string when the resolved *size* looks stale — the
    disassembly extent runs past it, so the first `rebrew test --size N`
    would fail with SIZE_MISMATCH (a stale inventory entry truncates
    mid-code), or the entry spans SEVERAL merged functions.  None when the
    size is fine or cannot be cross-checked.  x86-32 only — the extent
    walker is an x86 disassembler.

    *binary_info* is one already-parsed target binary for a batch caller
    (``skeleton --batch``), so the per-function probe does not re-enter
    ``load_binary``/``extract_raw_bytes`` per row; ``None`` keeps the
    single-VA path (one stock parse through the shared cache)."""
    if getattr(cfg, "arch", "") != "x86_32" or (
        binary_info is None and not cfg.target_binary.exists()
    ):
        return None
    from rebrew.formats.binary_loader import function_extent_from_disasm

    raw: bytes = b""
    md: Any = None
    inline_extent: int | None = None
    inline_extent_unknown = False
    forward_target = va
    next_pos = 0
    # Merged-region check: an entry spanning several functions (a bad
    # inventory boundary) has multiple ret-terminated epilogues within
    # its declared size: the user should split it, not treat it as one.
    # Reuse the same single disasm_lite pass to compute the x86-32 extent
    # when the terminator falls within this window.
    try:
        if binary_info is not None:
            from rebrew.formats.binary_loader import extract_bytes_at_va

            raw = extract_bytes_at_va(binary_info, va, min(size, 512), trim_padding=False) or b""
        else:
            from rebrew.formats.binary_loader import extract_raw_bytes

            raw = extract_raw_bytes(cfg.target_binary, va, min(size, 512))
        if raw:
            from rebrew.binary.analysis import capstone_handle
            from rebrew.formats.binary_loader import (
                X86_COND_JUMPS,
                parse_branch_immediate,
            )

            md = capstone_handle(CS_ARCH_X86, CS_MODE_32)
            # Exclude returns reached by conditional jumps from the epilogue count.
            # Multiple remaining returns are evidence of a merged inventory entry.
            # Every x86-32 conditional jump takes a relative immediate target.
            jcc_targets: set[int] = set()
            ret_addrs: set[int] = set()
            raw_end_va = va + len(raw)
            x86_cond = X86_COND_JUMPS
            rets = _X86_EXTENT_RETS
            for addr, insn_size, mnemonic, op_str in md.disasm_lite(raw, va):
                if mnemonic.startswith("ret"):
                    ret_addrs.add(addr)
                elif (
                    mnemonic.startswith("j")
                    and not mnemonic.startswith("jmp")
                    and op_str.startswith("0x")
                ):
                    with contextlib.suppress(ValueError):
                        jcc_targets.add(int(op_str, 16))
                next_pos = (addr - va) + insn_size
                if inline_extent is None and not inline_extent_unknown:
                    if mnemonic in rets:
                        if addr >= forward_target:
                            inline_extent = next_pos
                    elif mnemonic == "jmp" or mnemonic in ("ud2", "hlt"):
                        inline_extent = next_pos
                    elif mnemonic == "int3":
                        if addr >= forward_target:
                            inline_extent = next_pos
                    else:
                        base_mnem = mnemonic.rsplit(" ", 1)[-1] if " " in mnemonic else mnemonic
                        if base_mnem in x86_cond:
                            target = parse_branch_immediate(op_str)
                            if target is not None:
                                if target >= raw_end_va:
                                    inline_extent_unknown = True
                                forward_target = max(forward_target, target)
            epilogues = ret_addrs - jcc_targets
            if len(epilogues) >= 2:
                return (
                    f"declared size {byte_size(size)} spans multiple functions "
                    f"({len(epilogues)} ret-terminated epilogues); a merged discovery "
                    "entry; split into per-function files (each has its own VA/size)"
                )
    except Exception:  # best-effort advisory
        logger.debug("merged-region check failed at 0x%08x", va, exc_info=True)

    try:
        # Reuse the merged-region pass for the extent walk when it resolved
        # a terminator; otherwise stream only the tail beyond next_pos instead
        # of re-reading and re-disassembling from byte 0.
        # Patched ``function_extent_from_disasm`` stubs in tests bypass this.
        extent: int | None = None
        handled = False
        if raw and len(raw) >= min(size, 512):
            from rebrew.formats.binary_loader import X86_MAX_INSN_BYTES
            from rebrew.formats.binary_loader import extract_bytes_at_va as _extract_bytes
            from rebrew.formats.binary_loader import (
                function_extent_from_bytes as _extent_from_bytes,
            )
            from rebrew.formats.binary_loader import load_binary as _load_binary

            extent_unpatched = (
                getattr(_extent_from_bytes, "__module__", "") == "rebrew.formats.binary_loader"
            )
            fn_unpatched = (
                getattr(function_extent_from_disasm, "__module__", "")
                == "rebrew.formats.binary_loader"
            )
            if extent_unpatched and fn_unpatched:
                if inline_extent is not None:
                    extent = inline_extent
                    handled = True
                elif (
                    md is not None
                    and getattr(_extract_bytes, "__module__", "") == "rebrew.formats.binary_loader"
                ):
                    raw_len = len(raw)
                    if raw_len - next_pos >= X86_MAX_INSN_BYTES:
                        # Decoder stopped mid-window with >=15 bytes left;
                        # matches function_extent_from_bytes returning None.
                        handled = True
                    elif raw_len < 65536 and next_pos > 0:
                        info = (
                            binary_info
                            if binary_info is not None
                            else _load_binary(cfg.target_binary)
                        )
                        tail = (
                            _extract_bytes(
                                info, va + next_pos, 65536 - next_pos, trim_padding=False
                            )
                            or b""
                        )
                        if tail:
                            extent = _walk_x86_extent_tail(
                                md, tail, va, va + next_pos, forward_target
                            )
                        handled = True
        if not handled and extent is None:
            extent = function_extent_from_disasm(cfg.target_binary, va)
    except Exception:  # best-effort advisory
        logger.debug("extent disassembly failed at 0x%08x", va, exc_info=True)
        return None
    if extent is not None and size < extent:
        return (
            f"declared size {byte_size(size)} is stale; code continues to at least {byte_size(extent)}; "
            "run 'rebrew binary asm show --size <extent>' to see the real function, or "
            "'rebrew test --fix-sizes' once the body is written"
        )
    return None


def generate_diff_command(filepath: str) -> str:
    """Generate the rebrew diff command for byte-level comparison.

    Only the path: ``diff`` resolves symbol, VA, size, and flags from the
    file's source binding and ``rebrew-functions.toml``.
    """
    return f"rebrew diff {filepath}"


#: First-byte opcodes or prefixes commonly found at x86-32 function starts.
#: Other bytes can indicate data or a misaligned discovery entry.
_POSSIBLE_FUNCTION_STARTS: set[int] = {
    0x55,
    0x56,
    0x53,
    0x57,
    0x54,
    0x5A,
    0x5B,
    0x5D,
    0x5E,
    0x5F,  # push/pop reg
    0x6A,
    0x68,
    0xE8,
    0xE9,
    0xEB,
    0xEA,
    0xC3,
    0xC2,
    0xCC,  # imm push / call/jmp/ret
    0xB0,
    0xB1,
    0xB2,
    0xB3,
    0xB4,
    0xB5,
    0xB6,
    0xB7,  # mov r8, imm8
    0xB8,
    0xB9,
    0xBA,
    0xBB,
    0xBC,
    0xBD,
    0xBE,
    0xBF,  # mov r32, imm32
    0x33,
    0x31,
    0x29,
    0x2B,
    0x03,
    0x01,
    0x39,
    0x3B,  # xor/sub/add/cmp
    0x85,
    0x84,
    0x80,
    0x81,
    0x82,
    0x83,
    0xC7,
    0xC6,  # test/cmp/mov mem
    0x8B,
    0x89,
    0x88,
    0x8A,
    0x8D,
    0x8F,
    0x8C,
    0x8E,  # mov/lea
    0x9C,
    0x9D,
    0x9E,
    0x9F,  # pushf/popf/etc
    0xA1,
    0xA0,
    0xA2,
    0xA3,
    0xA4,
    0xA5,
    0xA6,
    0xA7,  # moffs/string
    0x0F,
    0xF7,
    0xF6,
    0xFF,
    0xF8,
    0xF9,
    0xFA,
    0xFB,
    0xFC,
    0xFD,  # ext/test/inc/call/dec
    0x66,
    0x2E,
    0x3E,
    0x26,
    0x64,
    0x65,
    0x36,
    0x90,  # prefixes/nop
    0x75,
    0x74,
    0x76,
    0x77,
    0x72,
    0x73,
    0x70,
    0x71,
    0x7C,
    0x7D,
    0x7E,
    0x7F,
    0x78,
    0x79,
    0x7A,
    0x7B,  # jcc short
    0x50,
    0x51,
    0x52,
    0x5C,
    0x3C,
    0x3D,
    0x48,
    0x49,
    0x4A,
    0x4B,
    0x4C,
    0x4D,
    0x4E,
    0x4F,  # misc
}


#: First-byte opcodes/prefixes that can begin an x86-32 ``jmp`` or ``call``
#: instruction (direct/indirect/far plus legacy prefixes). Any other leading
#: byte cannot be a jump/call thunk, skipping Capstone disassembly on 95%+ of
#: real functions in :func:`list_uncovered`.
_THUNK_START_BYTES: frozenset[int] = frozenset(
    {
        0xE8,
        0xE9,
        0xEA,
        0xEB,
        0xFF,
        0x9A,
        0x66,
        0x67,
        0x2E,
        0x3E,
        0x26,
        0x36,
        0x64,
        0x65,
        0xF2,
        0xF3,
    }
)


def _is_thunk_bytes(
    raw: bytes,
    va: int,
    md: Any,
    *,
    iter_state: tuple[Any, ...] | None = None,
) -> bool:
    """True when *raw* starts with a single ``jmp`` or ``call X; jmp Y`` thunk."""
    if len(raw) < 2 or raw[0] not in _THUNK_START_BYTES:
        return False
    csh = getattr(md, "csh", None)
    if csh is not None:
        if iter_state is None:
            from rebrew.binary.analysis import cs_iter_state

            iter_state = cs_iter_state()
        if iter_state is not None:
            (
                disasm_iter,
                c_code,
                c_size,
                c_addr,
                c_code_ref,
                c_size_ref,
                c_addr_ref,
                insn,
                insn_ref,
            ) = iter_state
            chunk = raw[:30]
            c_code.value = chunk
            c_size.value = len(chunk)
            c_addr.value = va
            if not disasm_iter(csh, c_code_ref, c_size_ref, c_addr_ref, insn_ref):
                return False
            mn0 = insn.mnemonic
            if mn0 == b"jmp":
                return True  # import thunk / jump thunk
            if mn0 != b"call":
                return False
            if not disasm_iter(csh, c_code_ref, c_size_ref, c_addr_ref, insn_ref):
                return False
            return bool(insn.mnemonic == b"jmp")
    insns = list(md.disasm_lite(raw, va, count=2))
    if not insns:
        return False
    mnem0 = insns[0][2]
    if mnem0 == "jmp":
        return True  # import thunk / jump thunk
    return mnem0 == "call" and len(insns) > 1 and insns[1][2] == "jmp"


def list_uncovered(
    ghidra_funcs: list[FunctionEntry],
    existing_vas: dict[int, str],
    cfg: ProjectConfig,
    min_size: int = 10,
    max_size: int | None = None,
    skip_fragments: bool = False,
) -> list[tuple[int, int, str]]:
    """List uncovered functions. Returns [(va, size, name)].

    With *skip_fragments*, entries whose first byte matches none of the
    common function-start prefixes (data regions / misaligned discovery
    fragments) are excluded — batch skeleton slots are not wasted on
    non-code.  Opt-in: the heuristic can misflag an unusual real function.
    """
    ignored_syms = set(
        cfg.ignored_symbols or []
    )  # Ghidra cache first (preferred sizes), then function-list-only functions
    # (r2/radare2): the cache often misses recently added / CRT functions,
    # and batch mode must still be able to skeletonize them.
    funcs_by_va: dict[int, tuple[int, str]] = {}
    for func in ghidra_funcs:
        name = func.name if func.name else f"FUN_{func.va:08x}"
        funcs_by_va[func.va] = (func.size, name)
    try:
        from rebrew.catalog import build_function_registry, cached_function_list

        reg = build_function_registry(
            cached_function_list(cfg),
            cfg,
            getattr(cfg, "target_binary", None),
        )
        for va, entry in reg.items():
            if entry["canonical_size"] <= 0 or va in funcs_by_va:
                continue  # ghidra size wins on conflict
            funcs_by_va[va] = (
                entry["canonical_size"],
                entry.get("list_name") or f"FUN_{va:08x}",
            )
    except OSError, ValueError, KeyError:
        # The batch still works off the Ghidra cache alone, but it loses every
        # function-list-only function (a rizin/radare2 discovery the cache
        # missed), so the short result is worth a line an operator can find.
        logger.warning(
            "function registry unavailable; listing uncovered functions from the Ghidra "
            "cache only, so functions the cache missed are not offered: %s",
            exc_info=True,
        )

    is_x86_32 = getattr(cfg, "arch", "") == "x86_32"
    target_binary = getattr(cfg, "target_binary", None) if is_x86_32 else None
    binary_exists = bool(target_binary is not None and target_binary.exists())
    md: Any = None
    iter_state: tuple[Any, ...] | None = None
    binary_info: Any = None
    extract_bytes_at_va_fn: Any = None
    extract_raw_bytes_fn: Any = None
    if is_x86_32:
        try:
            import rebrew.formats.binary_loader as bl
            from rebrew.binary.analysis import capstone_handle, cs_iter_state

            md = capstone_handle(CS_ARCH_X86, CS_MODE_32)
            iter_state = cs_iter_state() if getattr(md, "csh", None) is not None else None
            extract_raw_bytes_fn = bl.extract_raw_bytes
            is_unpatched = (
                getattr(extract_raw_bytes_fn, "__module__", "") == "rebrew.formats.binary_loader"
                and getattr(extract_raw_bytes_fn, "__name__", "") == "extract_raw_bytes"
            )
            if is_unpatched and binary_exists:
                binary_info = bl.load_binary(target_binary)
                extract_bytes_at_va_fn = bl.extract_bytes_at_va
        except Exception:  # best-effort filter
            logger.debug("binary probe setup failed", exc_info=True)
            md = None

    uncovered: list[tuple[int, int, str]] = []
    for va, (size, name) in funcs_by_va.items():
        if va in existing_vas:
            continue
        if size < min_size or (max_size is not None and size > max_size):
            continue
        if name in ignored_syms:
            continue
        if is_x86_32 and md is not None:
            raw: bytes = b""
            try:
                if binary_info is not None and extract_bytes_at_va_fn is not None:
                    raw = extract_bytes_at_va_fn(binary_info, va, 16, trim_padding=False) or b""
                elif extract_raw_bytes_fn is not None and target_binary is not None:
                    raw = extract_raw_bytes_fn(target_binary, va, 16)
            except Exception:  # best-effort filter
                logger.debug("byte probe failed at 0x%08x", va, exc_info=True)
                raw = b""
            if _is_thunk_bytes(raw, va, md, iter_state=iter_state):
                continue  # no decompilable body — don't waste a skeleton slot
            if (
                skip_fragments
                and binary_exists
                and len(raw) >= 2
                and raw[0] not in _POSSIBLE_FUNCTION_STARTS
            ):
                continue  # data region / misaligned entry — not real code

        uncovered.append((va, size, name))

    uncovered.sort(key=itemgetter(1))
    return uncovered


_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew skeleton 0x10003da0\n\n"
    "  rebrew skeleton 0x10003da0 --name my_func\n\n"
    "  rebrew skeleton 0x10003da0 --append src/crt_env.c\n\n"
    "  rebrew skeleton --batch 10\n\n"
    "[dim]Creates a .c placeholder with an ADDRESS anchor, then records file/symbol/name/kind and missing SIZE in rebrew-functions.toml. --append adds the definition to an existing file. STATUS is earned by test/verify. Uses the function inventory and source bindings to find uncovered functions.[/dim]"
)

app = typer.Typer(
    help="Write a .c skeleton for functions that have no source.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


def _fetch_extras(
    cfg: ProjectConfig,
    va: int,
    decomp: bool,
    decomp_backend: str,
    xrefs: bool,
    endpoint: str,
) -> tuple[str | None, str, str | None]:
    """Fetch optional decompilation and cross-reference context for a VA.

    Returns (decomp_code, decomp_backend_name, xref_context).
    """
    d_code: str | None = None
    d_backend = ""
    xref_context_val: str | None = None
    if decomp:
        d_code, d_backend = fetch_decompilation(
            decomp_backend,
            cfg.target_binary,
            va,
            cfg.root,
            endpoint=endpoint,
            program_path=cfg.ghidra_program_path,
        )
    if xrefs:
        resolved_path = ghidra.resolve_program_path(cfg)
        xref_context_val = fetch_xref_context(
            endpoint,
            resolved_path,
            va,
        )
        if xref_context_val:
            console.print("  [dim]XREFs:[/] fetched caller context")
        else:
            console.print("  [dim]XREFs:[/] unavailable (MCP unreachable or no callers)")
    return d_code, d_backend, xref_context_val


def _preserve_overwrite(cfg: ProjectConfig, filepath: Path) -> Path | None:
    """Copy an existing source aside before ``--force`` replaces it.

    ``--force`` is the one path that discards a hand-edited ``.c`` wholesale,
    and the generated skeleton does not carry any of it.  The copy lands in
    the same ``.rebrew/source-backups/`` the in-place sweeps use, and the
    caller prints its path: a recovery copy nothing names is not a recovery
    path.  ``None`` when there was nothing to preserve.  A file that exists
    but cannot be read or copied raises ``OSError`` instead: returning
    ``None`` there would let the caller overwrite hand-written work it never
    saw, with no recovery copy (the append-replace caller already refused
    on ``None``; the batch and single-file callers must refuse too).
    """
    if not filepath.is_file():
        return None
    try:
        text, encoding = read_source_text(filepath)
    except OSError as exc:
        raise OSError(f"could not read {filepath} before overwriting it: {exc}") from exc
    with source_backup(
        filepath,
        text,
        encoding,
        Path(cfg.root) / ".rebrew" / SOURCE_BACKUP_DIRNAME,
        label="pre-skeleton",
        keep=True,
    ) as backup_path:
        if backup_path is None:
            raise OSError(
                f"could not back up {filepath} before overwriting it; refusing to overwrite"
            )
        return backup_path


def _project_source_lock(cfg: ProjectConfig) -> Any:
    """Project-config lock shared with every other coordinated source edit.

    Skeleton create is check-then-act on the destination path: without this,
    two concurrent ``rebrew skeleton`` processes (or a skeleton racing a
    rename/inline) both see a missing file and the later atomic rename
    silently replaces the earlier source while both still record metadata.
    """
    from rebrew.metadata.locking import file_transaction

    return file_transaction(Path(cfg.root).resolve(), "rebrew-project.toml")


def _run_batch_mode(
    cfg: ProjectConfig,
    ghidra_funcs: list[FunctionEntry],
    existing_vas: dict[int, str],
    batch: int,
    min_size: int,
    max_size: int | None,
    force: bool,
    decomp: bool,
    decomp_backend: str,
    xrefs: bool,
    endpoint: str,
    json_output: bool,
    dry_run: bool = False,
    decomp_body: bool = False,
    skip_fragments: bool = False,
) -> None:
    """Generate skeleton files in batch for the smallest uncovered functions."""
    root = cfg.root
    src_dir = cfg.reversed_dir
    uncovered = list_uncovered(
        ghidra_funcs, existing_vas, cfg, min_size, max_size, skip_fragments=skip_fragments
    )
    if not uncovered:
        if json_output:
            json_print(
                {
                    "action": "none",
                    "created": [],
                    "count": 0,
                    "dry_run": dry_run,
                    "message": "No uncovered functions found matching criteria.",
                }
            )
        else:
            console.print("No uncovered function matches.")
        return

    count = min(batch, len(uncovered))
    created: list[dict[str, Any]] = []
    # Tail-call resolution needs a VA→(name, status) map; building it scans
    # the whole source tree, so populate ONE shared instance lazily on the
    # first tail call in the batch (zero scan when no function tail-calls).
    batch_func_lookup: FuncLookup = _LazyFuncLookup(cfg)
    # One target parse for every per-function size probe below, mirroring
    # the one metadata rewrite: the stock helpers only hit the shared
    # loader cache, so a batch paid stat+realpath per row and re-ran the
    # extent walker's loader entry per row. Loaded lazily so a batch that
    # skips/fails before any probe pays nothing; a patched/stubbed loader
    # in tests keeps the per-row path (``_stale_size_note`` branches on
    # the stock helpers), so only thread the parse when they are stock.
    batch_binary_info: Any = None
    batch_binary_tried = False
    # Distinct names can sanitize to one file; --force must not overwrite a file this batch wrote.
    batch_files: dict[Path, int] = {}
    # One project lock + one metadata rewrite for the batch: per-file locks
    # re-parsed and re-serialized the whole functions store every file.
    pending: list[tuple[Path, str, tuple[int, int, str, str, str, str | None]]] = []

    for va_val, size_val, name_val in uncovered[:count]:
        filename = make_filename(name_val, cfg=cfg)
        filepath = src_dir / filename
        rel_path = rel_display_path(filepath, root)

        if filepath in batch_files:
            console.print(
                f"[yellow]SKIP[/] 0x{va_val:08x}: {untrusted_ident(rel_path)} is "
                f"0x{batch_files[filepath]:08x}'s file in this batch"
            )
            continue
        batch_files[filepath] = va_val
        if filepath.exists() and not force:
            console.print(f"[yellow]SKIP[/] {untrusted_ident(rel_path)} (already exists)")
            continue

        d_code, d_backend, xref_context_val = _fetch_extras(
            cfg,
            va_val,
            decomp,
            decomp_backend,
            xrefs,
            endpoint,
        )
        content = generate_skeleton(
            cfg,
            va_val,
            name_val,
            xref_context=xref_context_val,
            decomp_code=d_code,
            decomp_backend=d_backend,
            decomp_body=decomp_body,
            func_lookup=batch_func_lookup,
        )
        symbol_val = "_" + sanitize_name(name_val)
        test_cmd = generate_test_command(rel_path, symbol_val, va_val, size_val)
        if not batch_binary_tried:
            batch_binary_tried = True
            if getattr(cfg, "arch", "") == "x86_32":
                try:
                    import rebrew.formats.binary_loader as _bl

                    if (
                        getattr(_bl.extract_bytes_at_va, "__module__", "")
                        == "rebrew.formats.binary_loader"
                        and getattr(_bl.function_extent_from_bytes, "__module__", "")
                        == "rebrew.formats.binary_loader"
                    ):
                        batch_binary_info = _bl.load_binary(cfg.target_binary)
                except Exception:  # best-effort advisory, as in _stale_size_note
                    logger.debug("batch binary probe setup failed", exc_info=True)
                    batch_binary_info = None
        size_warning = _stale_size_note(cfg, va_val, size_val, binary_info=batch_binary_info)

        record: dict[str, Any] = {
            "file": str(rel_path),
            "va": f"0x{va_val:08x}",
            "size": size_val,
            "size_warning": size_warning,
            "symbol": symbol_val,
            "test_command": test_cmd,
            "replaced_backup": None,
        }
        if dry_run:
            console.print(
                f"Dry run: would create {untrusted_ident(rel_path)} ({byte_size(size_val)})"
            )
            created.append(record)
            console.print(f"  [dim]TEST:[/] {untrusted_ident(test_cmd)}")
            if size_warning:
                console.print(f"  [yellow]warning:[/yellow] {size_warning}")
            continue
        pending.append(
            (filepath, content, (va_val, size_val, name_val, symbol_val, test_cmd, size_warning))
        )
        created.append(record)

    if pending:
        rows: list[dict[str, Any]] = []
        backups: dict[tuple[str, int], str] = {}
        with _project_source_lock(cfg):
            for filepath, content, (
                va_val,
                size_val,
                name_val,
                _symbol_val,
                _test_cmd,
                _size_warning,
            ) in pending:
                # Re-check under the lock: a concurrent creator can land before we write.
                if filepath.exists() and not force:
                    console.print(
                        f"[yellow]SKIP[/] {untrusted_ident(rel_display_path(filepath, root))} (already exists)"
                    )
                    continue
                try:
                    backup = _preserve_overwrite(cfg, filepath)
                except OSError as exc:
                    error_exit(
                        f"Could not preserve {rel_display_path(filepath, root)} before "
                        f"overwriting it; refusing to discard the existing source: {exc}",
                        json_mode=json_output,
                    )
                atomic_write_text(filepath, content, encoding="utf-8")
                rows.append(
                    _skeleton_metadata_row(
                        cfg,
                        filepath,
                        va_val,
                        size_val,
                        cfg.module,
                        name_val,
                        text=content,
                    )
                )
                if backup is not None:
                    backups[cfg.module, va_val] = str(backup)
            _write_skeleton_metadata_batch(cfg, rows)
        # Drop records the locked re-check skipped (concurrent creator).
        written = {(row["module"], row["va"]) for row in rows}
        created = [item for item in created if (cfg.module, int(item["va"], 16)) in written]
        for item in created:
            backup = backups.get((cfg.module, int(item["va"], 16)))
            if backup:
                item["replaced_backup"] = backup
            console.print(
                f"[bold]Created:[/bold] {untrusted_ident(item['file'])} ({byte_size(item['size'])})"
            )
            if backup:
                console.print(f"  [dim]replaced source kept at: {untrusted_ident(backup)}[/dim]")
            console.print(f"  [dim]Test:[/] {untrusted_ident(item['test_command'])}")
            if item["size_warning"]:
                console.print(f"  [yellow]warning:[/yellow] {item['size_warning']}")

    if json_output:
        key = "would_create" if dry_run else "created"
        json_print(
            {
                "action": key,
                key: created,
                "count": len(created),
                "dry_run": dry_run,
            }
        )
    else:
        files = counted(len(created), "skeleton file")
        console.print(f"\n[bold]{f'{files}, none written' if dry_run else f'Created {files}'}[/]")


def _skeleton_metadata_row(
    cfg: ProjectConfig,
    filepath: Path,
    va_int: int,
    size: int,
    module_val: str,
    func_name: str,
    *,
    kind_module: str = "",
    existing: dict[str, Any] | None = None,
    text: str | None = None,
) -> dict[str, Any]:
    """One ``record_function_rows`` row for a skeleton file (see ``_write_skeleton_metadata``)."""
    from rebrew.metadata.bindings import derive_c_symbol
    from rebrew.metadata.functions import identity_file

    name = sanitize_name(func_name)
    from rebrew.c_syntax.parser import function_signatures

    source_text = text
    if source_text is None and filepath.is_file():
        source_text = read_source_text(filepath)[0]
    prototype = function_signatures(source_text).get(name, "") if source_text is not None else ""
    fields: dict[str, Any] = {}
    if size and not (existing is not None and "size" in existing):
        fields["size"] = size
    return {
        "module": module_val,
        "va": va_int,
        "identity": {
            "file": identity_file(filepath, cfg.metadata_dir),
            "kind": kind_for_module(
                kind_module or module_val,
                "RELOC",
                set(getattr(cfg, "library_modules", None) or ()),
            ),
            "name": name,
            "symbol": derive_c_symbol(name, prototype),
        },
        "fields": fields,
    }


def _write_skeleton_metadata(
    cfg: ProjectConfig,
    filepath: Path,
    va_int: int,
    size: int,
    module_val: str,
    func_name: str,
    *,
    kind_module: str = "",
    overwrite_name: bool = False,
) -> None:
    """Record identity and fill SIZE when the store lacks it.

    The row key is ``module_val`` (the address module). ``kind_module``
    selects FUNCTION or LIBRARY: a library module under the game module is
    LIBRARY. Never overwrites an existing SIZE and never writes STATUS.
    An existing row keeps its name unless *overwrite_name* (an explicit
    ``--name``), which otherwise would disagree with the rewritten symbol.
    """
    from rebrew.metadata.functions import get_entry, record_function_rows

    row = _skeleton_metadata_row(
        cfg,
        filepath,
        va_int,
        size,
        module_val,
        func_name,
        kind_module=kind_module,
        existing=get_entry(cfg.metadata_dir, va_int, module_val),
    )
    record_function_rows(
        cfg.metadata_dir, [row], overwrite_name=overwrite_name, updated_by="skeleton"
    )


def _write_skeleton_metadata_batch(cfg: ProjectConfig, rows: list[dict[str, Any]]) -> None:
    """``_write_skeleton_metadata`` for a whole batch: one store rewrite, not one per file."""
    if not rows:
        return
    from rebrew.metadata.document import nfc_module
    from rebrew.metadata.functions import load_metadata, record_function_rows

    entries = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    for row in rows:
        existing = entries.get((nfc_module(str(row["module"])), int(row["va"])))
        if existing is not None and "size" in existing:
            row["fields"] = {k: v for k, v in row["fields"].items() if k != "size"}
            if not row["fields"]:
                row["fields"] = {}
    record_function_rows(cfg.metadata_dir, rows, updated_by="skeleton")


def _run_append_mode(
    cfg: ProjectConfig,
    va_int: int,
    size: int,
    ghidra_name: str,
    module_val: str,
    append: str,
    name: str | None,
    force: bool,
    decomp: bool,
    decomp_backend: str,
    xrefs: bool,
    endpoint: str,
    json_output: bool,
    dry_run: bool = False,
    decomp_body: bool = False,
) -> None:
    """Append a new definition, or replace its existing identity with --force."""
    root = cfg.root
    src_dir = cfg.reversed_dir
    append_path = Path(append)
    if not append_path.is_absolute():
        append_path = src_dir / append_path
    if not append_path.exists():
        error_exit(f"--append target does not exist: {append_path}", json_mode=json_output)

    try:
        existing_in_file = read_source_bindings(
            append_path,
            target_name=target_module(cfg),
            metadata_dir=cfg.metadata_dir,
            project_root=getattr(cfg, "root", None),
        )
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)
    existing = next((entry for entry in existing_in_file if entry.va == va_int), None)

    def _emit_already_present(sym_name: str) -> None:
        # A crash between the source write and the metadata write left the
        # definition present but unrecorded; heal that half here so a retry
        # converges to the state one successful run would leave. The heal
        # is record_function_rows itself: it fills only missing identity/
        # size and never overwrites an existing row. Under the project lock
        # so it cannot race the metadata write of a concurrent run, and
        # only when the caller is not previewing (dry-run writes nothing).
        if existing is not None and not dry_run:
            with _project_source_lock(cfg):
                _write_skeleton_metadata(
                    cfg,
                    append_path,
                    va_int,
                    size,
                    module_val,
                    sym_name,
                    overwrite_name=bool(name),
                )
        rel_path_val = rel_display_path(append_path, root)
        console.print(
            f"[bold]PRESENT[/] in {untrusted_ident(rel_path_val)} "
            f"(VA 0x{va_int:08x}); nothing was written"
        )
        if json_output:
            json_print(
                {
                    "action": "already_present",
                    "dry_run": False,
                    "file": str(rel_path_val),
                    "va": f"0x{va_int:08x}",
                    "size": size,
                    "symbol": "_" + sanitize_name(sym_name),
                }
            )

    if existing is not None and not force:
        # A retry of an append that already landed (response lost, job
        # restarted) must converge, not fail: if the definition the caller
        # would append is already present byte-for-byte, report success
        # without writing.  A hand-edited definition differs from the
        # generated block, so the refusal below still guards it.
        if not (name and sanitize_name(name) != existing.name):
            _retry_block = generate_skeleton(
                cfg,
                va_int,
                ghidra_name,
                module_val,
                existing.name,
                decomp_code=None,
                decomp_backend="",
                decomp_body=False,
                todo_text=None,
            )
            _retry_text, _retry_encoding = read_source_text(append_path)
            if source_newline(_retry_text) == "\r\n":
                _retry_block = _ANY_NEWLINE_RE.sub("\r\n", _retry_block)
            if _retry_block.strip() and _retry_block.strip() in _retry_text:
                _emit_already_present(existing.name)
                return
        error_exit(
            f"VA 0x{va_int:08x} already in {append_path.name}; re-run with --force to replace its definition (nothing was written)",
            json_mode=json_output,
        )
    if existing is not None and name and sanitize_name(name) != existing.name:
        error_exit(
            "Use rebrew source rename to change an existing definition's name",
            json_mode=json_output,
        )
    generated_name = existing.name if existing is not None else name or ghidra_name

    decomp_code_val, decomp_backend_name, xref_context_val = _fetch_extras(
        cfg,
        va_int,
        decomp,
        decomp_backend,
        xrefs,
        endpoint,
    )

    block = generate_skeleton(
        cfg,
        va_int,
        ghidra_name,
        module_val,
        generated_name,
        xref_context=xref_context_val,
        decomp_code=decomp_code_val,
        decomp_backend=decomp_backend_name,
        decomp_body=decomp_body,
        todo_text=None,
    )

    # Read with the tolerant reader and write back in the file's own encoding
    # so legacy-encoded sources (cp1252/shift_jis) survive the append.
    existing_text, encoding = read_source_text(append_path)
    # The block is built LF-only; a CRLF source must get the block in its own
    # ending or the appended half of the file is mixed.
    eol = source_newline(existing_text)
    if eol == "\r\n":
        # An embedded decompilation body may already carry CRLF; normalise
        # every terminator instead of appending, so it gains no second \r.
        block = _ANY_NEWLINE_RE.sub(eol, block)
    # A forced retry must not create another definition of the same symbol.
    if block.strip() and block.strip() in existing_text:
        _emit_already_present(generated_name)
        return
    if existing_text.endswith(eol * 2):
        separator = ""
    elif existing_text.endswith(eol):
        separator = eol
    else:
        separator = eol * 2
    replacement = existing_text + separator + block
    if existing is not None:
        from rebrew.source.split import source_layout, span_extent

        raw, spans = source_layout(existing_text)
        selected = [
            span for span in spans if span.kind == "function" and span.name == existing.name
        ]
        if len(selected) != 1 or selected[0].inside_pp:
            error_exit(
                "Cannot replace an ambiguous or conditional definition with --append; nothing was written",
                json_mode=json_output,
            )
        start, end = span_extent(raw, selected[0], spans)
        replacement = (
            raw[:start] + block.encode("utf-8", errors="surrogateescape") + raw[end:]
        ).decode("utf-8", errors="surrogateescape")
    overwrite_backup: Path | None = None
    operation = "replace" if existing is not None else "append"
    completed_action = "replaced" if existing is not None else "appended"
    if dry_run:
        console.print(
            f"Dry run: would {operation} {'the function in' if existing is not None else 'to'} {untrusted_ident(rel_display_path(append_path, root))}"
        )
    else:
        with _project_source_lock(cfg):
            # The replacement was built from an unlocked read; refuse if another
            # writer landed between that read and this publish.
            try:
                current_text, _current_encoding = read_source_text(append_path)
            except OSError as exc:
                error_exit(str(exc), json_mode=json_output)
            if current_text != existing_text:
                error_exit(
                    "append target changed; review a new skeleton preview (nothing was written)",
                    json_mode=json_output,
                )
            if existing is not None:
                try:
                    overwrite_backup = _preserve_overwrite(cfg, append_path)
                except OSError as exc:
                    error_exit(
                        f"Could not preserve the existing source; nothing was written: {exc}",
                        json_mode=json_output,
                    )
                if overwrite_backup is None:
                    error_exit(
                        "Could not preserve the existing source; nothing was written",
                        json_mode=json_output,
                    )
            atomic_write_text(append_path, replacement, encoding=encoding)
            _write_skeleton_metadata(
                cfg,
                append_path,
                va_int,
                size,
                module_val,
                generated_name,
                overwrite_name=bool(name),
            )

    rel_path_val = rel_display_path(append_path, root)
    symbol_val = "_" + sanitize_name(generated_name)
    if not dry_run:
        done = "Appended to" if completed_action == "appended" else "Replaced the definition in"
        console.print(f"[bold]{done}:[/bold] {untrusted_ident(rel_path_val)}")
    if overwrite_backup is not None:
        console.print(
            f"  [dim]replaced source kept at: {untrusted_ident(str(overwrite_backup))}[/dim]"
        )
    console.print(f"  VA:     0x{va_int:08x}")
    console.print(f"  Size:   {byte_size(size)}")
    console.print(f"  Symbol: {untrusted_ident(symbol_val)}")
    console.print()
    console.print("Test all functions in this file:")
    console.print(f"  [dim]rebrew test {untrusted_ident(rel_path_val)}[/]")
    if json_output:
        json_print(
            {
                "action": f"would_{operation}" if dry_run else completed_action,
                "replaced_backup": str(overwrite_backup) if overwrite_backup else None,
                "dry_run": dry_run,
                "file": str(rel_path_val),
                "va": f"0x{va_int:08x}",
                "size": size,
                "symbol": symbol_val,
                "test_command": f"rebrew test {rel_path_val}",
            }
        )


def _run_single_va_mode(
    cfg: ProjectConfig,
    va_int: int,
    size: int,
    ghidra_name: str,
    module_val: str,
    name: str | None,
    output: str | None,
    decomp: bool,
    decomp_backend: str,
    xrefs: bool,
    endpoint: str,
    json_output: bool,
    dry_run: bool = False,
    decomp_body: bool = False,
    force: bool = False,
) -> None:
    """Create a new single-function .c skeleton file."""
    root = cfg.root
    src_dir = cfg.reversed_dir
    filename_val = make_filename(ghidra_name, name, cfg=cfg)
    filepath_val = Path(output) if output else src_dir / filename_val
    rel_path_val = rel_display_path(filepath_val, root)

    decomp_code_val, decomp_backend_name, xref_context_val = _fetch_extras(
        cfg,
        va_int,
        decomp,
        decomp_backend,
        xrefs,
        endpoint,
    )
    if decomp and decomp_code_val:
        console.print(f"  [dim]Decompiler:[/] {decomp_backend_name}")
    elif decomp:
        console.print("  [dim]Decompiler:[/] no output (backend unavailable or failed)")

    content_val = generate_skeleton(
        cfg,
        va_int,
        ghidra_name,
        module_val,
        name,
        xref_context=xref_context_val,
        decomp_code=decomp_code_val,
        decomp_backend=decomp_backend_name,
        decomp_body=decomp_body,
    )

    # Batch mode already refuses an existing path without --force; single-VA
    # must match: otherwise a re-run (or a name collision with an uncovered
    # VA) silently overwrites a hand-edited skeleton.  A byte-equal file is
    # the same operation already applied (crash after the write, retried
    # job): converge like append mode's already_present instead of exit 2,
    # so automation retrying skeleton creation succeeds on the second run.
    # Non-dry-run holds the project lock across the re-check and write so a
    # concurrent skeleton/rename cannot pass the exists check and replace us.
    def _refuse_or_present_existing() -> bool:
        """True when the caller should return (present or refused); False to create."""
        if not filepath_val.exists() or force:
            return False
        existing_text = ""
        if filepath_val.is_file():
            try:
                existing_text, _encoding = read_source_text(filepath_val)
            except (OSError, UnicodeDecodeError) as exc:
                # An unreadable existing file is not a mismatch: refusing
                # with the plain "already exists --force" wording would send
                # the operator to overwrite a file whose bytes were never
                # inspected. Name the read failure instead.
                error_exit(
                    f"{rel_path_val} already exists but could not be read ({exc}); "
                    "fix the read failure or re-run with --force to overwrite",
                    json_mode=json_output,
                )
                return True
        if existing_text == content_val:
            # A crash between the file write and the metadata write left the
            # exact bytes present but unrecorded; heal that half here (the
            # caller already holds the project lock on the non-dry-run path)
            # so a retry converges instead of reporting success over a
            # missing row. record_function_rows fills only missing fields.
            if not dry_run:
                _write_skeleton_metadata(
                    cfg,
                    filepath_val,
                    va_int,
                    size,
                    module_val,
                    name if name else ghidra_name,
                    overwrite_name=bool(name),
                )
            symbol_present = "_" + sanitize_name(name if name else ghidra_name)
            console.print(
                f"[bold]PRESENT[/] {untrusted_ident(rel_path_val)} "
                f"(already exists); nothing was written"
            )
            if json_output:
                json_print(
                    {
                        "action": "already_present",
                        "dry_run": dry_run,
                        "file": str(rel_path_val),
                        "va": f"0x{va_int:08x}",
                        "size": size,
                        "size_warning": _stale_size_note(cfg, va_int, size),
                        "symbol": symbol_present,
                        "test_command": generate_test_command(
                            str(rel_path_val), symbol_present, va_int, size
                        ),
                        "diff_command": generate_diff_command(str(rel_path_val)),
                        "replaced_backup": None,
                    }
                )
            return True
        if dry_run:
            console.print(f"Dry run: would skip {untrusted_ident(rel_path_val)} (already exists)")
            return True
        error_exit(
            f"{rel_path_val} already exists; re-run with --force to overwrite "
            "(nothing was written)",
            json_mode=json_output,
        )
        return True

    overwrite_backup: Path | None = None
    if dry_run:
        if _refuse_or_present_existing():
            return
        console.print(f"Dry run: would create {untrusted_ident(rel_path_val)}")
    else:
        with _project_source_lock(cfg):
            if _refuse_or_present_existing():
                return
            try:
                overwrite_backup = _preserve_overwrite(cfg, filepath_val)
            except OSError as exc:
                error_exit(
                    f"Could not preserve the existing source; nothing was written: {exc}",
                    json_mode=json_output,
                )
            atomic_write_text(filepath_val, content_val, encoding="utf-8")
            _write_skeleton_metadata(
                cfg,
                filepath_val,
                va_int,
                size,
                module_val,
                name if name else ghidra_name,
                overwrite_name=bool(name),
            )

    symbol_val = "_" + sanitize_name(name if name else ghidra_name)
    test_cmd = generate_test_command(str(rel_path_val), symbol_val, va_int, size)
    diff_cmd = generate_diff_command(str(rel_path_val))

    if json_output:
        json_print(
            {
                "action": "would_create" if dry_run else "created",
                "dry_run": dry_run,
                "file": str(rel_path_val),
                "va": f"0x{va_int:08x}",
                "size": size,
                "size_warning": _stale_size_note(cfg, va_int, size),
                "symbol": symbol_val,
                "test_command": test_cmd,
                "diff_command": diff_cmd,
                "replaced_backup": str(overwrite_backup) if overwrite_backup else None,
            }
        )
    else:
        size_warning = _stale_size_note(cfg, va_int, size)
        if not dry_run:
            console.print(f"[bold]Created:[/bold] {untrusted_ident(rel_path_val)}")
            if overwrite_backup is not None:
                console.print(
                    f"  [dim]replaced source kept at: "
                    f"{untrusted_ident(str(overwrite_backup))}[/dim]"
                )
        console.print(f"  VA:     0x{va_int:08x}")
        console.print(f"  Size:   {byte_size(size)}")
        if size_warning:
            console.print(f"  [yellow]warning:[/yellow] {size_warning}")
        console.print(f"  Symbol: {untrusted_ident(symbol_val)}")
        console.print()
        console.print("[bold]Test command:[/]")
        console.print(f"  [dim]{untrusted_ident(test_cmd)}[/]")
        console.print()
        console.print("[bold]Diff command:[/]")
        console.print(f"  [dim]{untrusted_ident(diff_cmd)}[/]")
        console.print()
        console.print("[bold]Next steps:[/]")
        console.print(f"  1. Get Ghidra decompilation for 0x{va_int:08x}")
        console.print("  2. Replace the TODO placeholder with actual C89 code")
        console.print(
            "  3. Ensure C89 compliance: vars at block top, no // comments in body, no for(int ...)"
        )
        console.print("  4. Run the test command above to check match")
        console.print("  5. Run 'rebrew test' which auto-promotes STATUS based on result")
        console.print("  6. If NEAR_MATCHING, add BLOCKER metadata explaining the difference")


@app.callback(invoke_without_command=True)
def main(
    va: str | None = typer.Argument(
        None, help="Function VA in hex (e.g. 0x10003da0). Excludes --batch."
    ),
    name: str | None = typer.Option(None, "--name", help="Custom function name. Excludes --batch."),
    output: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output file path. Excludes --batch.",
        metavar="<path>",
    ),
    batch: int | None = typer.Option(
        None,
        "--batch",
        min=0,
        help=(
            "Generate N skeletons (smallest first; 0 generates none). "
            "Excludes a function VA, --name, --output, and --append."
        ),
    ),
    skip_fragments: bool = typer.Option(
        False,
        "--skip-fragments",
        help="(batch) Skip entries without a common function-start byte on x86-32",
    ),
    min_size: int = typer.Option(10, "--min-size", help="Minimum function size", min=0),
    max_size: int | None = typer.Option(
        None, "--max-size", help="Maximum function size (default: no bound)", min=0
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite existing files"),
    append: str | None = typer.Option(
        None,
        "--append",
        help="Append function to an existing .c file (multi-function file). Excludes --batch.",
        metavar="<path>",
    ),
    decomp: bool = typer.Option(False, "--decomp", help="Embed decompilation in skeleton"),
    decomp_body: bool = typer.Option(
        False,
        "--decomp-body",
        help="With --decomp: embed the complete validated C implementation",
    ),
    decomp_backend: str = typer.Option(
        "auto",
        "--decompiler",
        help=f"Decompiler backend: {BACKEND_HELP_CHOICES}",
        autocompletion=complete_backends,
    ),
    xrefs: bool = typer.Option(
        False,
        "--xrefs",
        help="Fetch cross-references from Ghidra and embed in skeleton",
    ),
    endpoint: str = typer.Option(
        DEFAULT_MCP_ENDPOINT,
        "--endpoint",
        help="ReVa MCP endpoint URL",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Generate .c skeleton files for uncovered target binary functions."""
    if option_default(batch, None) is not None:
        clashes: list[str] = []
        if isinstance(va, str):
            clashes.append("a function VA")
        for raw, flag in (
            (name, "--name"),
            (output, "--output"),
            (append, "--append"),
        ):
            if isinstance(option_default(raw, None), str):
                clashes.append(flag)
        if clashes:
            error_exit(
                "--batch cannot be combined with " + ", ".join(clashes),
                json_mode=option_default(json_output, False),
                code=EXIT_ERROR,
                kind="usage",
            )
    # --decomp-body is meaningless without --decomp: the body option only
    # changes how the decompiled C is embedded, and without a decompiler
    # pass the user gets a silent no-op stub.  Fail loudly instead of
    # pretending the option applied.
    if decomp_body and not decomp:
        # Flag-combination usage error: exit 2, not "needs code work" (1).
        error_exit(
            "--decomp-body requires --decomp (it selects how the decompiled "
            "C is written into the skeleton)",
            json_mode=json_output,
            code=EXIT_ERROR,
            kind="usage",
        )
    try:
        endpoint = validate_http_url(endpoint, "--endpoint")
    except ConfigError as exc:
        error_exit(str(exc), json_mode=json_output)
    va_str = va
    cfg = require_config(target=target, json_mode=json_output)
    src_dir = cfg.reversed_dir

    ghidra_json = inventory_path_for(src_dir, cfg)
    try:
        ghidra_funcs = load_function_structure(ghidra_json)
    except ValueError as exc:
        # Corrupt cache: exit with a clear error rather than a raw traceback.
        # (An empty/missing cache is handled by load_function_structure and
        # falls through to the function-list path below.)
        error_exit(f"Corrupt {FUNCTION_STRUCTURE_JSON}: {exc}", json_mode=json_output)
    existing_vas = load_existing_vas(src_dir, cfg=cfg)

    # --batch mode
    if batch is not None:
        _run_batch_mode(
            cfg,
            ghidra_funcs,
            existing_vas,
            batch,
            min_size,
            max_size,
            force,
            decomp,
            decomp_backend,
            xrefs,
            endpoint,
            json_output,
            dry_run=dry_run,
            decomp_body=decomp_body,
            skip_fragments=skip_fragments,
        )
        return

    # Single VA or append: both require a VA argument
    if not va_str:
        error_exit(
            "Specify a function VA (for example, rebrew skeleton 0x10003da0) or use --batch N.",
            json_mode=json_output,
            kind="usage",
        )

    va_int = parse_va(va_str, json_mode=json_output)

    # Reverse scan preserves last-wins semantics without allocating a full dict.
    ghidra_entry = next((func for func in reversed(ghidra_funcs) if func.va == va_int), None)

    size: int
    ghidra_name: str
    if ghidra_entry is not None:
        size = ghidra_entry.size
        ghidra_name = ghidra_entry.name if ghidra_entry.name else f"FUN_{va_int:08x}"
    else:
        # Fall back to the discovery inventory: many real functions
        # (e.g. recently added CRT ones) exist only there, not in the Ghidra
        # cache.  Look up one VA with the same filters as the full registry
        # instead of rebuilding it.
        from rebrew.catalog import lookup_registry_entry

        try:
            reg_entry = lookup_registry_entry(
                cfg,
                va_int,
                bin_path=getattr(cfg, "target_binary", None),
            )
        except OSError, ValueError, KeyError:
            reg_entry = None  # no usable inventory — fall through to not-found
        if reg_entry and reg_entry["canonical_size"] > 0:
            size = reg_entry["canonical_size"]
            ghidra_name = reg_entry.get("list_name") or f"FUN_{va_int:08x}"
        else:
            error_exit(
                f"VA 0x{va_int:08x} not found in {FUNCTION_STRUCTURE_JSON}",
                json_mode=json_output,
            )

    # Already covered by an existing source: refuse unless --force/--append
    if va_int in existing_vas and not force and not append:
        covered_by = existing_vas[va_int]
        # A crash between the skeleton file write and its metadata write
        # leaves the VA covered (the source scans by anchor) but unrecorded:
        # this gate would report success over the missing row forever, and
        # --force is the only escape. Heal the missing row on this retry
        # instead: _write_skeleton_metadata fills only missing identity/
        # size, so a fully recorded VA is left untouched. The covered file
        # may be a hand-written definition rather than an unedited
        # skeleton, so derive its name from the scanned binding and only
        # heal when the row is absent — never rewrite an existing row's
        # identity here.
        from rebrew.metadata.functions import get_entry

        if not get_entry(cfg.metadata_dir, va_int, cfg.module):
            covered_path = src_dir / covered_by
            try:
                bindings = read_source_bindings(
                    covered_path,
                    target_name=target_module(cfg),
                    metadata_dir=cfg.metadata_dir,
                    project_root=getattr(cfg, "root", None),
                )
            except OSError, ValueError:
                bindings = []
            covered = next((entry for entry in bindings if entry.va == va_int), None)
            if covered is not None and not dry_run:
                with _project_source_lock(cfg):
                    _write_skeleton_metadata(
                        cfg,
                        covered_path,
                        va_int,
                        size,
                        cfg.module,
                        covered.name,
                    )
        if json_output:
            json_print(
                {
                    "action": "none",
                    "va": f"0x{va_int:08x}",
                    "covered_by": covered_by,
                    "message": "Already covered by an existing source file; use --force to overwrite.",
                }
            )
        else:
            console.print(f"Already covered by: {untrusted_ident(covered_by)}")
            console.print("Use --force to overwrite.")
        raise typer.Exit(code=EXIT_OK)

    module_val = cfg.module

    if append:
        _run_append_mode(
            cfg,
            va_int,
            size,
            ghidra_name,
            module_val,
            append,
            name,
            force,
            decomp,
            decomp_backend,
            xrefs,
            endpoint,
            json_output,
            dry_run=dry_run,
            decomp_body=decomp_body,
        )
        return

    _run_single_va_mode(
        cfg,
        va_int,
        size,
        ghidra_name,
        module_val,
        name,
        output,
        decomp,
        decomp_backend,
        xrefs,
        endpoint,
        json_output,
        dry_run=dry_run,
        decomp_body=decomp_body,
        force=force,
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
