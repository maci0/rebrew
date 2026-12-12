"""ReVa MCP command builder for Ghidra integration.

Builds Ghidra function-creation and bookmark commands and reads data labels
through MCP. BinSync owns field exchange.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING
lazy import contextlib
lazy import unicodedata
lazy from typing import Any

if TYPE_CHECKING:
    from rebrew.catalog import RegistryEntry

from rebrew.status_style import DISPLAY_STATUSES
lazy from rebrew.cli import json_print
lazy from rebrew.config import ProjectConfig
lazy from rebrew.ghidra.client import (
    MAX_MCP_ITEMS,
    MAX_MCP_PAGES,
    MCP_REQUEST_TIMEOUT_S,
    McpError,
    McpHttpClient,
    end_mcp_session,
    fetch_mcp_tool_raw,
    init_mcp_session,
)
lazy from rebrew.utils import (
    atomic_write_text,
    available_cpus,
    c_comment_safe,
    clamped_nonneg_int,
    console,
    context_thread_pool,
    strip_generated_timestamp,
    try_parse_int,
)

# Matches non-identifier characters to remove from symbol names.
_NORMALIZE_NAME_RE = re.compile(r"[^A-Za-z0-9_]")

#: A sanitized name with at least one real identifier character; bare
#: underscores fall back to the address-derived name (``_normalize_name``).
_KEPT_IDENT_RE = re.compile(r"[A-Za-z0-9]")

#: A C type specifier the generated header may declare: a keyword or
#: multi-word type name (``unsigned char``, ``struct my_type``), then
#: ``const``/``volatile`` and pointer stars, each optionally qualified.
#: Ghidra's ``dataType`` comes from the analysed program, so anything else is
#: dropped, not compiled. One star per repetition (``\*+`` inside the group
#: split a run of stars every way).
_C_TYPE_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*+(?:\s++[A-Za-z_][A-Za-z0-9_]*+)*+"
    r"(?:\s*+\*(?:\s++(?:const|volatile))*+)*+"
)

#: An array dimension: a decimal or ``0x`` integer, nothing else.
_C_DIM_RE = re.compile(r"0[xX][0-9a-fA-F]++|[0-9]++")

#: Ghidra ``undefined``/``undefinedN`` raw-bytes type names.
_UNDEFINED_RE = re.compile(r"undefined(\d++)?")

#: Statuses that get a bookmark: the user-visible classifications the report,
#: dashboard and terminal paint. Not machine verdicts (COMPILE_ERROR,
#: SIZE_MISMATCH, ...) or parked SKIP; PROVEN is included so it overwrites a
#: prior STUB bookmark.
_BOOKMARK_STATUSES = frozenset(DISPLAY_STATUSES)

#: One fixed bookmark category; the status is in the comment. ``setBookmark``
#: replaces a same address/type/category bookmark, so a rerun after STUB →
#: EXACT updates it instead of adding a stale second one.
_BOOKMARK_CATEGORY = "rebrew"

#: Concurrent ``get-data`` fetches for :func:`pull_data`. Each data symbol used
#: to wait on the previous RPC; a small pool collapses round-trips against a
#: local ReVa without flooding it the way an unbounded map would.
_GET_DATA_WORKERS = 8


def _bookmark_cmd(program_path: str, va_hex: str, comment: str) -> dict[str, Any]:
    """Build a ``set-bookmark`` MCP command (always of Ghidra type ``Note``)."""
    return {
        "tool": "set-bookmark",
        "args": {
            "programPath": program_path,
            "addressOrSymbol": va_hex,
            "type": "Note",
            "category": _BOOKMARK_CATEGORY,
            "comment": comment,
        },
    }


def build_bookmark_commands(
    entries: list[dict[str, Any]], program_path: str
) -> list[dict[str, Any]]:
    """``set-bookmark`` ops for annotated functions with a match status.

    The MCP structural-op counterpart to the BinSync field sync: bookmarks
    are not expressible in the state dir, so they stay on MCP.
    """
    out: list[dict[str, Any]] = []
    for e in entries:
        if e.get("is_data", False):
            continue
        va = e.get("va")
        status = str(e.get("status", ""))
        # Address zero is valid on 16-bit targets.
        if va is None or status not in _BOOKMARK_STATUSES:
            continue
        out.append(_bookmark_cmd(program_path, f"0x{va:08X}", status))
    return out


def resolve_program_path(cfg: ProjectConfig) -> str:
    """Return the Ghidra program path from config or derive from binary name."""
    configured = getattr(cfg, "ghidra_program_path", "")
    if configured:
        return configured
    return f"/{cfg.target_binary.name}"


def validate_program_path(
    client: McpHttpClient,
    endpoint: str,
    program_path: str,
    session_id: str,
) -> str:
    """Best-effort validation of derived programPath against current Ghidra project."""
    try:
        result = fetch_mcp_tool_raw(
            client,
            endpoint,
            "get-current-program",
            {},
            request_id=1,
            session_id=session_id,
        )
    except OSError, ValueError, KeyError, TypeError, RuntimeError:
        return program_path

    if not isinstance(result, dict):
        return program_path

    ghidra_path = result.get("programPath")
    if not isinstance(ghidra_path, str) or not ghidra_path:
        return program_path

    if ghidra_path != program_path:
        console.print(
            f"[yellow]warning:[/yellow] Ghidra has '{ghidra_path}' open, but rebrew derived '{program_path}'. "
            f'Add ghidra_program_path = "{ghidra_path}" to [targets.X] in '
            "rebrew-project.toml to fix."
        )
    return ghidra_path


def build_new_function_commands(
    registry: dict[int, RegistryEntry],
    program_path: str,
    iat_thunks: set[int] | None = None,
) -> list[dict[str, Any]]:
    """Generate create-function commands for every sized inventory function but IAT thunks.

    The registry does not know which of them Ghidra already has; Ghidra answers
    "already exists" for those, which the apply step counts as done.
    """
    commands: list[dict[str, Any]] = []
    thunk_set = iat_thunks or set()

    for va, entry in sorted(registry.items()):
        if va in thunk_set:
            continue
        if "list" in entry.get("detected_by", []):
            canonical = entry.get("canonical_size", 0)
            if canonical <= 0:
                continue
            va_hex = f"0x{va:08X}"
            commands.append(
                {
                    "tool": "create-function",
                    "args": {
                        "programPath": program_path,
                        "address": va_hex,
                    },
                }
            )

    return commands


def pull_data(
    cfg: ProjectConfig,
    endpoint: str,
    program_path: str,
    dry_run: bool,
    *,
    json_output: bool = False,
) -> None:
    """Pull data labels from Ghidra and generate rebrew_globals.h.

    Fetches all non-function symbols from Ghidra via ReVa MCP (get-symbols),
    then queries data type info for each (get-data), and writes a header file
    with extern declarations.
    """
    import httpx  # Defer to save ~46 ms on non-Ghidra startup.

    out_file = cfg.reversed_dir / "rebrew_globals.h"

    def _report(count: int = 0, *, written: bool = False, error: str | None = None) -> None:
        if json_output:
            payload: dict[str, Any] = {
                "output": str(out_file),
                "globals": count,
                "written": written,
                "dry_run": dry_run,
            }
            if error is not None:
                payload["error"] = error
            json_print(payload)

    def _canonical_section_name(section_name: str) -> str:
        name = section_name.lower()
        if ".data" in name:
            return ".data"
        if ".rdata" in name or "__const" in name:
            return ".rdata"
        if ".bss" in name or "zerofill" in name:
            return ".bss"
        return section_name

    # Keyed by the list object (kept alive by the entry), never id(): a freed
    # list's id is reused and would serve the old index. Bounded FIFO: each
    # entry pins its sections list, so an unbounded map retains one list per
    # binary ever queried in this process.
    _section_index_cache: dict[
        int, tuple[list[Any], tuple[list[int], list[tuple[int, int, str]]]]
    ] = {}
    _SECTION_INDEX_CACHE_MAX = 4

    def _find_section(va: int, sections: list[Any]) -> str:
        from bisect import bisect_right

        key = id(sections)
        cached_entry = _section_index_cache.get(key)
        if cached_entry is not None and cached_entry[0] is sections:
            cached = cached_entry[1]
        else:
            entries: list[tuple[int, int, str]] = []
            for section in sections:
                # clamped_nonneg_int for va too: ``try_parse_int(...) or 0``
                # keeps a negative va (truthy), so the span built below
                # starts before the image while size/raw_size clamped.
                sec_va = clamped_nonneg_int(getattr(section, "va", 0))
                sec_size = clamped_nonneg_int(getattr(section, "size", 0))
                sec_raw_size = clamped_nonneg_int(getattr(section, "raw_size", 0))
                span = max(sec_size, sec_raw_size)
                if span > 0:
                    entries.append(
                        (
                            sec_va,
                            sec_va + span,
                            _canonical_section_name(str(getattr(section, "name", ""))),
                        )
                    )
            entries.sort(key=lambda item: item[0])
            cached = ([item[0] for item in entries], entries)
            _section_index_cache[key] = (sections, cached)
            while len(_section_index_cache) > _SECTION_INDEX_CACHE_MAX:
                del _section_index_cache[next(iter(_section_index_cache))]
        starts, entries = cached
        idx = bisect_right(starts, va) - 1
        while idx >= 0:
            s_va, s_end, s_name = entries[idx]
            if s_va <= va < s_end:
                return s_name
            if idx == 0 or entries[idx - 1][1] <= va:
                break
            idx -= 1
        return ""

    def _normalize_name(raw_name: str, fallback_addr: str) -> str:
        if raw_name and not raw_name.isascii():
            # ASCII labels are already NFC; skip normalize per pulled symbol.
            raw_name = unicodedata.normalize("NFC", raw_name)
        fallback = f"g_{fallback_addr.lower().replace('0x', '')}"
        candidate = raw_name or fallback
        candidate = _NORMALIZE_NAME_RE.sub("_", candidate)
        # Each non-ASCII code point becomes ``_``, so ``α``, ``変数`` or an
        # emoji sanitize to underscores, not ``""``: the empty check misses
        # them and two such symbols would both declare ``_``.
        if not candidate or not _KEPT_IDENT_RE.search(candidate):
            candidate = fallback
        if candidate[0] in "0123456789":
            candidate = f"g_{candidate}"
        return candidate

    _GHIDRA_TYPE_MAP: dict[str, str] = {
        "string": "char",
        "terminatedcstring": "char",
        "dword": "unsigned int",
        "byte": "unsigned char",
        "uchar": "unsigned char",
        "ushort": "unsigned short",
        "word": "unsigned short",
        "wchar16": "unsigned short",
        "unicode": "unsigned short",
        "sbyte": "signed char",
        "short": "short",
        "uint": "unsigned int",
        "ulong": "unsigned long",
        "long": "long",
        "longlong": "long long",
        "ulonglong": "unsigned long long",
        "float": "float",
        "double": "double",
        "bool": "int",
    }

    def _normalize_ghidra_type(dtype: str) -> str:
        """Map Ghidra-specific type names to valid C89 types."""
        lower = dtype.strip().lower()
        return _GHIDRA_TYPE_MAP.get(lower, dtype.strip())

    def _build_extern_decl(data_type: str, symbol_name: str, length: int) -> tuple[str, str]:
        dtype = data_type.strip()
        lower = dtype.lower()

        if lower in {"pointer", "pointer32"}:
            return f"extern void* {symbol_name};", ""

        if dtype.endswith("*") and len(dtype) > 1:
            base = dtype[:-1].strip()
            base_lower = base.lower()
            if _UNDEFINED_RE.fullmatch(base_lower):
                return f"extern void* {symbol_name};", ""
            norm_base = _normalize_ghidra_type(base)
            if not _C_TYPE_RE.fullmatch(norm_base):
                return (
                    f"extern void* {symbol_name};",
                    f"unsupported Ghidra type: {base[:40]!r}",
                )
            return f"extern {norm_base}* {symbol_name};", ""

        undef_match = _UNDEFINED_RE.fullmatch(lower)
        if undef_match:
            arr_len = max(length, int(undef_match.group(1) or "0"))
            if arr_len > 0:
                return f"extern unsigned char {symbol_name}[{arr_len}];", ""
            return f"extern unsigned char {symbol_name}[];", "unknown size"

        lbracket = dtype.find("[")
        if lbracket > 0 and dtype.endswith("]") and len(dtype) - 1 > lbracket + 1:
            base = dtype[:lbracket].strip()
            dim = dtype[lbracket + 1 : -1].strip()
            # Map ``undefined``/``undefinedN`` to raw bytes as the scalar branch
            # does, or the header declares ``extern undefined g_blob[16];``.
            if _UNDEFINED_RE.fullmatch(base.lower()):
                base = "unsigned char"
            else:
                base = _normalize_ghidra_type(base)
            if not _C_DIM_RE.fullmatch(dim):
                return (
                    f"extern unsigned char {symbol_name}[];",
                    f"unsupported Ghidra array bound: {dim[:40]!r}",
                )
            if not _C_TYPE_RE.fullmatch(base):
                return (
                    f"extern unsigned char {symbol_name}[{dim}];",
                    f"unsupported Ghidra type: {base[:40]!r}",
                )
            return f"extern {base} {symbol_name}[{dim}];", ""

        if dtype:
            c_type = _normalize_ghidra_type(dtype)
            is_string_type = lower in {"string", "terminatedcstring"}
            if not _C_TYPE_RE.fullmatch(c_type):
                return (
                    f"extern unsigned char {symbol_name};",
                    f"unsupported Ghidra type: {dtype[:40]!r}",
                )
            if is_string_type and length > 0:
                return f"extern {c_type} {symbol_name}[{length}];", ""
            if is_string_type:
                return f"extern {c_type} {symbol_name}[];", ""
            return f"extern {c_type} {symbol_name};", ""

        if length > 0:
            return f"extern unsigned char {symbol_name}[{length}];", "unknown type"
        return f"extern unsigned char {symbol_name}[];", "unknown type/size"

    console.print("Pulling data labels from Ghidra...")

    sections: list[Any] = []
    try:
        from rebrew.formats.binary_loader import load_binary

        binary_info = load_binary(cfg.target_binary, getattr(cfg, "binary_format", "auto"))
        sections = list(binary_info.sections.values())
    except (ImportError, OSError, ValueError, AttributeError) as e:
        console.print(f"[yellow]warning:[/yellow] Could not load binary sections: {e}")

    with (
        httpx.Client(timeout=MCP_REQUEST_TIMEOUT_S, trust_env=False) as client,
        contextlib.ExitStack() as session_cleanup,
    ):
        try:
            session_id = init_mcp_session(client, endpoint)
            session_cleanup.callback(end_mcp_session, client, endpoint, session_id)
        except (httpx.HTTPError, McpError) as e:
            console.print(f"[yellow]warning:[/yellow] Could not connect to MCP endpoint: {e}")
            _report(error=f"Could not connect to MCP endpoint: {e}")
            return

        try:
            count_result = fetch_mcp_tool_raw(
                client,
                endpoint,
                "get-symbols-count",
                {
                    "programPath": program_path,
                    "filterDefaultNames": True,
                },
                1,
                session_id=session_id,
            )
        except httpx.HTTPError as e:
            console.print(f"[yellow]warning:[/yellow] Could not fetch symbols count: {e}")
            _report(error=f"Could not fetch symbols count: {e}")
            return

        total_count = 0
        if isinstance(count_result, dict):
            raw_count = count_result.get("count", 0)
            # type() rejects bool: isinstance(True, int) would page as if count were 1.
            if type(raw_count) is int:
                total_count = raw_count

        page_size = 200
        request_id = 2
        all_symbols: list[dict[str, Any]] = []
        start = 0

        for _ in range(MAX_MCP_PAGES):
            try:
                page = fetch_mcp_tool_raw(
                    client,
                    endpoint,
                    "get-symbols",
                    {
                        "programPath": program_path,
                        "startIndex": start,
                        "maxCount": page_size,
                        "filterDefaultNames": True,
                    },
                    request_id,
                    session_id=session_id,
                )
            except httpx.HTTPError as e:
                console.print(f"[yellow]warning:[/yellow] Could not fetch symbols page: {e}")
                _report(error=f"Could not fetch symbols page: {e}")
                return

            request_id += 1
            if not isinstance(page, list) or not page:
                break

            all_symbols.extend(sym for sym in page if isinstance(sym, dict))

            start += page_size
            # A failed count probe leaves total_count 0, disabling the check
            # below; the item cap then bounds the list (the page cap does not).
            if len(all_symbols) >= MAX_MCP_ITEMS:
                console.print(
                    f"[yellow]warning:[/yellow] Symbol pagination hit the "
                    f"{MAX_MCP_ITEMS}-symbol cap; continuing with a partial list"
                )
                break
            if total_count > 0 and start >= total_count:
                break
            if len(page) < page_size:
                break
        else:
            console.print(
                f"[yellow]warning:[/yellow] Symbol pagination hit {MAX_MCP_PAGES}-page "
                "cap; continuing with a partial list"
            )

        data_symbols = [s for s in all_symbols if not s.get("isFunction", False)]
        if not data_symbols:
            console.print("[yellow]No non-function data symbols found in Ghidra.[/yellow]")
            _report()
            return

        rows: list[dict[str, Any]] = []
        failed = 0
        name_owner: dict[str, int] = {}
        # Collect addressed symbols first, then fetch get-data concurrently.
        # Name folding and row assembly stay sequential so sanitised collisions
        # keep the same winner as the old one-RPC-at-a-time walk.
        pending: list[tuple[dict[str, Any], str]] = []
        for sym in data_symbols:
            sym_addr = str(sym.get("address", "")).strip()
            if sym_addr:
                pending.append((sym, sym_addr))

        def _fetch_data(
            item: tuple[int, tuple[dict[str, Any], str]],
        ) -> tuple[dict[str, Any], str, Any, Exception | None]:
            index, (sym, sym_addr) = item
            try:
                data_info = fetch_mcp_tool_raw(
                    client,
                    endpoint,
                    "get-data",
                    {
                        "programPath": program_path,
                        "addressOrSymbol": sym_addr,
                    },
                    request_id + index,
                    session_id=session_id,
                )
            except httpx.HTTPError as exc:
                return sym, sym_addr, None, exc
            return sym, sym_addr, data_info, None

        if pending:
            # Cap at the CPUs this process may run on (affinity-aware):
            # a pinned process must not spawn fetch threads past its cores.
            workers = min(_GET_DATA_WORKERS, len(pending), available_cpus())
            with context_thread_pool(workers) as pool:
                fetched = list(pool.map(_fetch_data, enumerate(pending)))
            request_id += len(pending)
        else:
            fetched = []

        for sym, sym_addr, data_info, fetch_error in fetched:
            if fetch_error is not None:
                failed += 1
                console.print(
                    f"[yellow]warning:[/yellow] get-data failed at {sym_addr}: {fetch_error}"
                )
                continue

            # Count and identify unrenderable symbols in the same tally as
            # HTTP failures so the report reflects missing declarations.
            if not isinstance(data_info, dict):
                failed += 1
                console.print(
                    f"[yellow]warning:[/yellow] get-data at {sym_addr} returned "
                    f"{type(data_info).__name__}, not a symbol: dropped"
                )
                continue

            address = str(data_info.get("address") or sym_addr)
            va = try_parse_int(address)
            if va is None:
                failed += 1
                console.print(
                    f"[yellow]warning:[/yellow] get-data at {sym_addr} reported "
                    f"unparseable address {address!r}: dropped"
                )
                continue

            symbol_name = _normalize_name(
                str(data_info.get("symbolName") or sym.get("name") or ""),
                address,
            )
            # Lossy sanitizing can merge symbols (``α_table`` and ``β_table``
            # both become ``_table``), and each name is declared once: fold the
            # address in until free. A repeat of the owning address is the
            # duplicate-VA case dropped below, so it keeps the name.
            while name_owner.get(symbol_name, va) != va:
                symbol_name = f"{symbol_name}_{va:x}"
            name_owner[symbol_name] = va

            length_raw = data_info.get("length", 0)
            parsed_length = try_parse_int(length_raw)
            length = max(parsed_length, 0) if parsed_length is not None else 0
            data_type = str(data_info.get("dataType") or "")
            decl, type_note = _build_extern_decl(data_type, symbol_name, length)
            section_name = _find_section(va, sections)

            note_parts = [f"0x{va:08X}", f"{length} bytes"]
            if type_note:
                note_parts.append(type_note)
            rows.append(
                {
                    "va": va,
                    "section": section_name,
                    "decl": decl,
                    "note": ", ".join(note_parts),
                }
            )

    if not rows:
        # Name the tally: losing every symbol would otherwise read as "Ghidra
        # has no data globals".
        console.print("[yellow]No data declarations generated from Ghidra symbols.[/yellow]")
        if failed:
            console.print(
                f"[yellow]warning:[/yellow] all {failed} symbol(s) failed to pull; "
                f"no data labels were written"
            )
        _report(error=f"All {failed} symbols failed to pull" if failed else None)
        return

    rows.sort(key=lambda x: int(x["va"]))

    seen_va: set[int] = set()
    deduped: list[dict[str, Any]] = []
    for row in rows:
        va = int(row["va"])
        if va in seen_va:
            continue
        seen_va.add(va)
        deduped.append(row)

    dup_count = len(rows) - len(deduped)
    if dup_count:
        console.print(f"  Deduplicated {dup_count} duplicate address(es)")
    rows = deduped

    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        sec = str(row.get("section") or "")
        grouped.setdefault(sec, []).append(row)

    from rebrew.metadata.document import stamp_now

    generated = stamp_now(None, timespec="seconds")

    header_lines = [
        "/* Auto-generated by rebrew sync pull-data. DO NOT EDIT.",
        " * Source: Ghidra via ReVa MCP",
        f" * Generated: {generated}",
        " */",
        "",
        "#ifndef REBREW_GLOBALS_H",
        "#define REBREW_GLOBALS_H",
        "",
    ]

    section_order = [".data", ".rdata", ".bss"]
    emitted_sections: set[str] = set()
    for section_name in section_order:
        items = grouped.get(section_name, [])
        if not items:
            continue
        header_lines.append(f"/* {c_comment_safe(section_name)} section globals */")
        header_lines.extend(
            f"{row['decl']} /* {c_comment_safe(str(row['note']))} */" for row in items
        )
        header_lines.append("")
        emitted_sections.add(section_name)

    for section_name in sorted(grouped):
        if section_name in emitted_sections:
            continue
        items = grouped[section_name]
        label = section_name or "(unknown)"
        header_lines.append(f"/* {c_comment_safe(label)} section globals */")
        header_lines.extend(
            f"{row['decl']} /* {c_comment_safe(str(row['note']))} */" for row in items
        )
        header_lines.append("")

    header_lines.append("#endif /* REBREW_GLOBALS_H */")
    header_lines.append("")
    header_text = "\n".join(header_lines)

    if dry_run:
        console.print(f"[yellow]Dry run: would write {out_file} with {len(rows)} globals[/yellow]")
        console.print(header_text)
        _report(len(rows))
        return

    # Skip the write when only the "Generated:" timestamp would change, to
    # avoid git churn and mtime-driven rebuilds on every sync pull-data.
    if out_file.exists():
        try:
            # newline="": keep CRLF bytes so the compare below sees them.
            existing = out_file.read_text(encoding="utf-8", newline="")
        except OSError, UnicodeDecodeError:
            existing = ""
        if existing and strip_generated_timestamp(existing) == strip_generated_timestamp(
            header_text
        ):
            console.print(
                f"[dim]{out_file.name} unchanged[/dim] ({len(rows)} data labels from Ghidra)"
            )
            _report(len(rows))
            return

    atomic_write_text(out_file, header_text, encoding="utf-8")
    if failed:
        # The header is what the data layout and the compiler read, so a
        # subset is a real loss, not a cosmetic one.
        console.print(
            f"[yellow]warning:[/yellow] {failed} symbol(s) failed to pull; "
            f"{out_file.name} holds {len(rows)} of {len(rows) + failed} data labels"
        )
    console.print(f"Pulled {len(rows)} data labels from Ghidra, wrote {out_file.name}")
    _report(len(rows), written=True)
