"""naming.py - Shared function analysis and naming utilities.

Provides function classification (difficulty estimation,
unmatchable detection), naming conventions (filename generation, sanitization),
and data loading helpers shared across multiple CLI tools.

Shared by ``rebrew.skeleton`` and ``rebrew.todo`` to avoid circular imports.
"""

import functools
import re
from itertools import pairwise
from typing import TYPE_CHECKING, Any
lazy import bisect
lazy import unicodedata
lazy from collections.abc import Iterable, Mapping, Sequence
lazy from pathlib import Path

lazy import capstone

if TYPE_CHECKING:
    from rebrew.catalog import FunctionEntry

lazy import os as _os

lazy from rebrew.binary.analysis import capstone_handle, is_x86_padding_bytes
lazy from rebrew.config import ProjectConfig, inventory_path_for, target_module
lazy from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.metadata.binding_history import retired_binding
lazy from rebrew.metadata.bindings import (
    iter_source_bindings,
    min_valid_va_for,
)
lazy from rebrew.metadata.bindings import (
    library_basename_key as library_basename_key,
)
lazy from rebrew.metadata.bindings import (
    library_bindings_for_file as library_bindings_for_file,
)
lazy from rebrew.metadata.bindings import (
    library_rows_by_basename as library_rows_by_basename,
)
lazy from rebrew.source.discovery import iter_library_headers, iter_sources, source_exts
lazy from rebrew.utils import (
    RESERVED_WINDOWS_STEMS,
    ascii_fold_preserve_case,
    fold_ident,
    library_module_keys,
    names_library,
    preset_module_key,
    rel_display_path,
    try_parse_int,
)
lazy from rebrew.utils import (
    clip_span as clip_span,
)
lazy from rebrew.utils import (
    posix_dir_prefix as _posix_dir_prefix,
)
lazy from rebrew.utils import (
    resolved_parent_str as _resolved_parent_str,
)
lazy from rebrew.utils import (
    resolved_path as _resolved_path,
)

# ---------------------------------------------------------------------------
# Unmatchable function detection
# ---------------------------------------------------------------------------

# x86 IAT thunk: FF 25 xx xx xx xx  (jmp [addr])
_IAT_JMP = bytes([0xFF, 0x25])

# Single-byte ret: C3 or CC (int3 padding)
_RET = 0xC3
_INT3 = 0xCC
_NOP = 0x90

# SEH prologue using fs segment: 64 A1 00 00 00 00 (mov eax, fs:[0])
_SEH_FS = bytes([0x64, 0xA1, 0x00, 0x00, 0x00, 0x00])

# Opcode prescreen for the disassembly scan in detect_unmatchable: every
# encoding of bt/bts (0F A3/AB register, 0F BA immediate), repne scasb
# (F2 AE) and rep movs* (F3 A4/A5) carries its opcode bytes contiguously
# (prefixes before, ModRM after), so absence anywhere in the scan proves
# the disassembly could not report those mnemonics. Presence still runs
# the full disassembly, keeping the immediate false-positive guard.
_UNMATCHABLE_OPCODE_RE = re.compile(rb"\x0f[\xba\xa3\xab]|\xf2\xae|\xf3[\xa4\xa5]")

# Pre-compiled regex for sanitize_name (used in loops by todo/skeleton).
_SANITIZE_NON_ALNUM_RE = re.compile(r"[^a-zA-Z0-9_]")
# One pass: any run of non-alphanumeric/underscore chars becomes one "_".
# Equivalent to invalid-chars -> "_" then collapsing "_" runs, in one scan.
_SANITIZE_NON_ALNUM_RUN_RE = re.compile(r"[^a-zA-Z0-9]+")


def _fold_preserving_case(value: str) -> str:
    """Sharp-s expansion plus NFKD ASCII fold, skipped entirely for ASCII.

    ASCII input contains no ``ß``/``ẞ`` and is already NFKD-stable, so the
    replaces and the normalize+encode round-trip are identity scans that
    only allocate. Non-ASCII takes the full path unchanged.
    """
    if value.isascii():
        return value
    value = unicodedata.normalize("NFC", value)
    return ascii_fold_preserve_case(value.replace("ß", "ss").replace("ẞ", "SS"))


def avoid_windows_reserved(name: str) -> str:
    """Append ``_`` when *name* is a Windows reserved device basename.

    Applied to generated *filenames* (:func:`make_filename`, binsync.importer);
    symbol names keep their binary fidelity for byte matching. Win32 reads
    only the part before the first dot (``nul.best.c`` is the null device),
    so the check is on that stem, matching :data:`RESERVED_WINDOWS_STEMS`.
    """
    stem, dot, rest = name.partition(".")
    if stem.upper() in RESERVED_WINDOWS_STEMS:
        return f"{stem}_{dot}{rest}" if dot else name + "_"
    return name


def detect_unmatchable(
    va: int,
    size: int,
    binary_info: BinaryInfo | None,
    iat_thunks: set[int] | None = None,
    ignored_symbols: set[str] | None = None,
    name: str = "",
    cs_arch: int | None = None,
    cs_mode: int | None = None,
) -> str | None:
    """Check if a function is unmatchable from C source.

    Returns a reason string if unmatchable, or None if it appears normal.
    The byte patterns are x86; for another *cs_arch* only the config lists apply.
    """
    if iat_thunks and va in iat_thunks:
        return "IAT thunk (config)"

    if ignored_symbols and name in ignored_symbols:
        return f"ignored symbol: {name}"

    # Byte-pattern detection (requires binary); every pattern below is x86.
    if binary_info is None:
        return None
    arch = cs_arch if cs_arch is not None else capstone.CS_ARCH_X86
    if arch != capstone.CS_ARCH_X86:
        return None

    raw = extract_bytes_at_va(binary_info, va, max(size, 8), padding_bytes=())
    if not raw:
        return None

    if size <= 2:
        if raw[0] == _RET:
            return "single-byte RET stub"
        if raw[0] == _INT3:
            return "INT3 padding"
        if raw[0] == _NOP:
            return "NOP padding"

    if size <= 8 and len(raw) >= 2 and raw[:2] == _IAT_JMP:
        return "IAT jmp [addr] thunk"

    if len(raw) >= 6 and raw[:6] == _SEH_FS:
        return "SEH handler (fs:[0] access)"

    # Via disassembly, to avoid false positives in immediates
    mode = cs_mode if cs_mode is not None else capstone.CS_MODE_32
    md = capstone_handle(arch, mode)
    # Scan only the function's OWN bytes: `raw` is padded to `max(size, 8)` so
    # a short prologue decodes, and scanning the padding let the FOLLOWING
    # function's first instruction (e.g. `bt`) mark ordinary C unmatchable.
    # ``size == 0`` (unknown extent) must not fall back to the padded buffer:
    # ``if size else raw`` re-opened the padding window and falsely flagged
    # the next function's ``bt``/``bts`` as this one's.
    scan = raw[:size] if size > 0 else b""
    if _UNMATCHABLE_OPCODE_RE.search(scan) is None:
        return None
    for insn in md.disasm(scan, va):
        mnem = insn.mnemonic
        if mnem in ("bt", "bts"):
            return "ASM-origin CRT (BT/BTS)"
        if mnem == "repne scasb":
            return "ASM-origin CRT (repne scasb)"
        if mnem in ("rep movsb", "rep movsw", "rep movsd"):
            return "ASM-origin CRT (rep movs)"

    return None


def ignored_symbols(cfg: ProjectConfig) -> set[str]:
    """Return the set of symbols to skip (ASM builtins, etc.).

    Reads from ``cfg.ignored_symbols`` (populated from ``rebrew-project.toml``).
    """
    syms = cfg.ignored_symbols
    return set(syms) if syms else set()


@functools.lru_cache(maxsize=8192)
def normalize_name(name: str) -> str:
    """Normalize a symbol name for cross-source matching.

    Strips import prefixes (``__imp_``), a cdecl leading underscore,
    a stdcall ``@N`` suffix, a fastcall ``@name@N`` spelling, and a
    vectorcall ``name@@N`` spelling.

    Used by ``rebrew.library.crt_match`` for symbol lookup. Memoized:
    library identification normalizes every binary and library symbol,
    and the same spellings recur across archives; the fold is pure and
    the bound keeps arbitrary spellings from growing the cache without
    limit (``workspace.status.canonical_status`` does the same).
    """
    # fold_ident (NFC + casefold), not str.lower: "straße" and "STRASSE"
    # are one symbol, and an NFD spelling matches the NFC one.
    normalized = fold_ident(name.strip()).removeprefix("__imp_")
    if normalized.startswith("_") and not normalized.startswith("__"):
        normalized = normalized[1:]
    at_pos = normalized.rfind("@")
    if at_pos > 0 and normalized[at_pos + 1 :].isascii() and normalized[at_pos + 1 :].isdigit():
        normalized = normalized[:at_pos]
        # ``name@@N`` leaves a trailing ``@``. ``@name@N`` leaves a leading one.
        if normalized.endswith("@"):
            normalized = normalized[:-1]
        elif normalized.startswith("@") and not normalized.startswith("@@"):
            normalized = normalized[1:]
    return normalized


# ---------------------------------------------------------------------------
# Byte delta parsing
# ---------------------------------------------------------------------------

# Patterns for extracting byte delta from BLOCKER annotations.
# ASCII ``[0-9]`` only: ``re`` ``\d`` matches Arabic-Indic digits, and
# ``int("٢")`` is 2, so a hand-edited ``٢B diff`` would invent a 2-byte delta.
# Matches: "2B diff", "24B diff:", "1B diff:", "(2B diff)"
_DELTA_PATTERN_DIFF = re.compile(
    r"(?<![0-9])([0-9]++)\s*+B?\s*+(?:byte[s]?)?\s*+diff", re.IGNORECASE
)
# Matches: "XB vs YB" → delta = abs(X - Y)
_DELTA_PATTERN_VS = re.compile(r"(?<![0-9])([0-9]++)\s*+B\s*+vs\s*+([0-9]++)\s*+B", re.IGNORECASE)
#: No real function extent exceeds 2**63 bytes; checking digit count first
#: keeps ``int()`` off unbounded strings (it raises past the interpreter limit
#: on a hand-edited blocker annotation).
_MAX_DELTA = 2**63 - 1
_MAX_DELTA_DIGITS = len(str(_MAX_DELTA))


def _bounded_int(digits: str) -> int | None:
    """``int(digits)`` when it fits a signed 64-bit ASCII byte count, else None."""
    if not digits.isascii() or not digits.isdigit() or len(digits) > _MAX_DELTA_DIGITS:
        return None
    value = int(digits)
    return value if value <= _MAX_DELTA else None


def parse_byte_delta(blocker: str) -> int | None:
    """Extract byte delta from a BLOCKER annotation string.

    Tries several patterns seen in practice:
    - ``(2B diff)`` → 2
    - ``24B diff:`` → 24
    - ``229B vs 205B`` → 24 (abs difference)

    Returns None if no delta can be parsed.
    """
    if not blocker:
        return None

    m = _DELTA_PATTERN_DIFF.search(blocker)
    if m:
        return _bounded_int(m.group(1))

    m = _DELTA_PATTERN_VS.search(blocker)
    if m:
        left = _bounded_int(m.group(1))
        right = _bounded_int(m.group(2))
        if left is None or right is None:
            return None
        return abs(left - right)

    return None


# ---------------------------------------------------------------------------
# Difficulty estimation
# ---------------------------------------------------------------------------


def estimate_difficulty(
    size: int,
    name: str,
    module: str = "",
    ignored: set[str] | None = None,
    cfg: ProjectConfig | None = None,
) -> tuple[int, str]:
    """Estimate difficulty and reason.

    Returns a ``(level, reason)`` pair where *level* is:

    - ``0`` — ignored symbol (ASM builtin or in the *ignored* set); skip.
    - ``1``–``5`` — estimated effort from trivial (tiny getter) to very large.
    """
    if ignored and name in ignored:
        return 0, "ASM builtin / ignored symbol (skip)"

    # A negative or non-int size is corrupt metadata, not a tiny getter:
    # ``-1 < 80`` used to return difficulty 1 and pull skeleton work ahead of
    # real medium functions. Treat it as unknown (same band as size 0).
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        size = 0

    lib_modules = cfg.library_modules if cfg else set()
    if names_library(module, lib_modules):
        if size < 100:
            return 2, f"small {module} function, reference source available"
        return 3, f"{module} function, check reference sources"

    if size < 80:
        return 1, "tiny function, likely simple getter/setter"
    if size < 150:
        return 2, "small function, straightforward logic"
    if size < 250:
        return 3, "medium function, may have branches/loops"
    if size < 400:
        return 4, "large function, complex control flow"
    return 5, "very large function, expect significant effort"


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------


_CALLING_CONV_SEARCH = re.compile(
    r"__|WINAPI|CALLBACK|APIENTRY|STDCALL|FASTCALL|VECTORCALL|PASCAL|stdcall|fastcall|vectorcall"
).search


def load_data(
    cfg: ProjectConfig,
    *,
    tree: Sequence[Path] | None = None,
    metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
    source_bindings: Sequence[tuple[Path, Sequence[Any]]] | None = None,
) -> tuple[list[FunctionEntry], dict[int, dict[str, str]], dict[int, str]]:
    """Load the active target's function inventory, existing rows, and covered addresses.

    Returns (ghidra_funcs, existing, covered_vas) where:
    - ghidra_funcs: list of FunctionEntry objects
    - existing: dict mapping VA -> {filename, size, status, blocker, blocker_delta, symbol, source, module, kind}
    - covered_vas: dict mapping VA -> filename (for find_neighbor_file)

    *tree* is a :func:`rebrew.source.discovery.scan_files` result for ``cfg.reversed_dir``.
    Pass it to reuse source and library header discovery. Stored rows can also
    contribute bindings for sources outside the scanned tree.
    """
    from rebrew.catalog import load_function_structure

    src_dir = Path(cfg.reversed_dir)
    ghidra_json = inventory_path_for(src_dir, cfg)

    ghidra_funcs = load_function_structure(ghidra_json)

    # Inventory views use durable identities; source parsing remains for
    # source-only files and consumers that need declaration locations.
    existing: dict[int, dict[str, str]] = {}
    covered_vas: dict[int, str] = {}
    # Hoisted out of the per-file loops below: `metadata_dir` re-derives its
    # answer with a filesystem probe per ancestor on every access.
    metadata_root = cfg.metadata_dir
    module_name = target_module(cfg)
    if metadata is None:
        from rebrew.metadata.functions import load_metadata

        metadata = load_metadata(metadata_root, deepcopy=False, omit_history=True)
    source_vas: set[int] = set()
    target_key = preset_module_key(module_name) if module_name else ""
    floor = min_valid_va_for(cfg)

    def _existing_row(filename: str, entry: Any, *, default_status: str = "") -> dict[str, str]:
        return {
            "filename": filename,
            "size": str(entry.size),
            "status": entry.status or default_status,
            "module": entry.module or "",
            "kind": entry.kind or "",
            "blocker": entry.blocker or "",
            "blocker_delta": str(entry.blocker_delta) if entry.blocker_delta is not None else "",
            "symbol": entry.symbol,
            "source": entry.source or "",
        }

    def _record_bound_entries(filename: str, entries: Sequence[Any]) -> None:
        for entry in entries:
            if entry.is_data or entry.va < floor:
                continue
            existing[entry.va] = _existing_row(filename, entry)
            covered_vas[entry.va] = filename
            if not target_key or preset_module_key(entry.module or "") == target_key:
                source_vas.add(entry.va)

    src_dir_str = _os.fspath(src_dir)
    src_prefix = (
        (src_dir_str if src_dir_str.endswith("/") else src_dir_str + "/")
        if _os.sep == "/" and src_dir_str.startswith("/")
        else ""
    )
    src_prefix_len = len(src_prefix)

    def _rel_display(path: Path, path_str: str) -> str:
        if src_prefix and path_str.startswith(src_prefix) and "\\" not in path_str:
            return path_str[src_prefix_len:]
        return rel_display_path(path, src_dir)

    from rebrew.metadata.bindings import DATA_KINDS
    from rebrew.metadata.functions import as_metadata_int
    from rebrew.workspace.status import KNOWN_STATUSES, stored_status_str

    fast_statuses = KNOWN_STATUSES

    def _row_from_raw(
        filename: str, module: str, entry: dict[str, Any], kind_str: str | None = None
    ) -> dict[str, str]:
        if kind_str is None:
            raw_kind = entry.get("kind", "FUNCTION")
            kind_str = raw_kind if type(raw_kind) is str else str(raw_kind)
        raw_size = entry.get("size")
        if type(raw_size) is int:
            size_str = str(raw_size)
        elif raw_size is None:
            size_str = "0"
        else:
            try:
                size_str = str(as_metadata_int(raw_size))
            except ValueError, TypeError:
                size_str = "0"
        raw_status = entry.get("status")
        if raw_status is None:
            status_str = ""
        elif type(raw_status) is str and raw_status in fast_statuses:
            status_str = raw_status
        else:
            status_str = stored_status_str(raw_status)
        blocker = entry.get("blocker", "")
        raw_delta = entry.get("blocker_delta")
        if raw_delta is None:
            delta_str = ""
        elif type(raw_delta) is int:
            delta_str = str(raw_delta)
        else:
            try:
                delta_str = str(as_metadata_int(raw_delta))
            except ValueError, TypeError:
                delta_str = ""
        symbol = entry.get("symbol", "")
        source = entry.get("source", "")
        return {
            "filename": filename,
            "size": size_str,
            "status": status_str,
            "module": module or "",
            "kind": kind_str,
            "blocker": blocker if type(blocker) is str else str(blocker),
            "blocker_delta": delta_str,
            "symbol": symbol if type(symbol) is str else str(symbol),
            "source": source if type(source) is str else str(source),
        }

    project_root = getattr(cfg, "root", None)
    metadata_root_str = _os.fspath(_resolved_path(metadata_root))
    project_root_str = (
        _os.fspath(_resolved_path(project_root)) if project_root is not None else metadata_root_str
    )
    same_roots = project_root_str == metadata_root_str
    dir_cache: dict[str, str] = {}
    meta_rel_dir_cache: dict[str, str] = {}
    proj_rel_dir_cache: dict[str, str] = {}

    # Build a single-pass file index scoped to this target (plus external_libs
    # for library headers), while recording all indexed file paths so foreign-
    # bound files are not re-read as unindexed.
    own_modules: set[str] = set()
    for name in getattr(cfg, "external_libs", None) or ():
        own_modules |= library_module_keys(name)
    if own_modules:
        # An ELF library's rows may have the name of an older version beside the current one.
        for module in {module for module, _va in metadata if ".so" in module}:
            if not own_modules.isdisjoint(library_module_keys(module)):
                own_modules.add(preset_module_key(module))
    if module_name:
        own_modules.add(preset_module_key(module_name))
    mod_keys: dict[str, str] = {"": "", module_name: target_key}
    mod_keys_get = mod_keys.get
    indexed_files: set[str] = set()
    indexed_lib_files: set[str] = set()
    file_index: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    lib_file_index: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    indexed_add = indexed_files.add
    indexed_lib_add = indexed_lib_files.add
    file_index_get = file_index.get
    lib_index_get = lib_file_index.get
    nfc_norm = unicodedata.normalize

    sourceless_libs: list[tuple[str, int, dict[str, Any]]] = []
    has_any_similarity = False
    norm_cache: dict[str, str] = {}
    norm_cache_get = norm_cache.get
    if same_roots:
        for (module, va), entry in metadata.items():
            if not has_any_similarity and "similarity" in entry:
                has_any_similarity = True
            raw_file = entry.get("file")
            if not raw_file or type(raw_file) is not str:
                if entry.get("kind") == "LIBRARY" and va >= floor:
                    if module == module_name:
                        mkey = target_key
                    else:
                        mkey = mod_keys_get(module)
                        if mkey is None:
                            mkey = preset_module_key(module) if module else ""
                            mod_keys[module] = mkey
                    if not module_name or mkey in own_modules:
                        sourceless_libs.append((module, va, entry))
                continue
            norm = norm_cache_get(raw_file)
            if norm is None:
                norm = raw_file if "\\" not in raw_file else raw_file.replace("\\", "/")
                if not norm.isascii():
                    norm = nfc_norm("NFC", norm)
                norm_cache[raw_file] = norm
                indexed_add(norm)
            if entry.get("kind") == "LIBRARY":
                if module == module_name:
                    mkey = target_key
                else:
                    mkey = mod_keys_get(module)
                    if mkey is None:
                        mkey = preset_module_key(module) if module else ""
                        mod_keys[module] = mkey
                if not module_name or mkey in own_modules:
                    lb = lib_index_get(norm)
                    if lb is None:
                        lib_file_index[norm] = [(module, va, entry)]
                    else:
                        lb.append((module, va, entry))
            if not target_key or not module or module == module_name:
                fb = file_index_get(norm)
                if fb is None:
                    file_index[norm] = [(module, va, entry)]
                else:
                    fb.append((module, va, entry))
            else:
                mkey = mod_keys_get(module)
                if mkey is None:
                    mkey = preset_module_key(module)
                    mod_keys[module] = mkey
                if mkey == target_key:
                    fb = file_index_get(norm)
                    if fb is None:
                        file_index[norm] = [(module, va, entry)]
                    else:
                        fb.append((module, va, entry))
    else:
        for (module, va), entry in metadata.items():
            if not has_any_similarity and "similarity" in entry:
                has_any_similarity = True
            raw_file = entry.get("file")
            if not raw_file or type(raw_file) is not str:
                if entry.get("kind") == "LIBRARY" and va >= floor:
                    if module == module_name:
                        mkey = target_key
                    else:
                        mkey = mod_keys_get(module)
                        if mkey is None:
                            mkey = preset_module_key(module) if module else ""
                            mod_keys[module] = mkey
                    if not module_name or mkey in own_modules:
                        sourceless_libs.append((module, va, entry))
                continue
            norm = norm_cache_get(raw_file)
            if norm is None:
                norm = raw_file if "\\" not in raw_file else raw_file.replace("\\", "/")
                if not norm.isascii():
                    norm = nfc_norm("NFC", norm)
                norm_cache[raw_file] = norm
            if entry.get("kind") == "LIBRARY":
                indexed_lib_add(norm)
                if module == module_name:
                    mkey = target_key
                else:
                    mkey = mod_keys_get(module)
                    if mkey is None:
                        mkey = preset_module_key(module) if module else ""
                        mod_keys[module] = mkey
                if not module_name or mkey in own_modules:
                    lb = lib_index_get(norm)
                    if lb is None:
                        lib_file_index[norm] = [(module, va, entry)]
                    else:
                        lb.append((module, va, entry))
            else:
                indexed_add(norm)
                if not target_key or not module or module == module_name:
                    match_mod = True
                else:
                    mkey = mod_keys_get(module)
                    if mkey is None:
                        mkey = preset_module_key(module)
                        mod_keys[module] = mkey
                    match_mod = mkey == target_key
                if match_mod:
                    fb = file_index_get(norm)
                    if fb is None:
                        file_index[norm] = [(module, va, entry)]
                    else:
                        fb.append((module, va, entry))

    tree_scanned: Sequence[str | Path] | None = tree
    if tree and type(tree[0]) is not str:
        fspath = _os.fspath
        tree_scanned = [fspath(p) for p in tree]
    if source_bindings is not None:
        for cfile, entries in source_bindings:
            if not entries:
                continue
            _record_bound_entries(_rel_display(cfile, _os.fspath(cfile)), entries)
    else:
        from rebrew.source.discovery import iter_source_strs

        unindexed: list[str] = []
        data_kinds = DATA_KINDS
        source_vas_add = source_vas.add
        for cfile_str in iter_source_strs(src_dir, cfg, scanned=tree_scanned):
            res_parent_str, fname = _resolved_parent_str(cfile_str, dir_cache)
            fname_nfc = fname if fname.isascii() else nfc_norm("NFC", fname)
            meta_rel = (
                _posix_dir_prefix(res_parent_str, metadata_root_str, meta_rel_dir_cache) + fname_nfc
            )
            if same_roots:
                if meta_rel not in indexed_files:
                    unindexed.append(cfile_str)
                    continue
                rows = file_index_get(meta_rel)
            else:
                proj_rel = (
                    _posix_dir_prefix(res_parent_str, project_root_str, proj_rel_dir_cache)
                    + fname_nfc
                )
                if meta_rel not in indexed_files and proj_rel not in indexed_lib_files:
                    unindexed.append(cfile_str)
                    continue
                rows = file_index_get(meta_rel)
                lib_rows = lib_index_get(proj_rel)
                if rows and lib_rows:
                    seen_keys = {(r[0], r[1]) for r in rows}
                    rows = [*rows, *(r for r in lib_rows if (r[0], r[1]) not in seen_keys)]
                elif lib_rows:
                    rows = lib_rows
            if not rows:
                continue
            rel_name = (
                cfile_str[src_prefix_len:]
                if (src_prefix and cfile_str.startswith(src_prefix) and "\\" not in cfile_str)
                else rel_display_path(Path(cfile_str), src_dir)
            )
            for module, va, entry in rows:
                if va < floor:
                    continue
                kind = entry.get("kind", "FUNCTION")
                kind_str = kind if type(kind) is str else str(kind)
                if kind_str != "FUNCTION" and (
                    kind_str in data_kinds or kind_str.upper() in data_kinds
                ):
                    continue
                raw_size = entry.get("size")
                if type(raw_size) is int:
                    size_str = str(raw_size)
                elif raw_size is None:
                    size_str = "0"
                else:
                    try:
                        size_str = str(as_metadata_int(raw_size))
                    except ValueError, TypeError:
                        size_str = "0"
                raw_status = entry.get("status")
                if raw_status is None:
                    status_str = ""
                elif type(raw_status) is str and raw_status in fast_statuses:
                    status_str = raw_status
                else:
                    status_str = stored_status_str(raw_status)
                blocker = entry.get("blocker", "")
                raw_delta = entry.get("blocker_delta")
                if raw_delta is None:
                    delta_str = ""
                elif type(raw_delta) is int:
                    delta_str = str(raw_delta)
                else:
                    try:
                        delta_str = str(as_metadata_int(raw_delta))
                    except ValueError, TypeError:
                        delta_str = ""
                symbol = entry.get("symbol", "")
                source = entry.get("source", "")
                existing[va] = {
                    "filename": rel_name,
                    "size": size_str,
                    "status": status_str,
                    "module": module or "",
                    "kind": kind_str,
                    "blocker": blocker if type(blocker) is str else str(blocker),
                    "blocker_delta": delta_str,
                    "symbol": symbol if type(symbol) is str else str(symbol),
                    "source": source if type(source) is str else str(source),
                }
                covered_vas[va] = rel_name
                if not target_key or module == module_name:
                    source_vas_add(va)
                else:
                    mkey = mod_keys_get(module)
                    if mkey is None:
                        mkey = preset_module_key(module or "")
                        mod_keys[module] = mkey
                    if mkey == target_key:
                        source_vas_add(va)

        if unindexed:
            custom_syntax = bool(getattr(cfg, "address_comments", None))
            from rebrew.config import address_comments_for_file
            from rebrew.metadata.anchors import ADDRESS_BYTES_MODULE_RE, parse_address_anchors
            from rebrew.metadata.bindings import source_bindings as bind_source_text

            # bind_source_text: this function's ``source_bindings`` parameter
            # would shadow the binder that joins pre-read text with the store.
            parse_failed: list[Path] = []
            # With an explicit module (always here), address_comments_for_file
            # selects by module key only, so one resolution serves every file;
            # per file it re-stats and re-hashes the project TOML. Resolve
            # lazily so a tree with no pending file pays nothing.
            from rebrew.metadata.anchors import AddressAnchor
            from rebrew.utils import is_racy_stat

            anchor_sidecar: dict[str, list[Any]] | None = None
            sc_path = metadata_root / ".rebrew" / "metadata-doc" / "source-anchors.json"
            try:
                sc_raw = sc_path.read_bytes()
            except OSError:
                sc_raw = None
            if sc_raw is not None:
                try:
                    import msgspec as _msgspec

                    sc_payload = _msgspec.json.decode(sc_raw)
                except ValueError, TypeError:
                    sc_payload = None
                if (
                    isinstance(sc_payload, dict)
                    and sc_payload.get("v") == 1
                    and isinstance(sc_payload.get("entries"), dict)
                ):
                    anchor_sidecar = sc_payload["entries"]
            os_open = _os.open
            os_read = _os.read
            os_close = _os.close
            read_flags = _os.O_RDONLY | getattr(_os, "O_BINARY", 0)
            from rebrew.metadata.anchors import metadata_comments
            from rebrew.metadata.bindings import derive_c_symbol

            metadata_get = metadata.get
            conv_search = _CALLING_CONV_SEARCH
            syntax = address_comments_for_file(
                Path(unindexed[0]), module=module_name, project_root=project_root
            )
            module_bytes = (
                module_name.encode("utf-8") if module_name and module_name.isascii() else None
            )
            addr_finditer = ADDRESS_BYTES_MODULE_RE.finditer
            syntax_regex = syntax.regex
            syntax_style = syntax.style
            for cfile_str in unindexed:
                anchors: list[Any] | None = None
                cfile: Path | None = None
                if anchor_sidecar is not None:
                    res_parent_str, fname = _resolved_parent_str(cfile_str, dir_cache)
                    fname_nfc = fname if fname.isascii() else nfc_norm("NFC", fname)
                    meta_rel = (
                        _posix_dir_prefix(res_parent_str, metadata_root_str, meta_rel_dir_cache)
                        + fname_nfc
                    )
                    sc_entry = anchor_sidecar.get(meta_rel)
                    if sc_entry is not None and len(sc_entry) == 7:
                        cfile = Path(cfile_str)
                        try:
                            sc_stat = cfile.stat()
                        except OSError:
                            sc_stat = None
                        if (
                            sc_stat is not None
                            and not is_racy_stat(max(sc_stat.st_mtime_ns, sc_stat.st_ctime_ns))
                            and sc_entry[0] == sc_stat.st_mtime_ns
                            and sc_entry[1] == sc_stat.st_ctime_ns
                            and sc_entry[2] == sc_stat.st_size
                            and sc_entry[3] == sc_stat.st_ino
                            and sc_entry[4] == syntax_regex
                            and sc_entry[5] == syntax_style
                        ):
                            try:
                                anchors = [AddressAnchor(*row) for row in sc_entry[6]]
                            except TypeError, ValueError:
                                anchors = None
                text: str | None = None
                if anchors is None:
                    try:
                        fd = os_open(cfile_str, read_flags)
                        try:
                            raw = os_read(fd, 65536)
                            if len(raw) == 65536:
                                parts = [raw]
                                while True:
                                    chunk = os_read(fd, 65536)
                                    if not chunk:
                                        break
                                    parts.append(chunk)
                                raw = b"".join(parts)
                        finally:
                            os_close(fd)
                    except OSError:
                        continue
                    if not custom_syntax:
                        if b"ADDRESS:" not in raw:
                            continue
                        if target_key:
                            matched_mod = False
                            for m in addr_finditer(raw):
                                raw_mod = m.group(1)
                                if module_bytes is not None and raw_mod == module_bytes:
                                    matched_mod = True
                                    break
                                mod_s = raw_mod.decode("utf-8", errors="replace")
                                if mod_s == module_name or preset_module_key(mod_s) == target_key:
                                    matched_mod = True
                                    break
                            if not matched_mod:
                                continue
                    text = raw.decode("utf-8", errors="replace")
                    try:
                        anchors = parse_address_anchors(text, syntax=syntax)
                    except ValueError:
                        # Same refusal path as a full re-read: keep raising via
                        # ``iter_source_bindings`` so callers still see SourceRefusal.
                        parse_failed.append(cfile if cfile is not None else Path(cfile_str))
                        continue
                if not anchors:
                    continue
                if text is None:
                    has_fn = False
                    for a in anchors:
                        if a.kind not in data_kinds:
                            amod = a.module
                            if not target_key or amod == module_name:
                                has_fn = True
                                break
                            mkey = mod_keys_get(amod)
                            if mkey is None:
                                mkey = preset_module_key(amod)
                                mod_keys[amod] = mkey
                            if mkey == target_key:
                                has_fn = True
                                break
                    if not has_fn:
                        continue
                    try:
                        fd = os_open(cfile_str, read_flags)
                        try:
                            raw = os_read(fd, 65536)
                            if len(raw) == 65536:
                                parts = [raw]
                                while True:
                                    chunk = os_read(fd, 65536)
                                    if not chunk:
                                        break
                                    parts.append(chunk)
                                raw = b"".join(parts)
                        finally:
                            os_close(fd)
                        text = raw.decode("utf-8", errors="replace")
                    except OSError:
                        continue
                # Fast path: this file is not in `indexed_files`, so
                # `_annotations_from_metadata` is guaranteed empty. Build rows
                # directly from `anchors` + `metadata` when there are no
                # forbidden comments, conflicts, history, or stored file
                # bindings.
                can_fast = not metadata_comments(text, syntax=syntax)
                fast_rows: list[tuple[int, dict[str, str], str]] | None = None
                if can_fast:
                    claimed: dict[tuple[str, int], str] = {}
                    fast_rows = []
                    rel_name: str | None = None
                    for anchor in anchors:
                        amod = anchor.module
                        if target_key:
                            if amod == module_name:
                                mod_key = target_key
                            else:
                                mod_key = mod_keys_get(amod)
                                if mod_key is None:
                                    mod_key = preset_module_key(amod)
                                    mod_keys[amod] = mod_key
                            if mod_key != target_key:
                                continue
                        else:
                            mod_key = mod_keys_get(amod)
                            if mod_key is None:
                                mod_key = preset_module_key(amod) if amod else ""
                                mod_keys[amod] = mod_key
                        if anchor.kind == "DATA":
                            continue
                        va = anchor.va
                        ckey = (mod_key, va)
                        prev_name = claimed.get(ckey)
                        aname = anchor.name
                        if prev_name is None:
                            claimed[ckey] = aname
                        elif prev_name != aname:
                            can_fast = False
                            break
                        stored = metadata_get((amod, va))
                        if stored is None or stored.get("binding_history") or stored.get("file"):
                            can_fast = False
                            break
                        if va < floor:
                            continue
                        raw_size = stored.get("size")
                        if type(raw_size) is int:
                            if raw_size < 0:
                                can_fast = False
                                break
                            size_str = str(raw_size)
                        elif raw_size is None:
                            size_str = "0"
                        else:
                            try:
                                size_str = str(as_metadata_int(raw_size))
                            except ValueError, TypeError:
                                size_str = "0"
                        raw_kind = stored.get("kind")
                        if raw_kind is None:
                            kind_str = "FUNCTION"
                        else:
                            kind_str = raw_kind if type(raw_kind) is str else str(raw_kind)
                            if kind_str != "FUNCTION" and (
                                kind_str in data_kinds or kind_str.upper() in data_kinds
                            ):
                                continue
                        raw_status = stored.get("status")
                        if raw_status is None:
                            status_str = ""
                        elif type(raw_status) is str and raw_status in fast_statuses:
                            status_str = raw_status
                        else:
                            status_str = stored_status_str(raw_status)
                        blocker = stored.get("blocker", "")
                        raw_delta = stored.get("blocker_delta")
                        if raw_delta is None:
                            delta_str = ""
                        elif type(raw_delta) is int:
                            delta_str = str(raw_delta)
                        else:
                            try:
                                delta_str = str(as_metadata_int(raw_delta))
                            except ValueError, TypeError:
                                delta_str = ""
                        symbol = stored.get("symbol", "")
                        symbol_str = symbol if type(symbol) is str else str(symbol)
                        if not symbol_str:
                            if anchor.symbol:
                                symbol_str = anchor.symbol
                            else:
                                proto = anchor.prototype
                                if not proto or conv_search(proto) is None:
                                    symbol_str = "_" + aname if aname else ""
                                else:
                                    symbol_str = derive_c_symbol(aname, proto)
                        source = stored.get("source", "")
                        if rel_name is None:
                            rel_name = (
                                cfile_str[src_prefix_len:]
                                if (
                                    src_prefix
                                    and cfile_str.startswith(src_prefix)
                                    and "\\" not in cfile_str
                                )
                                else rel_display_path(Path(cfile_str), src_dir)
                            )
                        row = {
                            "filename": rel_name,
                            "size": size_str,
                            "status": status_str,
                            "module": amod or "",
                            "kind": kind_str,
                            "blocker": blocker if type(blocker) is str else str(blocker),
                            "blocker_delta": delta_str,
                            "symbol": symbol_str,
                            "source": source if type(source) is str else str(source),
                        }
                        fast_rows.append((va, row, mod_key))
                if can_fast and fast_rows is not None:
                    for va, row, mod_key in fast_rows:
                        existing[va] = row
                        covered_vas[va] = row["filename"]
                        if not target_key or mod_key == target_key:
                            source_vas_add(va)
                    continue
                if cfile is None:
                    cfile = Path(cfile_str)
                entries = bind_source_text(
                    text,
                    cfile,
                    module_name,
                    src_dir,
                    metadata_root,
                    project_root=project_root,
                    with_prototypes=False,
                    function_entries=metadata,
                    data_entries={},
                    preloaded_data_rows=[],
                    include_evidence=False,
                    syntax=syntax,
                    precomputed_anchors=anchors,
                )
                if not entries:
                    continue
                _record_bound_entries(_rel_display(cfile, cfile_str), entries)
            if parse_failed:
                for cfile, entries in iter_source_bindings(
                    parse_failed,
                    target=module_name,
                    metadata_dir=metadata_root,
                    project_root=project_root,
                    inventory_only=True,
                    function_entries=metadata,
                    include_evidence=False,
                    check_sources=False,
                ):
                    if not entries:
                        continue
                    _record_bound_entries(_rel_display(cfile, _os.fspath(cfile)), entries)

    # Scan library_*.h for identified CRT/zlib functions. A shared tree holds
    # every target's headers, so count a row only when its module is this
    # target's or one of its external_libs; another target's LIBRARY binding
    # at the same VA must not replace this target's function.
    from rebrew.source.discovery import iter_library_header_strs

    lib_headers = iter_library_header_strs(src_dir, cfg, scanned=tree_scanned)
    if lib_headers:
        for hfile_str in lib_headers:
            res_parent_str, fname = _resolved_parent_str(hfile_str, dir_cache)
            fname_nfc = fname if fname.isascii() else nfc_norm("NFC", fname)
            proj_rel = (
                _posix_dir_prefix(res_parent_str, project_root_str, proj_rel_dir_cache) + fname_nfc
            )
            lib_rows = lib_file_index.get(proj_rel)
            if not same_roots:
                meta_rel = (
                    _posix_dir_prefix(res_parent_str, metadata_root_str, meta_rel_dir_cache)
                    + fname_nfc
                )
                extra = lib_file_index.get(meta_rel)
                if lib_rows and extra:
                    seen_keys = {(r[0], r[1]) for r in lib_rows}
                    lib_rows = [*lib_rows, *(r for r in extra if (r[0], r[1]) not in seen_keys)]
                elif extra:
                    lib_rows = extra
            if not lib_rows:
                continue
            for module, va, entry in lib_rows:
                if va < floor:
                    continue
                existing[va] = _row_from_raw(fname, module, entry)
                covered_vas[va] = fname
                source_vas.discard(va)

    # Managed source bindings can name a .c outside reversed_dir or override a
    # migrated library header. Skip VAs already bound from in-tree sources.
    from rebrew.function_providers import compiled_source_annotations

    for entry in compiled_source_annotations(
        cfg, metadata=metadata, include_evidence=False, skip_vas=source_vas
    ):
        if entry.va < floor:
            continue
        existing[entry.va] = _existing_row(entry.filepath, entry, default_status="STUB")
        covered_vas[entry.va] = entry.filepath

    # Sourceless LIBRARY rows (e.g. written by `rebrew match-lib --apply`,
    # which carry no `file` key) count as identified library code without
    # clobbering any source-backed or library-header binding at the same VA.
    for module, va, entry in sourceless_libs:
        if va not in existing:
            existing[va] = _row_from_raw("", module, entry)

    if has_any_similarity:
        check_similarity = None
        meta_get = metadata.get
        for va, values in existing.items():
            row = meta_get((values["module"], va))
            if (
                row is None
                or row.get("similarity") is None
                or not isinstance(row.get("verification"), dict)
                or not row.get("file")
            ):
                continue
            if check_similarity is None:
                from rebrew.verify.hash import similarity_checker

                check_similarity = similarity_checker(cfg)
            score = check_similarity(row)
            if score is not None:
                values["similarity"] = str(score)

    _clip_to_next_start(ghidra_funcs, existing.keys())
    # Discovery can mistake alignment runs for functions. Keep annotations,
    # named functions, and exports; inspect only short anonymous x86 spans.
    binary = getattr(cfg, "target_binary", None)
    if binary is not None and Path(binary).is_file():
        try:
            info = load_binary(Path(binary))
        except OSError, KeyError, ValueError:
            info = None
        if info is not None and info.arch.startswith("x86"):
            # type() rejects bool: isinstance(True, int) would put VA 1 in
            # starts and treat a corrupt entry as a padding candidate there.
            starts = {f.va for f in ghidra_funcs if type(f.va) is int} | existing.keys()
            protected = existing.keys() | set(getattr(cfg, "dll_exports", {}) or {})
            # try_parse_int: bare text_va/text_size can be a corrupt
            # bool/float; True would invent a 1-byte .text window.
            # ``try_parse_int(-5) or 0`` keeps -5 (truthy); a negative VA
            # with a positive size would admit padding candidates outside
            # the real image, and ``(va + size) % 16`` is non-negative in
            # Python even when va + size is negative.
            parsed_text_va = try_parse_int(info.text_va)
            parsed_text_size = try_parse_int(info.text_size)
            text_va = parsed_text_va if parsed_text_va is not None and parsed_text_va >= 0 else 0
            text_size = (
                parsed_text_size if parsed_text_size is not None and parsed_text_size >= 0 else 0
            )
            text_hi = text_va + text_size
            filtered = []
            append_filtered = filtered.append
            for func in ghidra_funcs:
                # type() rejects bool: ``0 < True < 16`` is true and would
                # treat a corrupt size as a 1-byte padding candidate.
                size = func.size if type(func.size) is int else 0
                if 0 < size < 16:
                    va = func.va if type(func.va) is int else None
                    if (
                        va is not None
                        and (va + size) % 16 == 0
                        and text_va <= va < va + size <= text_hi
                        and va not in protected
                        and va + size in starts
                        and (not func.name or func.name == f"fcn.{va:08x}")
                    ):
                        raw = extract_bytes_at_va(info, va, size, trim_padding=False)
                        if raw is not None and len(raw) == size and is_x86_padding_bytes(raw):
                            continue
                append_filtered(func)
            ghidra_funcs = filtered
    return ghidra_funcs, existing, covered_vas


def _clip_to_next_start(funcs: list[FunctionEntry], annotated: Iterable[int]) -> None:
    """Cut each inventory size at the next known function start, in place.

    A discoverer that misses a start reports the previous entry running
    through the unseen function; the start is known only from a source
    annotation.  Summing such sizes counted the neighbour's bytes twice, and
    an unmatched neighbour as matched.
    """
    # type() rejects bool: isinstance(True, int) would sort VA 1 into the
    # start map and cut a neighbour at the image base.
    starts = sorted(
        {f.va for f in funcs if type(f.va) is int}.union(va for va in annotated if type(va) is int)
    )
    next_start = dict(pairwise(starts))
    next_get = next_start.get
    for f in funcs:
        # bool True is an int subclass: max(0, True) is True and would
        # write a 1-byte span (va+True) into the inventory. Non-int or
        # negative sizes are corrupt; treat as unknown extent (0).
        va = f.va
        if type(va) is not int:
            f.size = 0
            continue
        raw_size = f.size
        size = raw_size if type(raw_size) is int and raw_size >= 0 else 0
        nxt = next_get(va)
        if nxt is not None and va + size > nxt:
            size = nxt - va
        f.size = size


def inside_annotated_vas(
    funcs: list[FunctionEntry], existing: dict[int, dict[str, str]]
) -> set[int]:
    """Inventory VAs strictly inside an annotated function's span.

    Heuristic discovery emits switch arms and split bodies as
    pseudo-functions; they are not functions, so neither progress nor
    pending work.  `rebrew status` and `rebrew todo` share this rule.
    """
    # type() rejects bool: isinstance(True, int) would probe VA 1.
    probes = [f.va for f in funcs if type(f.va) is int and f.va not in existing]
    if not probes or not existing:
        return set()
    if len(probes) <= 256:
        sorted_probes = sorted(probes)
        lo_p = sorted_probes[0]
        hi_p = sorted_probes[-1]
        n_probes = len(sorted_probes)
        bisect_left = bisect.bisect_left
        hits: set[int] = set()
        for va, info in existing.items():
            if va > hi_p:
                continue
            raw_sz = info.get("size")
            if type(raw_sz) is str and raw_sz.isascii() and raw_sz.isdigit():
                size: int | None = int(raw_sz)
            elif type(raw_sz) is int:
                size = raw_sz
            else:
                size = try_parse_int(raw_sz)
            if size is None or size <= 0:
                continue
            end = va + size
            if end <= lo_p or end <= va:
                continue
            idx = bisect_left(sorted_probes, va)
            while idx < n_probes and sorted_probes[idx] < end:
                hits.add(sorted_probes[idx])
                idx += 1
        return hits
    from rebrew.metadata.bindings import span_contains_factory

    spans: list[tuple[int, int]] = []
    append_span = spans.append
    for va, info in existing.items():
        raw_sz = info.get("size")
        if type(raw_sz) is str and raw_sz.isascii() and raw_sz.isdigit():
            sz: int | None = int(raw_sz)
        elif type(raw_sz) is int:
            sz = raw_sz
        else:
            sz = try_parse_int(raw_sz)
        if sz is not None and sz > 0:
            append_span((va, va + sz))
    if not spans:
        return set()
    inside = span_contains_factory(spans)
    return {va for va in probes if inside(va)}


def scope_to_target(
    existing: dict[int, dict[str, str]], cfg: ProjectConfig | None
) -> dict[int, dict[str, str]]:
    """Restrict progress rows to the active target's own module.

    In a shared tree every target scans every file, so ``existing`` holds
    other targets' rows (another module's function rows are filtered at
    parse, but library rows carry no target affinity and land in every
    target's map).  Counting those as progress credits one binary with
    another's work — e.g. a client target reporting thousands of EXACT
    library attributions.  Keep rows whose module matches the target
    module, LIBRARY rows of the target's own external_libs, and module-less
    rows (legacy callers that cannot attribute); navigation maps
    (``covered_vas``) stay unfiltered.
    """
    target_raw = target_module(cfg) if cfg else ""
    target_module_name = preset_module_key(target_raw) if target_raw else ""
    if not target_module_name:
        return existing
    libs: set[str] = set()
    for name in getattr(cfg, "external_libs", None) or ():
        libs |= library_module_keys(name)
    mod_keys: dict[str, str] = {"": "", target_raw: target_module_name}
    mod_get = mod_keys.get
    out: dict[int, dict[str, str]] = {}
    for va, info in existing.items():
        raw = info.get("module") or ""
        if raw == target_raw or not raw:
            out[va] = info
            continue
        mkey = mod_get(raw)
        if mkey is None:
            mkey = preset_module_key(raw)
            mod_keys[raw] = mkey
        if mkey == target_module_name:
            out[va] = info
        elif libs and not libs.isdisjoint(library_module_keys(raw)):
            kind = info.get("kind") or ""
            if kind == "LIBRARY" or kind.upper() == "LIBRARY":
                out[va] = info
    return out


def external_vas(
    existing: Mapping[int, Mapping[str, str]],
    external_libs: dict[str, str] | set[str] | list[str] | None = None,
) -> set[int]:
    """VAs whose row is external ``.lib`` code — "not our work".

    External = ``LIBRARY`` rows (``library match`` attributions) or rows
    attributed to a configured external module (``targets.<name>.
    external_libs`` keys — e.g. ``D3DX8``, ``LIBCMT``).  These leave the
    progress accounting entirely: identified external code is neither
    matched nor pending, just linked (``cmake-sources`` emits the archives
    as ``REBREW_EXTERNAL_LIBS``).
    """
    modules = {key for name in (external_libs or ()) for key in library_module_keys(name)}
    external: dict[str, bool] = {"": False}
    external_get = external.get
    out: set[int] = set()
    out_add = out.add
    for va, info in existing.items():
        kind = info.get("kind")
        if kind == "LIBRARY" or (kind and kind != "FUNCTION" and kind.upper() == "LIBRARY"):
            out_add(va)
            continue
        if modules:
            raw = info.get("module") or ""
            hit = external_get(raw)
            if hit is None:
                hit = external[raw] = not modules.isdisjoint(library_module_keys(raw))
            if hit:
                out_add(va)
    return out


# ---------------------------------------------------------------------------
# Naming conventions (from skeleton.py)
# ---------------------------------------------------------------------------


def _other_target_modules(cfg: ProjectConfig | None) -> frozenset[str]:
    """Module keys of the configured targets other than *cfg*'s own."""
    if cfg is None:
        return frozenset()
    own = preset_module_key(target_module(cfg))
    modules = {preset_module_key(m) for m in getattr(cfg, "target_modules", None) or () if m}
    return frozenset(modules - {own})


def _foreign_or_retired(
    entry: Any, other_targets: frozenset[str], function_entries: dict[Any, Any] | None
) -> bool:
    """Whether *entry* is another target's row or a retired binding.

    Library modules (USER32, LIBCMT) are shared by every target; a row keyed
    by another target's module describes that target's binary, whose VAs can
    coincide with this one's.
    """
    module = getattr(entry, "module", "") or ""
    if preset_module_key(module) in other_targets:
        return True
    row = function_entries.get((module, entry.va)) if function_entries is not None else None
    return isinstance(row, dict) and retired_binding(row)


def load_existing_vas(src_dir: str | Path, cfg: ProjectConfig | None = None) -> dict[int, str]:
    """Load VAs already covered by source files and library headers. Returns {va: rel_path}.

    Scans both source files (via ``iter_sources``) and ``library_*.h`` headers.
    Supports multi-function files: a single source file may define several
    functions, each bound to its own metadata row.

    Values are relative paths from *src_dir* (e.g. ``"game/pool_free.c"``
    for nested layouts, or ``"pool_free.c"`` for flat layouts).

    Args:
        src_dir: Directory containing reversed source files.
        cfg: Optional config; ``iter_sources`` takes the source
            extensions from ``cfg.source_ext`` when set, else ``".c"``.

    """
    src_path = Path(src_dir)
    existing: dict[int, str] = {}
    metadata_dir = cfg.metadata_dir if cfg else None
    target = target_module(cfg)
    # Load once read-only. Otherwise read_source_bindings and library_bindings_for_file
    # fingerprint the same store per source and library header.
    from rebrew.metadata.functions import load_metadata
    from rebrew.source.discovery import scan_files

    function_entries = (
        load_metadata(metadata_dir, deepcopy=False, slim=True) if metadata_dir else None
    )
    floor = min_valid_va_for(cfg)
    other_targets = _other_target_modules(cfg)
    tree = scan_files(src_path) if src_path.exists() else []
    project_root = getattr(cfg, "root", None)
    for cfile, entries in iter_source_bindings(
        iter_sources(src_path, cfg, scanned=tree),
        target=target,
        metadata_dir=metadata_dir,
        project_root=project_root,
        inventory_only=True,
        function_entries=function_entries,
        include_evidence=False,
    ):
        rel_name = rel_display_path(cfile, src_path)
        for entry in entries:
            if entry.is_data:
                continue
            if entry.va < floor:
                continue
            existing[entry.va] = rel_name

    # Scan library_*.h files for identified CRT/zlib functions (plus the
    # project's shared root when cfg says this directory is the target tree).
    lib_headers = list(iter_library_headers(src_path, cfg, scanned=tree))
    if lib_headers:
        lib_by_name = (
            library_rows_by_basename(function_entries) if function_entries is not None else None
        )
        for hfile in lib_headers:
            lib_entries = library_bindings_for_file(
                hfile,
                metadata_dir=metadata_dir,
                function_entries=(
                    lib_by_name.get(library_basename_key(hfile.name), {})
                    if lib_by_name is not None
                    else None
                ),
                inventory_only=True,
                project_root=project_root,
            )
            for entry in lib_entries:
                if entry.va < floor or _foreign_or_retired(entry, other_targets, function_entries):
                    continue
                existing[entry.va] = hfile.name

    # Managed rows may name a .c outside reversed_dir (vendored zlib). Status
    # counts those covered; skeleton must too, or a batch stub overwrites the
    # library identity.
    if cfg is not None:
        from rebrew.function_providers import compiled_source_annotations

        for entry in compiled_source_annotations(
            cfg, metadata=function_entries, include_evidence=False, skip_vas=existing.keys()
        ):
            if entry.va < floor or _foreign_or_retired(entry, other_targets, function_entries):
                continue
            existing[entry.va] = entry.filepath

    return existing


def find_neighbor_file(
    va: int,
    existing_vas: dict[int, str],
    max_gap: int = 0x1000,
    _sorted_keys: list[int] | None = None,
) -> str | None:
    """Find an existing .c file containing a function near this VA.

    Searches for the closest covered VA within *max_gap* bytes. If found,
    returns the filename — suggesting the uncovered function should be
    appended to that file rather than getting its own skeleton.

    Header entries are skipped: ``covered_vas``/``load_existing_vas`` include
    ``library_*.h`` LIBRARY bindings, and this result is used as a
    ``rebrew skeleton --append`` target, which would inject C into the header.

    Args:
        va: The uncovered function's virtual address.
        existing_vas: Mapping of covered VA -> filename (from load_existing_vas).
        max_gap: Maximum address distance to consider (default 4KB).
        _sorted_keys: Optional pre-sorted list of VAs from *existing_vas*.
            Pass this when calling in a loop to avoid re-sorting on each call.

    """
    if not existing_vas:
        return None

    def _is_appendable(name: str) -> bool:
        """A `.c` source, not a `library_*.h` header file."""
        # Basename suffix without Path(): neighbor search walks outward past
        # headers when skeletoning many VAs, and Path() was pure allocation.
        base = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        dot = base.rfind(".")
        if dot < 0:
            return True
        return base[dot:].casefold() not in (".h", ".hpp")

    covered = _sorted_keys if _sorted_keys is not None else sorted(existing_vas)
    idx = bisect.bisect_left(covered, va)
    best_file = None
    best_gap = max_gap + 1

    # Walk outward past header entries: the nearest APPENDABLE neighbour
    # wins, even when a header sits closer on the same side.
    left = idx - 1
    while left >= 0:
        gap = va - covered[left]
        if gap >= best_gap:
            break
        if _is_appendable(existing_vas[covered[left]]):
            best_gap = gap
            best_file = existing_vas[covered[left]]
            break
        left -= 1

    right = idx
    while right < len(covered):
        gap = covered[right] - va
        if gap >= best_gap:
            break
        if _is_appendable(existing_vas[covered[right]]):
            best_gap = gap
            best_file = existing_vas[covered[right]]
            break
        right += 1

    return best_file


def sanitize_name(ghidra_name: str) -> str:
    """Convert Ghidra name to a safe C filename prefix.

    Ensures:
    - No characters outside [a-zA-Z0-9_]
    - No leading digits (would be an invalid C identifier)
    - No consecutive underscores
    - Maximum 64 characters

    Accented letters fold to their ASCII base (``café`` -> ``cafe``,
    ``Über`` -> ``Uber``) via NFKD before the character restriction, so
    dropping non-ASCII does not delete the letter; NFC and NFD spellings
    yield the same name.  Sharp s expands to ``ss`` (casefold) before
    decomposition, since NFKD leaves ``ß`` intact to be dropped.
    """
    # ASCII is already NFC; todo/skeleton call this per inventory row.
    if not ghidra_name.isascii():
        ghidra_name = unicodedata.normalize("NFC", ghidra_name)
    if ghidra_name.startswith("FUN_"):
        # FUN_<hex> -> func_<hex>, then the shared pipeline (no consecutive
        # underscores, leading-digit guard, 64-char cap).
        ghidra_name = "func_" + ghidra_name[4:].lower()
    folded = _fold_preserving_case(ghidra_name)
    name = _SANITIZE_NON_ALNUM_RUN_RE.sub("_", folded)
    name = name.strip("_")
    if name and name[0] in "0123456789":
        name = "_" + name
    if len(name) > 64:
        name = name[:64].rstrip("_")
    return name or "unnamed"


def make_filename(
    ghidra_name: str,
    custom_name: str | None = None,
    cfg: ProjectConfig | None = None,
) -> str:
    """Generate the source filename following project naming conventions.

    Uses the first configured source extension (``cfg.source_ext`` may be a
    comma-separated list for mixed C/C++ projects). The base avoids Windows
    reserved device basenames (``aux`` -> ``aux_.c``), which Windows cannot
    create, so a project generated on Linux would not check out there.
    """
    # sanitize_name maps FUN_<hex> to func_<hex> and strips path-hostile
    # characters; a custom name gets the same restriction so it cannot carry
    # path separators or dots into the output path.
    if custom_name:
        # ASCII custom names are already NFC (same skip as sanitize_name).
        folded = _fold_preserving_case(custom_name)
        base = _SANITIZE_NON_ALNUM_RE.sub("_", folded).strip("_") or "unnamed"
    else:
        base = sanitize_name(ghidra_name)

    exts = source_exts(cfg)
    ext = exts[0] if exts else ".c"
    return avoid_windows_reserved(base) + ext
