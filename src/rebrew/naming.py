"""naming.py - Shared function analysis and naming utilities.

Provides function classification (difficulty estimation,
unmatchable detection), naming conventions (filename generation, sanitization),
and data loading helpers shared across multiple CLI tools.

Shared by ``rebrew.skeleton`` and ``rebrew.todo`` to avoid circular imports.
"""

import functools
import re
from typing import TYPE_CHECKING, Any
lazy import bisect
lazy import unicodedata
lazy from collections.abc import Iterable, Mapping, Sequence
lazy from pathlib import Path

lazy import capstone

if TYPE_CHECKING:
    from rebrew.catalog import FunctionEntry

lazy from rebrew.binary.analysis import capstone_handle, is_x86_padding_bytes
lazy from rebrew.config import ProjectConfig, inventory_path_for, target_module
lazy from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.metadata.bindings import (
    iter_source_bindings,
    library_bindings_for_file,
    min_valid_va_for,
    read_source_bindings,
)
lazy from rebrew.source.discovery import iter_library_headers, iter_sources, source_exts
lazy from rebrew.utils import (
    RESERVED_WINDOWS_STEMS,
    ascii_fold_preserve_case,
    clip_span,
    fold_ident,
    preset_module_key,
    rel_display_path,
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

# Pre-compiled regex for sanitize_name (used in loops by todo/skeleton).
_SANITIZE_NON_ALNUM_RE = re.compile(r"[^a-zA-Z0-9_]")
_SANITIZE_MULTI_UNDERSCORE_RE = re.compile(r"_+")


def _blocker_delta_text(delta: int | None) -> str:
    return str(delta) if delta is not None else ""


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
    arch = cs_arch if cs_arch is not None else capstone.CS_ARCH_X86
    if binary_info is None or arch != capstone.CS_ARCH_X86:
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
    # Disassemble only the function's OWN bytes: `raw` is `max(size, 8)` long to
    # give a short prologue enough bytes to decode, and running the scan over
    # the padding let the FOLLOWING function's first instruction (e.g. `bt`)
    # mark this ordinary C function as unmatchable.
    scan = raw[:size] if size else raw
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

# Patterns for extracting byte delta from BLOCKER annotations
# Matches: "2B diff", "24B diff:", "1B diff:", "(2B diff)"
_DELTA_PATTERN_DIFF = re.compile(r"(\d+)\s*B?\s*(?:byte[s]?)?\s*diff", re.IGNORECASE)
# Matches: "XB vs YB" → delta = abs(X - Y)
_DELTA_PATTERN_VS = re.compile(r"(\d+)\s*B\s*vs\s*(\d+)\s*B", re.IGNORECASE)
#: A byte delta past 2**63 names no real function extent; checking digit
#: count first keeps ``int()`` off unbounded strings (conversion raises past
#: the interpreter limit on a hand-edited blocker annotation).
_MAX_DELTA = 2**63 - 1
_MAX_DELTA_DIGITS = len(str(_MAX_DELTA))


def _bounded_int(digits: str) -> int | None:
    """``int(digits)`` when it fits a signed 64-bit byte count, else None."""
    if len(digits) > _MAX_DELTA_DIGITS:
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

    lib_modules = cfg.library_modules if cfg else set()
    if module in lib_modules:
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


def load_data(
    cfg: ProjectConfig,
    *,
    tree: Sequence[Path] | None = None,
    metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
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

        metadata = load_metadata(metadata_root, deepcopy=False, slim=True)
    source_vas: set[int] = set()
    target_key = preset_module_key(module_name) if module_name else ""
    floor = min_valid_va_for(cfg)
    for cfile, entries in iter_source_bindings(
        iter_sources(src_dir, cfg, scanned=tree),
        target=module_name,
        metadata_dir=metadata_root,
        project_root=getattr(cfg, "root", None),
        inventory_only=True,
        function_entries=metadata,
        include_evidence=False,
    ):
        rel_name = rel_display_path(cfile, src_dir)
        for entry in entries:
            if entry.is_data:
                continue
            if entry.va < floor:
                continue
            existing[entry.va] = {
                "filename": rel_name,
                "size": str(entry.size),
                "status": entry.status,
                "module": entry.module or "",
                "kind": entry.kind or "",
                "blocker": entry.blocker,
                "blocker_delta": _blocker_delta_text(entry.blocker_delta),
                "symbol": entry.symbol,
                "source": entry.source or "",
            }
            covered_vas[entry.va] = rel_name
            if not target_key or preset_module_key(entry.module or "") == target_key:
                source_vas.add(entry.va)

    # Scan library_*.h files for identified CRT/zlib functions.  A shared tree
    # holds every target's headers, so a library row counts only when its
    # module is this target's module or one of its external_libs; another
    # target's LIBRARY binding at the same VA must not replace this target's
    # function.
    target_module_name = module_name
    own_modules = {preset_module_key(m) for m in (getattr(cfg, "external_libs", None) or ())}
    if target_module_name:
        own_modules.add(preset_module_key(target_module_name))
    for hfile in iter_library_headers(src_dir, cfg, scanned=tree):
        lib_entries = library_bindings_for_file(
            hfile, metadata_dir=metadata_root, function_entries=metadata, inventory_only=True
        )
        for entry in lib_entries:
            if entry.va < floor:
                continue
            if target_module_name and preset_module_key(entry.module or "") not in own_modules:
                continue
            existing[entry.va] = {
                "filename": hfile.name,
                "size": str(entry.size),
                "status": entry.status,
                "module": entry.module or "",
                "kind": entry.kind or "",
                "blocker": entry.blocker or "",
                "blocker_delta": _blocker_delta_text(entry.blocker_delta),
                "symbol": entry.symbol,
                "source": entry.source or "",
            }
            covered_vas[entry.va] = hfile.name
            source_vas.discard(entry.va)

    # Managed source bindings can name a .c outside reversed_dir or override a
    # migrated library header. Skip VAs already bound from in-tree sources.
    from rebrew.function_providers import compiled_source_annotations

    for entry in compiled_source_annotations(
        cfg, metadata=metadata, include_evidence=False, skip_vas=source_vas
    ):
        if entry.va < floor:
            continue
        existing[entry.va] = {
            "filename": entry.filepath,
            "size": str(entry.size),
            "status": entry.status or "STUB",
            "module": entry.module or "",
            "kind": entry.kind,
            "blocker": entry.blocker or "",
            "blocker_delta": _blocker_delta_text(entry.blocker_delta),
            "symbol": entry.symbol,
            "source": entry.source or "",
        }
        covered_vas[entry.va] = entry.filepath

    from rebrew.verify.hash import similarity_checker

    check_similarity = similarity_checker(cfg)
    for va, values in existing.items():
        row = metadata.get((values.get("module", ""), va), {})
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
            starts = {f.va for f in ghidra_funcs} | existing.keys()
            protected = existing.keys() | set(getattr(cfg, "dll_exports", {}) or {})
            filtered = []
            for func in ghidra_funcs:
                raw = None
                if (
                    func.va not in protected
                    and func.name in ("", f"fcn.{func.va:08x}")
                    and 0 < func.size < 16
                    and info.text_va
                    <= func.va
                    < func.va + func.size
                    <= info.text_va + info.text_size
                    and (func.va + func.size) % 16 == 0
                    and func.va + func.size in starts
                ):
                    raw = extract_bytes_at_va(info, func.va, func.size, trim_padding=False)
                if raw is None or len(raw) != func.size or not is_x86_padding_bytes(raw):
                    filtered.append(func)
            ghidra_funcs = filtered
    return ghidra_funcs, existing, covered_vas


def _clip_to_next_start(funcs: list[FunctionEntry], annotated: Iterable[int]) -> None:
    """Cut each inventory size at the next known function start, in place.

    A discoverer that misses a start reports the previous entry running
    through the unseen function; the start is known only from a source
    annotation.  Summing such sizes counted the neighbour's bytes twice, and
    an unmatched neighbour as matched.
    """
    starts = sorted({f.va for f in funcs}.union(annotated))
    if len(funcs) >= 4096:
        from rebrew.utils import clip_spans_batch

        clipped = clip_spans_batch(starts, [f.va for f in funcs], [max(f.size, 0) for f in funcs])
        for f, new_size in zip(funcs, clipped, strict=True):
            f.size = new_size
    else:
        for f in funcs:
            f.size = clip_span(starts, f.va, max(f.size, 0))


def inside_annotated_vas(
    funcs: list[FunctionEntry], existing: dict[int, dict[str, str]]
) -> set[int]:
    """Inventory VAs strictly inside an annotated function's span.

    Heuristic discovery emits switch arms and split bodies as
    pseudo-functions; they are not functions, so neither progress nor
    pending work.  `rebrew status` and `rebrew todo` share this rule.
    """
    from rebrew.metadata.bindings import span_contains_factory

    spans = [
        (va, va + int(s))
        for va, info in existing.items()
        if (s := str(info.get("size") or "").strip()).isdecimal()
    ]
    if not spans:
        return set()
    probes = [f.va for f in funcs if f.va not in existing]
    if not probes:
        return set()
    import sys

    if (
        len(spans) >= 4096
        and len(probes) >= 1024
        and ("numpy" in sys.modules or len(spans) >= 100_000)
    ):
        try:
            import itertools

            import numpy as np

            arr = np.fromiter(
                itertools.chain.from_iterable(spans), dtype=np.int64, count=2 * len(spans)
            ).reshape(-1, 2)
            starts = arr[:, 0]
            ends = arr[:, 1]
            valid = ends > starts
            if not np.any(valid):
                return set()
            starts = starts[valid]
            ends = ends[valid]
            order = np.argsort(starts, kind="quicksort")
            starts = starts[order]
            max_ends = np.maximum.accumulate(ends[order])
            probe_arr = np.asarray(probes, dtype=np.int64)
            idx = np.searchsorted(starts, probe_arr, side="right") - 1
            hit = (idx >= 0) & (probe_arr < max_ends[np.maximum(idx, 0)])
            return {int(v) for v in probe_arr[hit].tolist()}
        except ImportError, OverflowError, ValueError:
            pass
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
    target_module_name = preset_module_key(target_module(cfg)) if cfg else ""
    if not target_module_name:
        return existing
    libs = {preset_module_key(m) for m in (getattr(cfg, "external_libs", None) or ())}
    return {
        va: info
        for va, info in existing.items()
        if preset_module_key(info.get("module") or "") in ("", target_module_name)
        or (
            (info.get("kind") or "").upper() == "LIBRARY"
            and preset_module_key(info.get("module") or "") in libs
        )
    }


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
    modules = {preset_module_key(m) for m in (external_libs or ())}
    out: set[int] = set()
    for va, info in existing.items():
        if (info.get("kind") or "").upper() == "LIBRARY" or preset_module_key(
            info.get("module") or ""
        ) in modules:
            out.add(va)
    return out


# ---------------------------------------------------------------------------
# Naming conventions (from skeleton.py)
# ---------------------------------------------------------------------------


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
            extension(s) from ``cfg.source_ext`` when set, else ``".c"``.

    """
    src_path = Path(src_dir)
    existing: dict[int, str] = {}
    metadata_dir = cfg.metadata_dir if cfg else None
    target = target_module(cfg)
    # Load once read-only. Otherwise read_source_bindings and library_bindings_for_file
    # fingerprint the same store per source and library header.
    from rebrew.metadata.bindings import binding_conflicts
    from rebrew.metadata.data import load_data_metadata
    from rebrew.metadata.functions import load_metadata

    function_entries = (
        load_metadata(metadata_dir, deepcopy=False, slim=True) if metadata_dir else None
    )
    data_entries = load_data_metadata(metadata_dir, deepcopy=False) if metadata_dir else None
    for cfile in iter_sources(src_path, cfg):
        rel_name = rel_display_path(cfile, src_path)
        with binding_conflicts() as skipped:
            entries = read_source_bindings(
                cfile,
                target_name=target,
                metadata_dir=metadata_dir,
                project_root=getattr(cfg, "root", None),
                function_entries=function_entries,
                data_entries=data_entries,
            )
        # A record whose source names another function is skipped by the read, but its
        # address stays covered: nothing may generate or identify a second function there.
        for module, va in skipped:
            if module == target and va >= min_valid_va_for(cfg):
                existing[va] = rel_name
        for entry in entries:
            if entry.is_data:
                continue
            if entry.va < min_valid_va_for(cfg):
                continue
            existing[entry.va] = rel_name

    # Scan library_*.h files for identified CRT/zlib functions (plus the
    # project's shared root when cfg says this directory is the target tree).
    for hfile in iter_library_headers(src_path, cfg):
        lib_entries = library_bindings_for_file(
            hfile,
            metadata_dir=metadata_dir,
            function_entries=function_entries,
            project_root=getattr(cfg, "root", None),
        )
        for entry in lib_entries:
            if entry.va < min_valid_va_for(cfg):
                continue
            existing[entry.va] = hfile.name

    # Managed rows may name a .c outside reversed_dir (vendored zlib).
    # Status already treats those as covered. Skeleton must too, or a batch
    # generates a stub and overwrites the library identity.
    if cfg is not None:
        from rebrew.function_providers import compiled_source_annotations

        floor = min_valid_va_for(cfg)
        for entry in compiled_source_annotations(cfg):
            if entry.va < floor:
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
        return Path(name).suffix.casefold() not in (".h", ".hpp")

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
    ghidra_name = unicodedata.normalize("NFC", ghidra_name)
    if ghidra_name.startswith("FUN_"):
        # Convert FUN_<hex> prefix to func_<hex>, then fall through to the
        # shared pipeline so the remainder gets the same guarantees (no
        # consecutive underscores, leading-digit guard, 64-char cap).
        ghidra_name = "func_" + ghidra_name[4:].lower()
    folded = ascii_fold_preserve_case(ghidra_name.replace("ß", "ss").replace("ẞ", "SS"))
    name = _SANITIZE_NON_ALNUM_RE.sub("_", folded)
    name = _SANITIZE_MULTI_UNDERSCORE_RE.sub("_", name)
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
    comma-separated list for mixed C/C++ projects — skeletons always use the
    first extension as the canonical one).  The base is additionally guarded
    against Windows reserved device basenames (``aux`` -> ``aux_.c``): those
    names cannot be created on Windows, so a project generated on Linux would
    not even check out there.
    """
    # sanitize_name already converts FUN_<hex> to func_<hex> and strips
    # path-hostile characters, so the result is always a safe filename.
    # A user-supplied custom name gets the same character restriction so
    # it cannot carry path separators or dots into the output path.
    if custom_name:
        folded = ascii_fold_preserve_case(
            unicodedata.normalize("NFC", custom_name).replace("ß", "ss").replace("ẞ", "SS")
        )
        base = _SANITIZE_NON_ALNUM_RE.sub("_", folded).strip("_") or "unnamed"
    else:
        base = sanitize_name(ghidra_name)

    exts = source_exts(cfg)
    ext = exts[0] if exts else ".c"
    return avoid_windows_reserved(base) + ext
