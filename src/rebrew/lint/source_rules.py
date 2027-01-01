"""C source, body, style, comment-stripping, assembly, and per-file lint rules."""

import logging
import re
import threading
from pathlib import Path
lazy import bisect
lazy from collections.abc import Callable, Iterable, Iterator
lazy from typing import Any

from rebrew.lint.metadata_rules import (
    METADATA_TO_FOUND,
    UNCLAIMED_STATUSES,
    LintResult,
    MissingSection,
    block_defines,
    check_config_rules,
    check_E001_kind,
    check_E002_va,
    check_E004_status_value,
    check_E008_size_value,
    check_E013_duplicate_va,
    check_E015_kind_consistency,
    check_E017_contradictory,
    check_format_errors,
    check_W005_blocker,
    check_W006_source,
    check_W015_va_case,
    check_W016_section,
    check_W018_cflags,
    check_W037_data_definition,
)
lazy import rebrew.metadata.bindings as _bindings
lazy from rebrew.c_syntax.conditionals import (
    compile_condition,
    inactive_spans,
    mask_commented_macros,
)
lazy from rebrew.c_syntax.parser import (
    PREPROC_BRANCH_TYPES,
    blank_top_level_bodies,
    find_c_function_definitions,
    find_declarator_identifier,
    find_extern_variables,
    find_function_name_in_node,
    iter_c_nodes,
    mask_msvc_syntax,
    msvc_asm_spans,
    parse_c_source,
)
lazy from rebrew.c_syntax.parser import recall_source_value as _recall_source_value
lazy from rebrew.compiler.overrides import resolve_compile_overrides_cached
lazy from rebrew.config import (
    DEFAULT_LINT_MAX_LINE_LENGTH,
    ProjectConfig,
    inventory_path_for,
    load_config,
)
lazy from rebrew.data.ownership import cached_parse_link_map
lazy from rebrew.metadata.anchors import metadata_comments, parse_address_anchors
lazy from rebrew.metadata.bindings import (
    DATA_KINDS,
    MIN_VALID_VA,
    SourceBinding,
    file_backed_by_metadata,
    function_rows_for_file,
    min_valid_va_for,
    strict_bindings,
)
lazy from rebrew.metadata.data import data_rows_for_path, load_data_metadata
lazy from rebrew.metadata.functions import canonical_status, load_metadata
lazy from rebrew.metadata.source_provenance import (
    definition_spans,
    definition_versions,
    function_definition_hashes,
    load_source_provenance,
)
lazy from rebrew.source.discovery import fold_suffix
lazy from rebrew.utils import (
    last_change_ns,
    names_library,
    preset_module_key,
    read_source_bytes_text,
    read_source_text,
    rel_display_path,
    resolved_path,
    split_source_lines,
    try_parse_int,
)
lazy from rebrew.utils import (
    posix_child as _posix_child,
)
lazy from rebrew.workspace.names import is_placeholder_name
lazy from rebrew.workspace.status import MATCHED_STATUSES

__all__ = [
    "DATA_SECTION_NAMES",
    "MSVC6_SP5_PROFILES",
    "FoldedLinkFunctions",
    "build_function_index",
    "check_E023_naked_asm",
    "check_W020_asm_dump",
    "check_W021_duplicate_globals",
    "check_W022_zero_init_bss",
    "check_W023_default_func_names",
    "check_W028_stale_annotation",
    "check_W030_va_order",
    "check_body_rules",
    "check_style_rules",
    "data_section_names_for",
    "documented_assembly_spans",
    "folded_link_functions",
    "function_containing_va",
    "lazy_metadata_entries",
    "lint_file",
    "retired_leftover",
    "source_headers",
    "staleness_fix",
    "strip_all",
    "strip_c_comments_strings",
]

log = logging.getLogger(__name__)

# Event scanning for strip_c_comments_strings: the characters that can change
# state, per state.  Ordinary runs between events are copied as bulk slices;
# the per-character loop this replaced was ~70% of batch-lint CPU.
_STRIP_CODE_RE = re.compile(r"""["'/]""")
_STRIP_BLOCK_RE = re.compile(r"\*/")
_STRIP_STR_RE = re.compile(r"""[\\"]""")
_STRIP_CHR_RE = re.compile(r"""[\\']""")
_STRIP_CODE, _STRIP_BLOCK, _STRIP_STR, _STRIP_CHR = range(4)

_SNAKE_CASE_RE = re.compile(r"[a-z_][a-z0-9_]*")
_CAMEL_CASE_RE = re.compile(r"[a-z][a-zA-Z0-9]*")

#: Pascal sources, which tree-sitter-c misreads. Any other configured suffix is C or C++.
_PASCAL_SUFFIXES: frozenset[str] = frozenset({".pas", ".pp", ".dpr", ".dpk", ".lpr"})


def _is_c_source(filepath: Path, syntax: Any = None) -> bool:
    """Whether the C syntax and convention checks apply to *filepath*."""
    if getattr(syntax, "style", None) == "delphi":
        return False
    return fold_suffix(filepath.suffix) not in _PASCAL_SUFFIXES


#: Identifier immediately followed by ``(``: one scan tallies every
#: ``name(`` occurrence for the ``#if`` gate in ``lint_file``.
_IDENT_CALL_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\(")

#: W022 exemption set per loaded data-metadata document, and the document
#: itself pinned so a freed entry's ``id`` is never reused as a live key.
DATA_SECTION_NAMES: dict[int, frozenset[str]] = {}
_DATA_SECTION_NAMES_OWNER: dict[int, dict[tuple[str, int], dict[str, Any]]] = {}
_DATA_SECTION_NAMES_MAX = 4
# The owner hit, the two eviction clears, and the two stores are one
# check-then-act over two parallel dicts: the same discipline as
# ``rebrew.metadata.bindings._metadata_file_index``.  Held only for the dict work; the name
# set is built outside it.
_DATA_SECTION_NAMES_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# Function index and VA staleness / ordering checks
# ---------------------------------------------------------------------------


def function_containing_va(
    spans: list[tuple[int, int, str]], va: int
) -> tuple[int, int, str] | None:
    """Return the ``(start, end, name)`` span containing *va*, or None.

    ``spans`` is a list sorted by start.  A span whose *start* equals *va*
    is NOT a "contains" — the caller already established that *va* is not a
    function start, so only strictly-inside hits qualify (a moved/merged
    annotation now points into the body of a different function).  A shorter
    span nested in a longer one does not hide the outer tail.
    """
    if not spans or va <= spans[0][0]:
        return None
    # bisect the span tuples themselves against (va, +inf, ""): the second and
    # third elements only break ties at an exact start match, so the probe
    # lands on the last span whose start is <= va, as a starts list did.
    idx = bisect.bisect_right(spans, (va, float("inf"), "")) - 1
    # The latest start is not enough: a shorter span nested in a longer one
    # hides the outer tail. Walk back to the nearest span that still covers va.
    while idx >= 0:
        start, end, name = spans[idx]
        if start < va < end:
            return (start, end, name)
        idx -= 1
    return None


def build_function_index(cfg: ProjectConfig) -> tuple[set[int], list[tuple[int, int, str]]] | None:
    """Build ``(starts, spans)`` from the target's function list, or None.

    ``starts`` is the set of function-start VAs; ``spans`` is the sorted
    ``(start, end, name)`` list used to detect annotations that fell inside
    another function after a move/merge.  Returns None when the list is
    missing or empty — the W028 check is then silent (nothing to check
    against), matching the old doctor behavior.
    """
    from rebrew.catalog import cached_function_list

    funcs = cached_function_list(cfg)
    if not funcs:
        return None
    starts: set[int] = set()
    spans: list[tuple[int, int, str]] = []
    min_va = min_valid_va_for(cfg)
    for f in funcs:
        va = try_parse_int(f.get("va"))
        if va is None:
            continue
        # 16-bit DOS targets address code from segment 0, so VA 0 is legitimate
        # there (min_valid_va_for returns 0); dropping it fired a false W028 on
        # a legitimate function at VA 0.
        if va < min_va:
            continue
        starts.add(va)
        spans.append(
            (va, va + max(try_parse_int(f.get("size", 0) or 0) or 0, 1), str(f.get("name", "")))
        )
    spans.sort()
    return starts, spans


def staleness_fix(cfg: ProjectConfig | None) -> str:
    """Pick a staleness fix hint from which artifact is newer.

    Stale annotations have two very different causes: the target binary was
    replaced (refresh the function inventory), or the annotations moved / the inventory
    no longer reflects the target (re-annotate) — recommending ``rebrew
    intake`` for the second case is wrong.  The binary's last change time
    against the list's mtime is a cheap proxy: a binary newer than the list
    means it plausibly changed after the list was written; a list at least as
    new as the binary means the binary cannot have changed since, so the
    bindings (or a list regenerated from a different binary, e.g. a rebuild)
    are at fault.  Falls back to a cause-neutral message when either file's
    timestamp is unavailable.
    """
    binary_newer: bool | None = None
    try:
        bin_path = Path(str(getattr(cfg, "target_binary", "")))
        rev_dir = getattr(cfg, "reversed_dir", None)
        inv_path = inventory_path_for(rev_dir, cfg) if rev_dir else None
        if inv_path is not None and bin_path.is_file() and inv_path.is_file():
            # Nanosecond timestamps: second-granularity mtimes tie when a
            # rebuild and inventory refresh land in the same wall-clock second
            # (common on scripts / coarse Docker volume clocks), and the
            # binary's change time catches a rebuild that restored its mtime.
            binary_newer = last_change_ns(bin_path.stat()) > inv_path.stat().st_mtime_ns
    except OSError:
        binary_newer = None

    annotate = "re-annotate the moved functions ('rebrew skeleton <new_va>' or edit the bound VA)"
    if binary_newer is True:
        return (
            "The target binary is newer than the function inventory; it likely changed: "
            "re-run 'rebrew intake' / 'rebrew binary functions' to refresh it, then " + annotate
        )
    if binary_newer is False:
        return (
            "The function inventory is as new as the target binary, so the binary did not "
            "change: " + annotate + ". If the inventory was regenerated from a different "
            "binary (e.g. a rebuilt artifact) instead of the target, regenerate it "
            "from the target"
        )
    return (
        "The function inventory no longer matches these annotations: if the target binary "
        "changed, re-run 'rebrew intake' / 'rebrew binary functions' to refresh it; "
        "otherwise " + annotate + " (or regenerate the inventory if it was built from a "
        "different binary, e.g. a rebuilt artifact)"
    )


def check_W028_stale_annotation(
    result: LintResult,
    va_int: int,
    module: str,
    cfg: ProjectConfig | None,
    function_index: tuple[set[int], list[tuple[int, int, str]]] | None,
    status: str = "",
    metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> None:
    """Warn when a FUNCTION/STUB kind VA matches no function start (W028).

    A stale FUNCTION/STUB metadata binding has a VA that
    no longer corresponds to a function in the current binary.  After a
    binary update or a re-discovery the function either moved — the binding
    now points *inside* another function's span — or was removed (no
    function at that VA).  Either way ``rebrew test``/``verify`` compile
    against the wrong bytes and status/todo keep reporting phantom
    functions.

    Use the inventory from ``rebrew binary functions`` or ``rebrew intake`` as
    discovery evidence. Skip matched bindings and cases where the enclosing
    inventory span merges an adjacent function with a known metadata extent.
    Only FUNCTION/STUB bindings for the selected module are checked. An
    unavailable inventory produces no W028 warnings.
    """
    if function_index is None:
        return
    target_module_name = getattr(cfg, "module", None) if cfg is not None else None
    if target_module_name and module and module != target_module_name:
        return  # another target's module — E012 already flags the module
    starts, spans = function_index
    if va_int in starts:
        return
    # A byte-matched annotation outranks the inventory.  The inventory comes
    # from heuristic discovery (rizin + a capstone sweep), which merges
    # adjacent functions when the boundary is only `ret` + alignment padding;
    # EXACT/RELOC means this VA already compiled and compared byte-for-byte
    # against the target there, which is strictly stronger evidence than a
    # sweep's guess.  Warning on those is a false positive that cannot be
    # actioned -- "re-annotate the bound VA" would break a matched function.
    # guild-rebrew hit 15 of these at once, including an EXACT row whose
    # supposed host was split from it by `ret; nop; nop` at 0x1000d92d.
    if status.upper() in MATCHED_STATUSES:
        return
    host = function_containing_va(spans, va_int)
    # The same merge, shown by the annotations themselves: the host's start is
    # an annotated function whose SIZE ends at or before this binding, so the
    # two annotations tile the host's range and discovery joined them.
    if host is not None and metadata is not None:
        host_size = try_parse_int(metadata.get((module, host[0]), {}).get("size") or 0) or 0
        if host_size and host[0] + host_size <= va_int:
            return
    # Append the staleness fix hint only to the first stale address in the
    # file: repeating it per binding would drown the signal.
    hint = staleness_fix(cfg) if not any(c == "W028" for _, c, _ in result.warnings) else ""
    if host is not None:
        result.warning(
            result.binding_line,
            "W028",
            f"annotation VA 0x{va_int:x} points inside function "
            f"'{host[2] or 'a function'}' (moved/merged): re-annotate the "
            "bound VA or refresh the function inventory ('rebrew binary functions')" + hint,
        )
    else:
        result.warning(
            result.binding_line,
            "W028",
            f"annotation VA 0x{va_int:x} has no function in the current "
            "function inventory (removed or shifted); re-annotate the bound VA "
            "or refresh the function inventory ('rebrew binary functions')" + hint,
        )


type FoldedLinkFunctions = dict[tuple[str, int, str], tuple[str, int]]


def folded_link_functions(cfg: ProjectConfig | None) -> FoldedLinkFunctions:
    """Index colocated function symbols and their selected object in raw link maps."""
    if cfg is None:
        return {}
    targets = [cfg]
    for name in getattr(cfg, "all_targets", ()):
        if name != cfg.target_name:
            try:
                targets.append(load_config(root=cfg.root, target=name))
            except KeyError, OSError, ValueError:
                continue
    evidence: FoldedLinkFunctions = {}
    for target in targets:
        image = getattr(target, "raw_link", None)
        if image is None:
            continue
        link_map = image.with_suffix(".map")
        try:
            built_at = min(image.stat().st_mtime_ns, link_map.stat().st_mtime_ns)
            config = target.root / "rebrew-project.toml"
            if config.is_file() and last_change_ns(config.stat()) > built_at:
                continue
            rows, _ = cached_parse_link_map(link_map, image=image)
        except OSError, ValueError:
            continue
        owners: dict[tuple[int, str], set[str]] = {}
        names: dict[tuple[int, str], set[str]] = {}
        for row in rows:
            if not row.is_function:
                continue
            owner = row.object.casefold()
            owners.setdefault((row.va, row.name), set()).add(owner if not row.library else "")
            if owner and not row.library:
                names.setdefault((row.va, owner), set()).add(row.name)
        module = preset_module_key(target.module)
        for (va, owner), aliases in names.items():
            if len(aliases) > 1:
                for symbol in aliases:
                    if owners[va, symbol] == {owner}:
                        evidence[module, va, symbol] = (owner, built_at)
    return evidence


def _conditional_definition_lines(
    source: str,
    lines: list[str],
    definitions: list[tuple[str, int]],
    bindings: list[SourceBinding],
    anchors: dict[tuple[str, int], int],
    cfg: ProjectConfig | None,
) -> dict[tuple[str, int], int]:
    """Resolve repeated names using an exact anchor or the binding's target."""
    candidates: dict[str, list[int]] = {}
    for name, line in definitions:
        candidates.setdefault(name, []).append(line)
    repeated = {name for name, found in candidates.items() if len(found) > 1}
    if not repeated:
        return {}
    affected = [binding for binding in bindings if binding.is_function and binding.name in repeated]
    resolved: dict[tuple[str, int], int] = {}
    pending = []
    for binding in affected:
        key = (preset_module_key(binding.module), binding.va)
        explicit = anchors.get(key, 0)
        resolved[key] = explicit if explicit in candidates[binding.name] else 0
        if not resolved[key]:
            pending.append(binding)
    if not pending or cfg is None:
        return resolved

    targets = {preset_module_key(cfg.module): cfg}
    if any(preset_module_key(binding.module) not in targets for binding in pending):
        for target_name in cfg.all_targets:
            if target_name != cfg.target_name:
                target = load_config(cfg.root, target=target_name)
                targets[preset_module_key(target.module)] = target
    flags: dict[str, list[str]] = {}
    for binding in bindings:
        if binding.cflags:
            flags.setdefault(preset_module_key(binding.module), []).append(binding.cflags)
    compiled: dict[str, list[str]] = {}
    for binding in pending:
        module = preset_module_key(binding.module)
        target = targets.get(module)
        if target is None:
            continue
        if module not in compiled:
            compiled[module] = _compiled_lines(
                lines, source, compile_condition(target, flags.get(module, ()))
            )
        active = [line for line in candidates[binding.name] if compiled[module][line - 1]]
        if len(active) == 1:
            resolved[module, binding.va] = active[0]
    return resolved


def check_W030_va_order(result: LintResult, all_headers: list[Any], lines: list[str]) -> None:
    """Warn when a module's FUNCTION/STUB definitions do not ascend by VA (W030).

    The linker lays out a translation unit's functions in source order, so a
    definition placed above a lower-VA one links at the wrong address and
    displaces every function between them.  Bindings with only comments or
    blank lines between them share one body (identical copies at several VAs)
    and count as one definition, placed by its lowest VA.  Each module is
    checked on its own: a binding for another build carries that build's VA.
    """
    if len(all_headers) < 2:
        return
    groups: list[dict[str, tuple[int, int]]] = []
    prev_line = -1
    prev_definition = 0
    for found_keys, _flags in all_headers:
        if found_keys.get("KIND", "") not in ("FUNCTION", "STUB"):
            continue
        def_str = found_keys.get("_DEFINITION_LINE", "0")
        if def_str == "0":
            continue
        definition = int(def_str)
        if not definition:
            continue
        try:
            va = int(found_keys.get("VA", ""), 16)
        except ValueError:
            continue
        line = int(found_keys.get("_LINE", "1"))
        if definition and prev_definition:
            separate = definition != prev_definition
        elif prev_line >= 0:
            separate = any(
                t.strip() and not t.lstrip().startswith("//") for t in lines[prev_line : line - 1]
            )
        else:
            separate = True
        if not groups or separate:
            groups.append({})
        mod = found_keys.get("MODULE", "")
        cur = groups[-1].get(mod)
        groups[-1][mod] = (va, line) if cur is None else (min(va, cur[0]), cur[1])
        prev_line = line
        prev_definition = definition
    highest: dict[str, int] = {}
    for group in groups:
        for mod, (va, line) in group.items():
            prev = highest.get(mod)
            if prev is not None and va < prev:
                result.warning(
                    line,
                    "W030",
                    f"{mod} 0x{va:x} is defined after {mod} 0x{prev:x}: the linker places "
                    "functions in source order, so move this definition above the "
                    "higher-VA one",
                )
            highest[mod] = va if prev is None else max(prev, va)


# ---------------------------------------------------------------------------
# Assembly provenance, naked/asm-dump, globals, comments, and style checks
# ---------------------------------------------------------------------------


def documented_assembly_spans(
    source: str,
    filepath: Path,
    target_modules: Iterable[str] | None,
    metadata_dir: Path,
    *,
    preloaded_provenance: dict[str, list[Any]] | None = None,
    relative_path: str | None = None,
) -> list[tuple[int, int]]:
    """Byte spans of the definitions whose original assembly is documented and current.

    A ``source document-assembly`` record only exempts assembly while the
    recorded definition hash still matches the file, so editing the body
    invalidates the exemption.

    Evidence is looked up for every module that claims a row in this file, not
    only the module of the target being linted.  A unified source tree holds
    files annotated for one target while `rebrew lint --all-targets` lints the
    others, and the evidence belongs to the file, not to the lint target.
    """
    if preloaded_provenance is not None and not preloaded_provenance:
        return []
    folded = {preset_module_key(str(module)) for module in (target_modules or set()) if module}
    if not folded:
        return []
    try:
        if relative_path is not None:
            if relative_path == ".." or relative_path.startswith("../"):
                return []
            relative = relative_path
        else:
            relative = resolved_path(filepath).relative_to(resolved_path(metadata_dir)).as_posix()
        if preloaded_provenance is not None:
            candidates = preloaded_provenance.get(relative, ())
            records = [record for record in candidates if record.module in folded]
        else:
            records = [
                record
                for record in load_source_provenance(metadata_dir)
                if record.file == relative and record.module in folded
            ]
        if not records:
            return []
        reviewed = {(record.symbol, record.source_hash) for record in records}
        spans = definition_spans(source)
        return [
            spans[name][index][:2]
            for name, versions in definition_versions(source).items()
            for index, version in enumerate(versions)
            if (name, version) in reviewed
        ]
    except OSError, ValueError, ImportError:
        # The batch artifact check reports unusable records; they never exempt assembly.
        return []


def lazy_metadata_entries(cfg: Any, filepath: Path) -> dict[tuple[str, int], dict[str, Any]] | None:
    """Function rows for one file's metadata directory, or None when unavailable."""
    try:
        from rebrew.metadata.functions import resolve_metadata_dir

        directory = resolve_metadata_dir(cfg.metadata_dir if cfg else filepath.parent)
        return load_metadata(directory, deepcopy=False)
    except OSError, ValueError:
        # WARNING, not DEBUG (dropped by default): lint treating unreadable
        # metadata as empty would silently skip every metadata rule for the
        # file. The None answer stands; callers already handle it.
        log.warning(
            "metadata rows unavailable for %s; lint rules needing metadata skipped",
            filepath,
            exc_info=True,
        )
        return None


def retired_leftover(
    filepath: Path,
    entries: dict[tuple[str, int], dict[str, Any]],
    metadata_dir: Path,
    project_root: Path,
) -> bool:
    """True when every anchor was retired from a different file, by name.

    The path-keyed INACTIVE check cannot follow a source file that was moved,
    so a reorganised tree would report each retired leftover as an unbound
    definition. Matching the retired claim's definition name keeps the check
    to reviewed history instead of guessing from content.
    """
    from rebrew.metadata.binding_history import retired_source_elsewhere

    try:
        source, _encoding = read_source_text(filepath)
    except OSError:
        return False
    from rebrew.c_syntax.parser import find_c_function_definitions
    from rebrew.config import address_comments_for_file

    syntax = address_comments_for_file(filepath, project_root=project_root)
    try:
        anchors = parse_address_anchors(source, syntax=syntax)
    except ValueError:
        # A malformed anchor is a lint error (the caller records E001), not a
        # retired leftover; never let the history probe crash the lint.
        return False
    if anchors:
        for anchor in anchors:
            entry = entries.get((preset_module_key(anchor.module), anchor.va))
            if entry is None:
                return False
            if not retired_source_elsewhere(
                entry, anchor.name, filepath, metadata_dir, project_root
            ):
                return False
        return True
    # An anchor-free leftover is recognised by the definitions it still holds:
    # each name must be one a reviewed change retired from a different file.
    # One batched pass over the history rows answers every definition;
    # asking per definition re-validated each row's history and re-resolved
    # each retired path per name.
    definitions = (
        [name for name, _line in find_c_function_definitions(source)]
        if _is_c_source(filepath, syntax)
        else []
    )
    if not definitions:
        # A comment-only leftover has no definitions. Use its retired claim
        # name to recognise it.
        from rebrew.metadata.binding_history import validate_binding_history

        for entry in entries.values():
            for event in validate_binding_history(entry.get("binding_history", [])):
                previous = event.get("previous") or {}
                previous_file = str(previous.get("file") or "")
                if previous_file and Path(previous_file).name == filepath.name:
                    return True
        return False
    from rebrew.metadata.binding_history import retired_names_elsewhere

    return retired_names_elsewhere(
        entries, metadata_dir, project_root, filepath, definitions
    ) == set(definitions)


_BLANK_KEEP_LF = bytes(10 if b == 10 else 32 for b in range(256))


def check_E023_naked_asm(
    result: LintResult,
    lines: list[str],
    code_lines: list[str],
    claimed_statuses: set[str] | None = None,
    documented: list[tuple[int, int]] | None = None,
    *,
    strip_line: Callable[[str, bool], tuple[str, bool]] | None = None,
) -> None:
    """Flag whole-function ``__declspec(naked)`` + ``__asm`` dumps (E023).

    *code_lines* is the shared ``strip_all`` view of *lines*; the raw
    *lines* are still read by the padding checks below, which inspect
    literal source text.  A definition whose original assembly is documented
    with ``rebrew source document-assembly`` is exempt: whole-function asm is
    then evidenced reconstruction, not a decompilation shortcut.

    ``__declspec(naked)`` is only allowed for *minor padding* (1-2 alignment
    ``nop``/``int3`` bytes, e.g. ``_emit 0x90`` / ``_emit 0xCC`` or
    ``__asm nop``).  A whole-function naked body pasted from disassembly is
    not a decompilation and must be flagged as an error.

    Heuristic: a naked function whose asm body exceeds minor padding — more
    than 2 ``__asm``/``_emit`` lines, or any ``_emit`` byte that is not
    padding (``0x90``/``0xCC``) / non-nop mnemonic — is a whole-function
    dump and earns E023.  1-2 nops for alignment are tolerated silently.
    """
    if documented:
        source = "\n".join(lines)
        raw_source = bytearray(source.encode("utf-8", errors="surrogateescape"))
        for start, end in documented:
            raw_source[start:end] = raw_source[start:end].translate(_BLANK_KEEP_LF)
        code_lines = strip_all(
            raw_source.decode("utf-8", errors="surrogateescape").split("\n"), strip_line=strip_line
        )

    # Find the naked declaration in CODE.  The naive
    # `startswith("//")/"/*"/"*"` filter let the interior of a block comment
    # through (a commented-out body whose lines lack a leading `*`), reporting
    # a naked declaration that is not in the source at all.
    has_naked = False
    naked_line = 0
    for idx, code in enumerate(code_lines, start=1):
        if "__declspec(naked)" in code or "__declspec( naked" in code:
            has_naked = True
            naked_line = idx
            break
    if not has_naked:
        return
    source = "\n".join(code_lines)
    raw = source.encode("utf-8", errors="surrogateescape")
    spans = msvc_asm_spans(source)
    assembly = [raw[start:end].decode("utf-8", errors="surrogateescape") for start, end in spans]
    if not assembly:
        assembly = [code for code in code_lines if "_emit" in code]
    payloads: list[list[str]] = []
    for block in assembly:
        for line in split_source_lines(block):
            # C comments/strings are already stripped; ';' starts an asm comment.
            payload = line.lower().split(";", 1)[0]
            payload = payload.replace("__asm", " ").replace("_asm", " ")
            words = payload.replace("{", " ").replace("}", " ").split()
            if words and words[0].endswith(":"):
                words = words[1:]
            if words:
                payloads.append(words)
    if not payloads:
        return

    padding_count = 0
    padding_only = True
    for words in payloads:
        i = 0
        while i < len(words):
            if words[i] == "nop":
                i += 1
            elif words[i : i + 2] in (
                ["int", "3"],
                ["_emit", "0x90"],
                ["_emit", "0xcc"],
                ["__emit", "0x90"],
                ["__emit", "0xcc"],
            ):
                i += 2
            else:
                padding_only = False
                break
            padding_count += 1
        if not padding_only:
            break
    if padding_only and padding_count <= 2:
        return

    claimed = sorted((claimed_statuses or set()) - UNCLAIMED_STATUSES)
    suffix = f" but STATUS claims {', '.join(claimed)}" if claimed else ""
    result.error(
        naked_line,
        "E023",
        f"whole-function __declspec(naked) + __asm/__emit is not allowed{suffix}; "
        "naked asm is only for minor padding (1-2 alignment bytes: nop / _emit 0x90 / 0xCC); "
        "decompile the function to C instead",
    )


_DS_TO_FOUND: tuple[tuple[str, str], ...] = (
    ("size", "SIZE"),
    ("section", "SECTION"),
    ("note", "NOTE"),
)


def _compiled_lines(
    code_lines: list[str], source: str, condition: tuple[dict[str, str], set[str]]
) -> list[str]:
    """*code_lines* with the lines blank that ``#if`` removes under *condition*."""
    if "#" not in source:
        return code_lines
    raw = source.encode("utf-8", errors="surrogateescape")
    spans = inactive_spans(raw, *condition)
    if not spans:
        return code_lines
    compiled = list(code_lines)
    cursor = 0
    line_no = 0
    total = len(compiled)
    for start, end in spans:
        first = line_no + raw.count(b"\n", cursor, start)
        raw_last = first + raw.count(b"\n", start, end)
        last = min(raw_last, total)
        compiled[first:last] = [""] * (last - first)
        cursor = end
        line_no = raw_last
    return compiled


MSVC6_SP5_PROFILES = frozenset({"msvc-6.0-sp5", "msvc-6.0-sp5-pp"})


def _assembly_compile_condition(
    cfg: ProjectConfig | None,
    filepath: Path,
    source: str,
    rows: list[dict[str, Any]],
    module: str,
) -> tuple[dict[str, str], set[str]]:
    flags = [str(row.get("cflags") or "") for row in rows]
    profile = getattr(cfg, "compiler_profile", "")
    if "__clang__" in source and profile in MSVC6_SP5_PROFILES:
        contexts = [
            resolve_compile_overrides_cached(
                cfg, filepath.parent, row.get("toolchain"), row.get("cflags"), module
            )
            for row in rows or [{}]
        ]
        flags.extend(cflags for _, cflags in contexts)
        if all((toolchain or profile) in MSVC6_SP5_PROFILES for toolchain, _ in contexts):
            return compile_condition(cfg, flags, known_undefined=("__clang__",))
        defines, undefined = compile_condition(cfg, flags)
        undefined.discard("__clang__")
        return defines, undefined
    return compile_condition(cfg, flags)


_MACRO_DIRECTIVE = re.compile(r"\s*#\s*(define|undef)\s+([A-Za-z_]\w*)(\(?)")
_WORD = re.compile(r"[A-Za-z_]\w*")


def _assembly_text(code: str, macros: dict[str, tuple[bool, str]]) -> str:
    """The assembly in *code* or in a macro that it uses, else an empty string.

    *macros* maps a name to whether it takes arguments and to its text. A macro
    with arguments expands only before ``(``, which the next line can hold.
    """
    pending = [code]
    seen: set[str] = set()
    while pending:
        text = pending.pop()
        if "__asm" in text or "_emit" in text:
            return text
        for word in _WORD.finditer(text) if macros else ():
            name = word[0]
            if name in macros and name not in seen:
                takes_arguments, body = macros[name]
                rest = text[word.end() :].lstrip()
                if not takes_arguments or not rest or rest[0] in "(\\":
                    seen.add(name)
                    pending.append(body)
    return ""


def check_W020_asm_dump(
    result: LintResult,
    code_lines: list[str],
    source: str,
    rows: list[tuple[str, int, dict[str, Any]]],
    headers: list[tuple[dict[str, str], dict[str, bool]]],
    target_module_name: str | None,
    filepath: Path,
    metadata_dir: Path,
    *,
    preloaded_provenance: dict[str, list[Any]] | None = None,
    relative_path: str | None = None,
    provenance_hashes_cache: dict[str, dict[str, str]] | None = None,
    condition: tuple[dict[str, str], set[str]] | None = None,
) -> None:
    """Warn once per undocumented assembly function, using its own target rows.

    A byte match alone does not establish original assembly provenance.
    Documented partial assembly can match bytes; its blocker suppresses only
    that definition. Naked assembly is handled by E023. Assembly in a macro
    belongs to the definitions that use the macro. *condition* selects the
    target's definition where branches define one name several times. It has no
    flags of single functions, as in ``source document-assembly`` and W031.
    """
    if not any("__asm" in code or "_emit" in code for code in code_lines):
        return
    from rebrew.source.c_rename import c_name_from_symbol

    target_key = preset_module_key(target_module_name) if target_module_name else ""
    selected_rows = [
        row for module, _, row in rows if not target_key or preset_module_key(module) == target_key
    ]
    function_headers = [
        keys for keys, _ in headers if keys.get("KIND") in {"FUNCTION", "LIBRARY", "STUB"}
    ]
    if (
        target_key
        and (rows or function_headers)
        and not selected_rows
        and not any(
            preset_module_key(keys.get("MODULE", "")) == target_key for keys in function_headers
        )
    ):
        return
    definitions: list[tuple[int, int, str]] = []
    parsed = b""
    try:
        parseable = mask_commented_macros(source)
        cached_skeleton = (
            blank_top_level_bodies(parseable)
            if len(parseable) > 1024
            else _recall_source_value("skeleton_memo", parseable)
        )
        parse_input = cached_skeleton if isinstance(cached_skeleton, str) else parseable
        tree, parsed = parse_c_source(mask_msvc_syntax(parse_input))
        if parse_input is not parseable and tree.root_node.has_error:
            tree, parsed = parse_c_source(mask_msvc_syntax(parseable))
    except ImportError:
        tree = None
    pending = [tree.root_node] if tree is not None else []
    while pending:
        node = pending.pop()
        if node.type == "function_definition":
            declarator = node.child_by_field_name("declarator")
            name = find_function_name_in_node(declarator, parsed) if declarator else None
            definitions.append((node.start_point[0] + 1, node.end_point[0] + 1, name or ""))
        else:
            pending.extend(reversed(node.named_children))
    definitions.sort()
    documented: set[str] = set()
    if target_module_name and (preloaded_provenance is None or preloaded_provenance):
        try:
            if relative_path is not None:
                if relative_path == ".." or relative_path.startswith("../"):
                    raise ValueError("outside metadata_dir")
                relative = relative_path
            else:
                relative = (
                    resolved_path(filepath).relative_to(resolved_path(metadata_dir)).as_posix()
                )
            source_records = (
                preloaded_provenance.get(relative, ())
                if preloaded_provenance is not None
                else load_source_provenance(metadata_dir)
            )
            records = [
                record
                for record in source_records
                if record.file == relative and record.module == target_key
            ]
            if records:
                if provenance_hashes_cache is not None and relative in provenance_hashes_cache:
                    hashes = provenance_hashes_cache[relative]
                else:
                    hashes = function_definition_hashes(source, condition)
                    if provenance_hashes_cache is not None:
                        provenance_hashes_cache[relative] = hashes
            else:
                hashes = {}
            documented = {r.symbol for r in records if hashes.get(r.symbol) == r.source_hash}
        except OSError, ValueError, ImportError:
            # The batch artifact check reports unusable records; they never exempt assembly.
            pass
    # Index rows by both name spellings once: the per-definition scan below
    # re-derived ``c_name_from_symbol`` for every row of every definition.
    rows_by_name: dict[str, list[dict[str, Any]]] = {}
    for _, _, row in rows:
        spellings = {row.get("name"), c_name_from_symbol(str(row.get("symbol") or ""))}
        for spelling in spellings:
            if spelling:
                rows_by_name.setdefault(spelling, []).append(row)
    selected_ids = {id(row) for row in selected_rows}
    definition_starts = [definition[0] for definition in definitions]
    sorted_fn_headers = sorted(
        ((int(keys.get("_LINE", "0")), keys) for keys in function_headers), key=lambda item: item[0]
    )
    fn_header_lines = [line_no for line_no, _ in sorted_fn_headers]
    seen: set[int] = set()
    macros: dict[str, tuple[bool, str]] = {}
    directive_end = 0
    for i, code in enumerate(code_lines, start=1):
        if i <= directive_end:
            continue
        if code.lstrip().startswith("#"):
            directive_end = i
            while code_lines[directive_end - 1].rstrip().endswith("\\") and directive_end < len(
                code_lines
            ):
                directive_end += 1
            if match := _MACRO_DIRECTIVE.match(code):
                previous = macros.pop(match[2], (False, ""))
                if match[1] == "define":
                    # Branches that stay undecided can both define the name.
                    body = [code[match.end() :], *code_lines[i:directive_end]]
                    macros[match[2]] = (bool(match[3]), "\n".join([previous[1], *body]))
            continue
        code = _assembly_text(code, macros)
        if not code:
            continue
        # Definitions are sorted and non-overlapping spans of one file.
        at = bisect.bisect_right(definition_starts, i) - 1
        in_def = at >= 0 and definitions[at][0] <= i <= definitions[at][1]
        start, end, name = definitions[at] if in_def else (0, len(code_lines), "")
        if start in seen:
            continue
        seen.add(start)
        if start and any("__declspec(naked)" in line for line in code_lines[start - 1 : end]):
            continue
        definition_rows = rows_by_name.get(name, []) if name else []
        own_rows = [row for row in definition_rows if id(row) in selected_ids]
        previous_end = definitions[at - 1][1] if (in_def and at > 0) else 0
        if start:
            lo_h = bisect.bisect_right(fn_header_lines, previous_end)
            hi_h = bisect.bisect_right(fn_header_lines, start)
            definition_headers = [sorted_fn_headers[idx][1] for idx in range(lo_h, hi_h)]
        else:
            definition_headers = []
        own_headers = [
            keys
            for keys in definition_headers
            if not target_key or preset_module_key(keys.get("MODULE", "")) == target_key
        ]
        # Edition branches can define the same C name with different bodies.
        # A foreign definition's anchors take precedence over name-only rows.
        if target_module_name and definition_headers and not own_headers:
            continue
        if (
            target_module_name
            and (definition_rows or definition_headers)
            and not (own_rows or own_headers)
        ):
            continue
        if any(row.get("blocker") for row in own_rows) or any(
            keys.get("BLOCKER") for keys in own_headers
        ):
            continue
        if name in documented:
            continue
        statuses = {canonical_status(str(row.get("status") or "")) for row in own_rows}
        statuses.update(canonical_status(keys.get("STATUS", "")) for keys in own_headers)
        claimed = sorted(statuses - UNCLAIMED_STATUSES - {""})
        kind = "_emit byte dump" if "_emit" in code else "inline __asm block"
        suffix = f"; STATUS claims {', '.join(claimed)}" if claimed else ""
        result.warning(
            i,
            "W020",
            f"{kind} in {name or '<unparsed definition>'}{suffix}: rewrite as C where possible "
            "or document original assembly provenance with a BLOCKER or "
            "rebrew source document-assembly",
        )


def check_W021_duplicate_globals(
    result: LintResult,
    lines: list[str],
    filepath: Path,
    seen_globals: dict[str, tuple[str, int, bool]] | None,
    bindings: list[SourceBinding],
    text: str,
    *,
    extern_variables: list[Any] | None = None,
) -> None:
    """Warn when a global's annotated address or initialized ownership conflicts.

    Catches the np-rebrew pattern where ``globals.c`` and another source both
    annotate/define the same global (g_ vs DAT_ collisions, duplicate
    definitions). ``seen_globals`` maps ``module:name`` to its defining path,
    address and initialized-definition flag, threaded across the batch like
    ``seen_vas``. Extern declarations at the owner's address are references,
    matching E013's progressive-ownership rule.

    The key carries the binding's module: a shared tree annotates the same
    symbol once per target (SERVER ``g_log_newline`` at 0x100270e4, the
    client's at 0x677ac8), and those are two binaries' globals, not a
    collision. Conflicting addresses or two initialized definitions under the
    same module still warn, including a DATA binding beside a GLOBAL binding.
    """
    if seen_globals is None or not any(binding.kind in DATA_KINDS for binding in bindings):
        return
    vars_list = (
        extern_variables
        if extern_variables is not None
        else find_extern_variables(text, include_definitions=True)
    )
    variables = {v.name: v for v in vars_list}
    for binding in bindings:
        if binding.kind not in DATA_KINDS or binding.name not in variables:
            continue
        variable = variables[binding.name]
        key = f"{binding.module}:{variable.name}"
        defines = block_defines(lines, variable.line - 1)
        previous = seen_globals.get(key)
        if (
            previous is not None
            and previous[0] != str(filepath)
            and (previous[1] != binding.va or (previous[2] and defines))
        ):
            result.warning(
                variable.line, "W021", f"global '{variable.name}' is also defined in {previous[0]}"
            )
        elif previous is None or defines:
            seen_globals[key] = (str(filepath), binding.va, defines)


def strip_c_comments_strings(line: str, in_block_comment: bool) -> tuple[str, bool]:
    """Remove C comments and string/char literals from *line*.

    Stateful: *in_block_comment* tracks a ``/* ... */`` block spanning
    lines (e.g. a multi-line file preamble).  Quote-aware — ``/*``/``*/``
    inside string or char literals are not comment delimiters, and ``//``
    line comments terminate the rest of the line.  Returns
    ``(cleaned, new_block_state)``; literal contents become spaces so they
    never match code patterns.
    """
    # Fast path: outside a block comment, a line without `"`, `'` or `/`
    # cannot open or close a comment or literal: return it untouched.
    if not in_block_comment and '"' not in line and "'" not in line and "/" not in line:
        return line, False
    out: list[str] = []
    i = 0
    n = len(line)
    state = _STRIP_BLOCK if in_block_comment else _STRIP_CODE
    while i < n:
        if state == _STRIP_BLOCK:
            m = _STRIP_BLOCK_RE.search(line, i)
            if m is None:
                i = n  # rest of the line stays inside the block comment
            else:
                i = m.end()
                state = _STRIP_CODE
            continue
        if state in (_STRIP_STR, _STRIP_CHR):
            # Literal: ordinary chars and the closing quote become one space
            # each; a backslash escape (and the char it escapes) emits
            # nothing: the oracle's exact behaviour, quirks included.
            special = _STRIP_STR_RE if state == _STRIP_STR else _STRIP_CHR_RE
            start = i
            while True:
                m = special.search(line, i) if i < n else None
                if m is None:
                    out.append(" " * (n - start))  # unterminated at EOL
                    i = n
                    break
                pos = m.start()
                if line[pos] == "\\":
                    out.append(" " * (pos - start))
                    i = pos + 2
                    start = i
                    continue
                out.append(" " * (pos - start + 1))  # run + closing quote
                i = pos + 1
                state = _STRIP_CODE
                break
            continue
        m = _STRIP_CODE_RE.search(line, i)
        if m is None:
            out.append(line[i:])
            break
        pos = m.start()
        c = line[pos]
        out.append(line[i:pos])
        if c == "/":
            nxt = line[pos + 1] if pos + 1 < n else ""
            if nxt == "*":
                i = pos + 2
                state = _STRIP_BLOCK
                continue
            if nxt == "/":
                break  # line comment — rest of the line is not code
            out.append("/")
            i = pos + 1
            continue
        out.append(" ")  # opening quote of a string/char literal
        i = pos + 1
        state = _STRIP_STR if c == '"' else _STRIP_CHR
    return "".join(out), state == _STRIP_BLOCK


_STRIP_ALL_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|\"(?:\\[^\n]?|[^\"\\\n])*\"?|'(?:\\[^\n]?|[^'\\\n])*'?"
)


def _strip_all_match(m: re.Match[str]) -> str:
    s = m.group(0)
    if s[0] == "/":
        if s[1] == "*":
            return "\n" * s.count("\n") if "\n" in s else ""
        return ""
    if "\\" not in s:
        return " " * len(s)
    # Match strip_c_comments_strings' exact escape accounting: opening quote,
    # non-escape chars, and closing quote each emit one space; each backslash
    # escape pair emits nothing.
    spaces = 1  # opening quote
    i = 1
    n = len(s)
    while i < n:
        if s[i] == "\\":
            i += 2
        else:
            spaces += 1
            i += 1
    return " " * spaces


def _strip_all_with_text(
    lines: list[str],
    *,
    strip_line: Callable[[str, bool], tuple[str, bool]] | None = None,
    source: str | None = None,
) -> tuple[list[str], str]:
    """Return ``(code_lines, code_text)`` from one comment/string-stripping pass."""
    if not lines:
        return [], ""
    if strip_line is None or strip_line is strip_c_comments_strings:
        if source is not None:
            joined = source[:-1] if source.endswith("\n") else source
        else:
            joined = "\n".join(lines)
        if '"' not in joined and "'" not in joined and "/" not in joined:
            return list(lines), joined
        code_text = _STRIP_ALL_RE.sub(_strip_all_match, joined)
        return code_text.split("\n"), code_text
    out: list[str] = []
    in_block = False
    for line in lines:
        code, in_block = strip_line(line, in_block)
        out.append(code)
    return out, "\n".join(out)


def strip_all(
    lines: list[str], *, strip_line: Callable[[str, bool], tuple[str, bool]] | None = None
) -> list[str]:
    """Return the comment/string-stripped *code view* of every line.

    One stateful pass over the whole file.  E023, W020 and W022 read this
    shared view to avoid scanning the same source again.
    """
    return _strip_all_with_text(lines, strip_line=strip_line)[0]


def _is_zero_initializer_node(val_node: Any, raw: bytes) -> bool:
    """True when an init_declarator value AST node is ``0`` or ``{ 0 }``."""
    chunk = raw[val_node.start_byte : val_node.end_byte]
    text = chunk.decode("utf-8", errors="surrogateescape")
    if "/*" in text or "//" in text:
        text = "\n".join(strip_all(split_source_lines(text)))
    compact = "".join(text.split())
    return compact in ("0", "{0}")


_ZERO_INIT_CANDIDATE_RE = re.compile(
    r"=[ \t\r\n]*+(?:(?:/\*.*?\*/|//[^\n]*+)[ \t\r\n]*+)*+"
    r"(?:\{[ \t\r\n]*+(?:(?:/\*.*?\*/|//[^\n]*+)[ \t\r\n]*+)*+)?0(?![0-9A-Za-z_])",
    re.DOTALL,
)


def _brace_in_noncode(source: str, limit: int) -> bool:
    """True if any ``{`` or ``}`` in ``source[:limit]`` may lie in a comment, literal, or directive."""
    bc = source.find("/*", 0, limit)
    while bc >= 0:
        be = source.find("*/", bc + 2)
        if be < 0:
            return True
        if source.find("{", bc + 2, be) >= 0 or source.find("}", bc + 2, be) >= 0:
            return True
        bc = source.find("/*", be + 2, limit)
    has_lc = source.find("//", 0, limit) >= 0
    has_hash = source.find("#", 0, limit) >= 0
    has_dq = source.find('"', 0, limit) >= 0
    has_sq = source.find("'", 0, limit) >= 0
    has_bs = source.find("\\", 0, limit) >= 0
    if not (has_lc or has_hash or has_dq or has_sq or has_bs):
        return False
    has_q = has_dq or has_sq
    for ch in ("{", "}"):
        pos = source.find(ch, 0, limit)
        while pos >= 0:
            ls = source.rfind("\n", 0, pos) + 1
            if (
                has_bs
                and ls >= 2
                and (source[ls - 2] == "\\" or (ls >= 3 and source[ls - 3 : ls - 1] == "\\\r"))
            ):
                return True
            if (
                (has_lc and source.find("//", ls, pos) >= 0)
                or (has_hash and source.find("#", ls, pos) >= 0)
                or (
                    has_q
                    and (
                        (has_dq and source.find('"', ls, pos) >= 0)
                        or (has_sq and source.find("'", ls, pos) >= 0)
                    )
                    and (
                        (has_bs and source.find("\\", ls, pos) >= 0)
                        or (has_dq and (source.count('"', ls, pos) & 1) != 0)
                        or (has_sq and (source.count("'", ls, pos) & 1) != 0)
                    )
                )
            ):
                return True
            pos = source.find(ch, pos + 1, limit)
    return False


def _needs_w022_parse(source: str) -> bool:
    """True when *source* may contain a file-scope ``= 0`` / ``= { 0 }`` initializer."""
    match = _ZERO_INIT_CANDIDATE_RE.search(source)
    if match is None:
        return False
    if "{" not in source:
        return True
    if source.count("{") != source.count("}"):
        return True
    cursor = 0
    opens = 0
    closes = 0
    while match is not None:
        pos = match.start()
        opens += source.count("{", cursor, pos)
        closes += source.count("}", cursor, pos)
        cursor = pos
        if opens == closes:
            return True
        match = _ZERO_INIT_CANDIDATE_RE.search(source, match.end())
    return _brace_in_noncode(source, cursor)


def _data_segment_changes(root: Any, raw: bytes) -> Iterator[tuple[int, bool]]:
    """Yield possible file-backed placement changes in source order."""
    for node in iter_c_nodes(root):
        if node.type != "preproc_call":
            continue
        directive = node.child_by_field_name("directive")
        argument = node.child_by_field_name("argument")
        if directive is None or argument is None:
            continue
        if b"".join(raw[directive.start_byte : directive.end_byte].split()) != b"#pragma":
            continue
        name, opening, parameters = raw[argument.start_byte : argument.end_byte].partition(b"(")
        if name.strip() != b"data_seg":
            continue
        if opening and parameters.strip() == b")":
            parent = node.parent
            while parent is not None and parent.type not in PREPROC_BRANCH_TYPES:
                parent = parent.parent
            if parent is None:
                yield int(node.end_byte), False
        else:
            # A conditional set or stack operation can leave the segment active.
            yield int(node.end_byte), True


def check_W022_zero_init_bss(
    result: LintResult,
    code_lines: list[str],
    data_section_names: frozenset[str] = frozenset(),
    *,
    source: str | None = None,
    code_text: str | None = None,
    compiler_profile: str = "",
) -> None:
    """Flag file-scope zero initializers (W022) via tree-sitter-c."""
    if source is not None:
        if "=" not in source or "0" not in source:
            return
        if code_text and ("=" not in code_text or "0" not in code_text):
            return
        cached_skeleton = _recall_source_value("skeleton_memo", source)
        if isinstance(cached_skeleton, str):
            if "=" not in cached_skeleton or "0" not in cached_skeleton:
                return
            if not _needs_w022_parse(cached_skeleton):
                return
            text = cached_skeleton
        else:
            if not _needs_w022_parse(source):
                return
            if len(source) > 256 and "{" in source:
                sk = blank_top_level_bodies(source)
                text = sk if isinstance(sk, str) else source
            else:
                text = source
    else:
        text = "\n".join(code_lines)
        if "= 0" not in text and "={0}" not in text and "= {" not in text and "=0" not in text:
            return
    msvc6_sp5 = compiler_profile in MSVC6_SP5_PROFILES
    segment_source = source if source is not None else text
    has_data_segments = msvc6_sp5 and "data_seg" in segment_source
    if has_data_segments:
        # A directive inside a function can affect later global declarations.
        text = segment_source
    explicit_allocation = False
    if msvc6_sp5 and "allocate" in text:
        explicit_allocation = bool(
            re.search(
                r"\b__declspec\s*\(\s*allocate\s*\(",
                code_text or "\n".join(strip_all(split_source_lines(text))),
            )
        )
    tree, raw = parse_c_source(mask_msvc_syntax(text))
    segments = _data_segment_changes(tree.root_node, raw) if has_data_segments else iter(())
    next_segment = next(segments, None)
    active_segment = False
    for child in tree.root_node.named_children:
        if child.type != "declaration":
            continue
        while next_segment is not None and next_segment[0] <= child.start_byte:
            _, active_segment = next_segment
            next_segment = next(segments, None)
        for sub in child.named_children:
            if sub.type != "init_declarator":
                continue
            val = sub.child_by_field_name("value")
            if val is None or not _is_zero_initializer_node(val, raw):
                continue
            decl = sub.child_by_field_name("declarator")
            name = find_declarator_identifier(decl, raw) if decl is not None else ""
            if data_section_names and name in data_section_names:
                continue
            if msvc6_sp5 and not (explicit_allocation or active_segment):
                qualifiers = (
                    node
                    for node in (*child.named_children, *iter_c_nodes(sub))
                    if node.type == "type_qualifier"
                )
                if not any(raw[node.start_byte : node.end_byte] == b"const" for node in qualifiers):
                    # These profiles put ordinary mutable zero definitions in .bss.
                    continue
            message = (
                "zero-initialized object may use file-backed storage. "
                "Check the compiled section before changing its initializer"
                if msvc6_sp5
                else "file-scope zero initializer (= {0} / = 0) puts the global in "
                ".data, not .bss: leave it uninitialized to keep the PE small"
            )
            result.warning(
                int(child.start_point.row) + 1,
                "W022",
                message,
            )


def check_W023_default_func_names(
    result: LintResult, lines: list[str], pedantic: bool, *, source: str | None = None
) -> None:
    """Warn about functions with default names (W023) when --pedantic is used."""
    if not pedantic:
        return
    from rebrew.c_syntax.parser import find_c_function_definitions

    text = source if source is not None else "\n".join(lines)
    for func_name, line_num in find_c_function_definitions(text):
        if is_placeholder_name(func_name):
            result.warning(
                line_num,
                "W023",
                f"Function '{func_name}' has a default name; consider renaming to something meaningful",
            )


def check_style_rules(
    result: LintResult,
    cfg: ProjectConfig | None,
    *,
    source: str | None = None,
    c_syntax: bool = True,
) -> None:
    """Check code style rules from project config (W024-W027)."""
    if cfg is None:
        return
    lines = result.lines

    if c_syntax:
        naming = getattr(cfg, "lint_naming_convention", "none")
        if naming != "none":
            from rebrew.c_syntax.parser import find_c_function_definitions

            text = source if source is not None else "\n".join(lines)
            for func_name, line_num in find_c_function_definitions(text):
                if naming == "snake_case" and not _SNAKE_CASE_RE.fullmatch(func_name):
                    result.warning(line_num, "W024", f"Function '{func_name}' should be snake_case")
                elif naming == "camelCase" and not _CAMEL_CASE_RE.fullmatch(func_name):
                    result.warning(line_num, "W024", f"Function '{func_name}' should be camelCase")

        brace = getattr(cfg, "lint_brace_style", "none")
        if brace != "none":
            for i, line in enumerate(lines, start=1):
                stripped = line.strip()
                if brace == "new_line" and stripped.endswith("{") and not stripped.startswith("{"):
                    result.warning(i, "W025", "Opening brace should be on new line")
                elif brace == "same_line" and stripped == "{":
                    result.warning(
                        i, "W025", "Opening brace should be on same line as preceding statement"
                    )

    indent = getattr(cfg, "lint_indent_style", "none")
    if indent != "none":
        if indent == "spaces":
            for i, line in enumerate(lines, start=1):
                if line.startswith("\t"):
                    result.warning(i, "W026", "Line uses tab indent, expected spaces")
        elif indent == "tabs":
            for i, line in enumerate(lines, start=1):
                if line.startswith(" "):
                    result.warning(i, "W026", "Line uses space indent, expected tabs")

    max_len = getattr(cfg, "lint_max_line_length", DEFAULT_LINT_MAX_LINE_LENGTH)
    if max_len and max_len > 0 and max(map(len, lines), default=0) > max_len:
        for i, line in enumerate(lines, start=1):
            if len(line) > max_len:
                result.warning(i, "W027", f"Line too long ({len(line)} > {max_len})")


def check_body_rules(result: LintResult, lines: list[str], has_new: bool) -> None:
    """Check code presence (W003); struct size comments are not required."""
    if not has_new:
        return
    for line in lines:
        s = line.lstrip()
        if s and not s.startswith(("//", "/*", "*")):
            return
    result.warning(1, "W003", "File has no function implementation")


def data_section_names_for(entries: dict[tuple[str, int], dict[str, Any]]) -> frozenset[str]:
    """The ``.data``-section global names in *entries*, memoized per document.

    ``lint_file`` runs once per source file over a document that the batch
    driver already preloaded once, so rebuilding this set per file re-walked
    every ``rebrew-data.toml`` entry for every file in the tree.
    """
    key = id(entries)
    with _DATA_SECTION_NAMES_LOCK:
        # The eviction below clears both dicts, so a concurrent clear between
        # the owner check and the index read loses the entry: rebuild instead
        # of a KeyError.
        if _DATA_SECTION_NAMES_OWNER.get(key) is entries:
            cached = DATA_SECTION_NAMES.get(key)
            if cached is not None:
                return cached
    names = frozenset(
        name
        for entry in entries.values()
        if entry.get("section") in (".data", ".bss")
        for name in (
            str(entry.get("name") or ""),
            # A C data definition links as ``_name``; the source spells ``name``.
            str(entry.get("link_symbol") or "").removeprefix("_"),
        )
        if name
    )
    with _DATA_SECTION_NAMES_LOCK:
        if key not in DATA_SECTION_NAMES and len(DATA_SECTION_NAMES) >= _DATA_SECTION_NAMES_MAX:
            oldest = next(iter(DATA_SECTION_NAMES))
            DATA_SECTION_NAMES.pop(oldest, None)
            _DATA_SECTION_NAMES_OWNER.pop(oldest, None)
        DATA_SECTION_NAMES[key] = names
        _DATA_SECTION_NAMES_OWNER[key] = entries
    return names


def source_headers(lines: list[str]) -> list[tuple[dict[str, str], dict[str, bool]]]:
    """Structural address headers only; never parse state from comments."""
    return [
        (
            {"KIND": a.kind, "MODULE": a.module, "VA": f"0x{a.va:08x}", "_LINE": str(a.line)},
            {"has_new": True},
        )
        for a in parse_address_anchors("\n".join(lines))
    ]


def lint_file(
    filepath: Path,
    cfg: ProjectConfig | None = None,
    *,
    seen_vas: dict[Any, str] | None = None,
    seen_va_defines: dict[Any, bool] | None = None,
    seen_globals: dict[str, tuple[str, int, bool]] | None = None,
    preloaded_metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
    preloaded_data_metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
    preloaded_data_index: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None,
    preloaded_data_section_names: frozenset[str] | None = None,
    preloaded_folded_functions: FoldedLinkFunctions | None = None,
    preloaded_known_folded: frozenset[str] | None = None,
    preloaded_historical_sources: set[Path] | None = None,
    preloaded_source_files: frozenset[str] | None = None,
    preloaded_provenance: dict[str, list[Any]] | None = None,
    metadata_directory: Path | None = None,
    resolved_metadata_dir: Path | None = None,
    resolved_dir_str: str | None = None,
    resolved_dir_is_cwd: bool = False,
    address_syntax_cache: dict[Path, Any] | None = None,
    function_index: tuple[set[int], list[tuple[int, int, str]]] | None = None,
    pedantic: bool = False,
    section_for_va: Any = None,
    section_hits: list[MissingSection] | None = None,
    provenance_hashes_cache: dict[str, dict[str, str]] | None = None,
    strip_line: Callable[[str, bool], tuple[str, bool]] | None = None,
    retired_leftover_fn: Callable[[Path, dict[tuple[str, int], dict[str, Any]], Path, Path], bool]
    | None = None,
) -> LintResult:
    """Lint a single C file.

    Args:
        filepath: Path to the .c file.
        cfg: Optional ProjectConfig for config-aware checks.
        seen_vas: Optional dict mapping (module, VA) to filename for duplicate detection.
                  Will be mutated (VAs from this file are added).
        seen_va_defines: Optional parallel dict mapping the same keys to
                  whether the first-seen block defines its symbol (DATA/
                  GLOBAL E013 needs both sides defining to collide).
        seen_globals: Optional dict mapping module/global name to path, address
                      and initialized ownership for W021. Will be mutated.
        preloaded_metadata: Pre-loaded metadata dict (avoids per-file I/O in batch).
        preloaded_data_metadata: Pre-loaded data metadata dict (avoids per-file I/O in batch).
        preloaded_data_index: Pre-indexed data rows keyed by normalized relative path.
        preloaded_data_section_names: Precomputed ``.data``/``.bss`` global names for W022.
        preloaded_folded_functions: Raw-link contributions shared across a lint batch for W030.
        preloaded_known_folded: Precomputed folded target module keys shared by a batch.
        preloaded_historical_sources: Resolved retired paths shared by a batch.
        preloaded_source_files: Metadata-root-relative names that hold a
                        source-purpose row, shared by a batch. Without this,
                        every linted file re-reads and stat-walks the store.
        preloaded_provenance: Pre-indexed mapping of metadata-root-relative
                        filename to assembly provenance records shared by a batch.
        metadata_directory: Metadata location already resolved by the batch.
        resolved_metadata_dir: Pre-resolved ``metadata_directory`` shared by a batch.
        resolved_dir_str: String spelling of ``resolved_metadata_dir`` shared by a batch.
        resolved_dir_is_cwd: True when ``resolved_metadata_dir`` equals the process cwd.
        address_syntax_cache: Per-parent-directory cache for ``address_comments_for_file``.
        function_index: ``(starts, spans)`` from the target function list
                        (built once per batch); enables the W028
                        annotation-staleness cross-check.
        pedantic: Enable the pedantic-only W023 (default function name) check.
        section_for_va: Optional callable mapping a VA to its binary section
                        name; enables W016 autofix collection in
                        ``section_hits``.
        section_hits: Optional list collecting :class:`MissingSection` for
                      DATA/GLOBAL bindings whose VA resolves to a section.
        provenance_hashes_cache: Optional per-run map of relative source path to
                                 function definition hashes shared across W020/W031.
        strip_line: Optional line-stripping callback (used by test hooks).
        retired_leftover_fn: Optional retired-leftover callback (used by test hooks).

    """
    result = LintResult(filepath)

    # A caller may pass a shared seen_vas dict for cross-file duplicate
    # detection; with None (single-file lint) duplicate VAs WITHIN this file
    # must still be caught, so fall back to a per-file dict.
    if seen_vas is None:
        seen_vas = {}
    if seen_va_defines is None:
        seen_va_defines = {}

    try:
        # One read serves both the strict-UTF-8 fast path and legacy
        # detection: read_source_bytes_text publishes the same memo entry
        # read_source_text would, so a later read_source_text reuses it.
        # For plain UTF-8 its text and encoding match read_source_text.
        _raw_bytes, detected_text, _encoding = read_source_bytes_text(filepath)
        if _encoding == "utf-8" and not _raw_bytes.startswith(b"\xef\xbb\xbf"):
            text = detected_text
        else:
            # Legacy/BOM: detected text equals the old read_source_text fallback.
            try:
                text = _raw_bytes.decode("utf-8")
                if _raw_bytes.startswith(b"\xef\xbb\xbf"):
                    text = detected_text
            except UnicodeDecodeError:
                text = detected_text
    except OSError as e:
        result.error(0, "E000", f"Cannot read file: {e}")
        return result

    # split_source_lines (only ``\n`` ends a line), not ``str.splitlines``:
    # the latter also breaks on U+2028/U+2029/NEL/U+000B/U+000C/U+0085, so a
    # legacy string literal containing one would shift every later lint
    # line number by one against the editor/compiler view.
    lines = split_source_lines(text)
    result.lines = lines

    directory = metadata_directory or (cfg.metadata_dir if cfg else filepath.parent)
    raw_parent = filepath.parent
    if (
        address_syntax_cache is not None
        and filepath.is_absolute()
        and raw_parent in address_syntax_cache
        and ".." not in filepath.parts
        and not filepath.is_symlink()
    ):
        resolved_file = filepath
        parent_dir = raw_parent
    else:
        resolved_file = resolved_path(filepath)
        parent_dir = resolved_file.parent
    resolved_dir = (
        resolved_metadata_dir if resolved_metadata_dir is not None else resolved_path(directory)
    )
    if address_syntax_cache is not None:
        syntax = address_syntax_cache.get(parent_dir)
        if syntax is None:
            from rebrew.config import address_comments_for_file

            syntax = address_comments_for_file(filepath, project_root=getattr(cfg, "root", None))
            address_syntax_cache[parent_dir] = syntax
    else:
        from rebrew.config import address_comments_for_file

        syntax = address_comments_for_file(filepath, project_root=getattr(cfg, "root", None))
    c_source = _is_c_source(filepath, syntax)
    forbidden_comments = metadata_comments(text, syntax=syntax)
    for line, key in forbidden_comments:
        result.error(
            line, "E024", f"{key} belongs in metadata; source accepts ADDRESS anchors only"
        )

    _rdir_s = resolved_dir_str if resolved_dir_str is not None else str(resolved_dir)
    _rel_child = _posix_child(str(resolved_file), _rdir_s)
    relative = _rel_child if _rel_child else rel_display_path(resolved_file, resolved_dir)
    if preloaded_source_files is not None:
        supported = relative in preloaded_source_files
    else:
        from rebrew.metadata.source_provenance import load_source_files

        # Set membership matches the batch preload path; a linear any() over
        # the same records paid O(files) on a miss.
        supported = relative in {record.file for record in load_source_files(directory)}
    if supported:
        result.kind_counts["SUPPORT"] += 1
        check_body_rules(result, lines, True)
        return result
    is_retired_leftover = retired_leftover_fn or retired_leftover
    try:
        # Load per-directory metadata once per lint_file call (shared across
        # source_bindings, header checks, and check_W037_data_definition) when the
        # caller did not preload them for a batch. Kept inside try: so a
        # ValueError from corrupt metadata is still caught and reported as E001.
        _metadata_dir = (
            None
            if preloaded_metadata is not None and preloaded_data_metadata is not None
            else directory
        )
        _metadata_entries = (
            preloaded_metadata
            if preloaded_metadata is not None
            else load_metadata(_metadata_dir, deepcopy=False, slim=True)
        )
        _data_metadata_entries = (
            preloaded_data_metadata
            if preloaded_data_metadata is not None
            else load_data_metadata(_metadata_dir, deepcopy=False)
        )
        file_data_rows: list[tuple[str, int, dict[str, Any]]] | None = None
        if preloaded_data_index is not None:
            if (
                relative.isascii()
                and not relative.startswith("/")
                and not relative.startswith("..")
                and "\\" not in relative
                and relative not in preloaded_data_index
            ):
                file_data_rows = []
            else:
                file_data_rows = data_rows_for_path(
                    resolved_dir, resolved_file, index=preloaded_data_index
                )

        # Lint reports a record its source disagrees with; reads skip it.
        with strict_bindings():
            bindings = _bindings.source_bindings(
                text,
                filepath,
                None,
                None,
                directory,
                project_root=getattr(cfg, "root", None),
                with_prototypes=False,
                function_entries=_metadata_entries,
                preloaded_data_rows=file_data_rows,
                data_entries=_data_metadata_entries,
                syntax=syntax,
                check_forbidden_comments=bool(forbidden_comments),
                include_evidence=False,
                resolved_metadata_dir=resolved_metadata_dir,
                resolved_filepath=resolved_file,
                relative_path=relative,
            )
        definition_lines: dict[str, int] = {}
        conditional_lines: dict[tuple[str, int], int] = {}
        needs_def_lines = False
        seen_fn_mods: set[str] = set()
        for a in bindings:
            if a.is_function:
                if not a.line:
                    needs_def_lines = True
                    break
                if a.kind in ("FUNCTION", "STUB"):
                    if a.module in seen_fn_mods:
                        needs_def_lines = True
                        break
                    seen_fn_mods.add(a.module)
        if c_source and needs_def_lines:
            anchored_defs = _recall_source_value("anchored_definitions_memo", text)
            # Occurrence counts once per distinct name: counting inside the
            # ``all`` rescanned the whole file per binding (O(bindings x size)).
            # One identifier scan tallies all names at once (O(size + calls x
            # suffixes)): ``text.count(name + "(")`` per name was
            # O(names x size) (~14x slower measured at 500 names x 260KB).
            # A wanted name that is a suffix of a longer identifier still
            # counts, matching the old substring count exactly.
            if_counts: dict[str, int] = {}
            if "#if" in text:
                fn_names_if = {a.name for a in bindings if a.is_function}
                if_counts = dict.fromkeys(fn_names_if, 0)
                # Names that are not C identifiers (empty, or containing
                # non-identifier chars) can never be a token suffix; the
                # substring count for them stays the old text.count.
                for odd in fn_names_if:
                    if not _IDENT_CALL_RE.fullmatch(odd + "("):
                        if_counts[odd] = text.count(f"{odd}(")
                # Suffix map: token -> wanted names it ends with (token[:-1]
                # split at each position). Built once per distinct token.
                suffix_cache: dict[str, tuple[str, ...]] = {}
                for call in _IDENT_CALL_RE.finditer(text):
                    token = call.group()[:-1]
                    hits = suffix_cache.get(token)
                    if hits is None:
                        hits = tuple(
                            prefix for i in range(len(token)) if (prefix := token[i:]) in if_counts
                        )
                        suffix_cache[token] = hits
                    for hit in hits:
                        if_counts[hit] += 1
            if isinstance(anchored_defs, dict) and all(
                a.name in anchored_defs and (not if_counts or if_counts[a.name] <= 1)
                for a in bindings
                if a.is_function
            ):
                definition_lines = anchored_defs
            else:
                fn_names = {a.name for a in bindings if a.is_function and a.name}
                fast_defs: dict[str, int] | None = None
                if fn_names and "#if" not in text:
                    # Prefix counts per line start, built once: per-function
                    # text.count("{", 0, ls) rescanned the whole prefix for
                    # every function (O(functions x file size)).
                    line_starts = [0]
                    # str.find scan: measured faster than re.finditer for
                    # a single-char delimiter (no match objects per line).
                    _nl = text.find("\n")
                    while _nl >= 0:
                        line_starts.append(_nl + 1)
                        _nl = text.find("\n", _nl + 1)
                    brace_prefix: list[tuple[int, int]] = []
                    opens = closes = 0
                    cursor = 0
                    for ls in line_starts:
                        opens += text.count("{", cursor, ls)
                        closes += text.count("}", cursor, ls)
                        cursor = ls
                        brace_prefix.append((opens, closes))
                    target_names = set(fn_names)
                    first_pos: dict[str, int] = {}
                    dupes: set[str] = set()
                    for m in _IDENT_CALL_RE.finditer(text):
                        name = m.group(0)[:-1]
                        if name in target_names:
                            if name in first_pos:
                                dupes.add(name)
                            else:
                                first_pos[name] = m.start()
                    resolved_defs: dict[str, int] = {}
                    if not dupes and len(first_pos) == len(target_names):
                        for fname in fn_names:
                            pos = first_pos[fname]
                            line_idx = bisect.bisect_right(line_starts, pos) - 1
                            ls = line_starts[line_idx]
                            prefix = text[ls:pos].strip()
                            if not prefix or prefix.startswith(("//", "/*", "*", "#")):
                                resolved_defs = {}
                                break
                            after_name = pos + len(fname) + 1
                            rp = text.find(")", after_name)
                            if rp < 0 or text.find("(", after_name, rp) >= 0:
                                resolved_defs = {}
                                break
                            brace = text.find("{", rp + 1)
                            semi = text.find(";", rp + 1)
                            if brace < 0 or (0 <= semi < brace):
                                resolved_defs = {}
                                break
                            if text[rp + 1 : brace].strip():
                                resolved_defs = {}
                                break
                            prefix_opens, prefix_closes = brace_prefix[line_idx]
                            if prefix_opens != prefix_closes:
                                resolved_defs = {}
                                break
                            resolved_defs[fname] = line_idx + 1
                    if len(resolved_defs) == len(fn_names):
                        fast_defs = resolved_defs
                if fast_defs is not None:
                    definition_lines = fast_defs
                else:
                    definitions = find_c_function_definitions(text)
                    definition_lines = dict(definitions)
                    if "#if" in text and len(definition_lines) < len(definitions):
                        anchors = {
                            (preset_module_key(anchor.module), anchor.va): anchor.definition_line
                            for anchor in parse_address_anchors(text, syntax=syntax)
                        }
                        conditional_lines = _conditional_definition_lines(
                            text, lines, definitions, bindings, anchors, cfg
                        )
        all_headers = []
        for binding in bindings:
            definition_line = definition_lines.get(binding.name, 0)
            if conditional_lines:
                definition_line = conditional_lines.get(
                    (preset_module_key(binding.module), binding.va), definition_line
                )
            all_headers.append(
                (
                    {
                        "KIND": binding.kind,
                        "MODULE": binding.module,
                        "VA": f"0x{binding.va:08x}",
                        "_LINE": str(binding.line or definition_line or 1),
                        "_DEFINITION_LINE": str(definition_line),
                    },
                    {"has_new": True},
                )
            )
        if len(all_headers) > 1:
            all_headers.sort(key=lambda header: int(header[0]["_LINE"]))
    except ValueError as exc:
        # A leftover of a move can still carry an anchor whose VA now belongs to
        # another claim; that is history, not a conflicting new definition.
        entries = (
            preloaded_metadata
            if preloaded_metadata is not None
            else lazy_metadata_entries(cfg, filepath)
        )
        if entries is not None:
            from rebrew.metadata.functions import resolve_metadata_dir
            from rebrew.workspace.config import walk_up_to_root

            directory = resolve_metadata_dir(directory)
            project_root = cfg.root if cfg else walk_up_to_root(directory) or directory
            if is_retired_leftover(filepath, entries, directory, project_root):
                result.kind_counts["INACTIVE"] += 1
                return result
        result.error(1, "E001", str(exc))
        return result

    if not all_headers:
        from rebrew.metadata.binding_history import historical_source_paths
        from rebrew.metadata.functions import resolve_metadata_dir
        from rebrew.workspace.config import walk_up_to_root

        directory = resolve_metadata_dir(directory)
        project_root = cfg.root if cfg else walk_up_to_root(directory) or directory
        resolved = resolved_file if _metadata_entries else None
        hist_paths: set[Path] | None = (
            preloaded_historical_sources
            if preloaded_historical_sources is None or isinstance(preloaded_historical_sources, set)
            else preloaded_historical_sources()
        )
        if (
            resolved in hist_paths
            if hist_paths is not None
            else resolved is not None
            and resolved in historical_source_paths(_metadata_entries, directory, project_root)
        ):
            # Explicitly retired TUs remain reviewable source, outside compilation.
            result.kind_counts["INACTIVE"] += 1
            return result
        if is_retired_leftover(filepath, _metadata_entries, directory, project_root):
            # A file whose every anchor names a definition another file's claim
            # retired is the leftover of a move, not a new unbound TU.
            result.kind_counts["INACTIVE"] += 1
            return result
    # A pure-C file whose row names this path is annotated. An anchor-free
    # file with no row is still E001.
    metadata_backed = False
    if not all_headers:
        metadata_backed = file_backed_by_metadata(
            filepath,
            directory,
            project_root=getattr(cfg, "root", None),
            function_entries=_metadata_entries,
            data_entries=_data_metadata_entries,
        )
        if not metadata_backed:
            all_headers = [({}, {"has_new": False})]
    result.headers = all_headers

    # Module keys this project recognises, folded once per file: the NFC +
    # upper of every binding in cfg.target_modules is per-annotation work below
    # otherwise, on a tree with thousands of annotated blocks.
    _own_module = getattr(cfg, "module", None) if cfg is not None else None
    _own_key = preset_module_key(_own_module) if _own_module else ""
    if preloaded_known_folded is not None:
        _known_folded: frozenset[str] | set[str] = preloaded_known_folded
    else:
        _target_modules = getattr(cfg, "target_modules", None) or (
            {_own_module} if _own_module else set()
        )
        _known_folded = {preset_module_key(str(item)) for item in _target_modules if item}

    # Statuses claimed by this file's annotations (for E023 diagnostics).
    _file_statuses: set[str] = set()
    # Modules with a row or annotation in this file: assembly evidence is looked
    # up for all of them, because one unified file can belong to several targets.
    _file_modules: set[str] = set()

    if metadata_backed:
        # A pure-C file carries no metadata bindings: its blockers and statuses are
        # the store rows that name it, for this target only.
        for _row_module, _row_va, _row in function_rows_for_file(
            filepath, directory, _metadata_entries, project_root=getattr(cfg, "root", None)
        ):
            if _row_module:
                _file_modules.add(str(_row_module))
            if _own_module and preset_module_key(_row_module) != _own_key:
                continue
            _row_status = canonical_status(str(_row.get("status") or ""))
            if _row_status:
                _file_statuses.add(_row_status)

    from rebrew.workspace.status import KNOWN_STATUSES as _KNOWN_STATUSES

    _min_va = min_valid_va_for(cfg) if cfg else MIN_VALID_VA
    _lib_mods = (getattr(cfg, "library_modules", None) if cfg is not None else None) or ()
    _has_cfg_cflags = bool(getattr(cfg, "cflags", "") if cfg is not None else "")
    _e013_display: str | None = None
    for found_keys, flags in all_headers:
        result.binding_line = int(found_keys.get("_LINE", "1"))

        mod = found_keys.get("MODULE", "")
        if mod:
            _file_modules.add(mod)
        va_str = found_keys.get("VA", "")

        _va_int: int | None = None
        _metadata_size: str | None = None
        _metadata_override: dict[str, Any] = {}
        if mod and va_str:
            try:
                _va_int = int(va_str, 16)
                _metadata_override = _metadata_entries.get((mod, _va_int), {})
                if _metadata_override:
                    raw_sz = _metadata_override.get("size")
                    if raw_sz is not None:
                        _metadata_size = str(raw_sz).strip() or None
                    _m2f_get = METADATA_TO_FOUND.get
                    for _toml_key, _toml_val in _metadata_override.items():
                        _found_key = _m2f_get(_toml_key)
                        if _found_key is not None:
                            found_keys[_found_key] = (
                                _toml_val if type(_toml_val) is str else str(_toml_val)
                            )
            except (ValueError, KeyError) as exc:
                # A malformed metadata key drops the field from the drift
                # comparison, so a disagreeing SIZE would go unreported.
                # At WARNING, not DEBUG: the operator gets a clean lint run
                # that silently skipped the size check otherwise.
                log.warning("unreadable metadata at %s: %s", result.binding_line, exc)

        ctx = f"[{mod} {va_str}] " if mod and va_str else ""

        if len(all_headers) > 1:
            result.context_prefix = ctx
        else:
            result.context_prefix = ""

        if not flags["has_new"]:
            check_format_errors(result, flags)
            continue

        kind = found_keys.get("KIND", "")
        if kind != "FUNCTION":
            check_E001_kind(result, kind)

        if _va_int is not None and _min_va <= _va_int <= 0xFFFFFFFF:
            va_int: int | None = _va_int
        else:
            va_int = check_E002_va(result, va_str, min_va=_min_va)

        # EVERY block of a multi-function file, keyed on (module, va) so
        # a multi-module file whose blocks share a VA is not flagged.
        # DATA/GLOBAL also pass the binding kind + body so the check can
        # tell a second definition (real collision) from an extern/bare
        # claim beside the single definition (progressive ownership).
        if va_int is not None:
            if _e013_display is None:
                _e013_display = (
                    relative if (resolved_dir_is_cwd and _rel_child) else rel_display_path(filepath)
                )
            if kind not in DATA_KINDS and mod:
                _e013_key = (mod, va_int)
                if _e013_key not in seen_vas:
                    seen_va_defines[_e013_key] = True
                    seen_vas[_e013_key] = _e013_display
                else:
                    check_E013_duplicate_va(
                        result,
                        va_int,
                        va_str,
                        filepath,
                        seen_vas,
                        module=mod,
                        kind=kind,
                        lines=lines,
                        binding_line=result.binding_line,
                        seen_va_defines=seen_va_defines,
                        filepath_display=_e013_display,
                    )
            else:
                check_E013_duplicate_va(
                    result,
                    va_int,
                    va_str,
                    filepath,
                    seen_vas,
                    module=mod,
                    kind=kind,
                    lines=lines,
                    binding_line=result.binding_line,
                    seen_va_defines=seen_va_defines,
                    filepath_display=_e013_display,
                )

        raw_status = found_keys.get("STATUS", "")
        status = (
            raw_status
            if raw_status in _KNOWN_STATUSES
            else (canonical_status(raw_status) if raw_status else "")
        )

        if (
            function_index is not None
            and kind in ("FUNCTION", "STUB")
            and va_int is not None
            and (not _own_module or not mod or mod == _own_module)
            and va_int not in function_index[0]
            and status not in MATCHED_STATUSES
        ):
            check_W028_stale_annotation(
                result,
                va_int,
                mod,
                cfg,
                function_index,
                # The status is the store's (overlaid above), so an
                # EXACT/RELOC row suppresses W028 for a stale annotation.
                status=status,
                metadata=_metadata_entries,
            )

        if kind not in DATA_KINDS:
            if not _has_cfg_cflags:
                # A stacked shared-source block for ANOTHER target answers to
                # its own target's defaults, not this one's: flagging it for
                # missing CFLAGS here is misattribution (ADR-010).
                _mod_key = (
                    mod
                    if mod and mod.isascii() and mod.isupper()
                    else (preset_module_key(mod) if mod else "")
                )
                if not (
                    cfg is not None
                    and _own_module
                    and mod
                    and _mod_key != _own_key
                    and _mod_key in _known_folded
                ):
                    check_W018_cflags(result, found_keys, cfg)
        # For DATA/GLOBAL: overlay data metadata fields (size, section, note).
        # SIZE follows the same store-wins rule as SECTION and NOTE.
        elif va_int is not None and mod:
            _ds_override = _data_metadata_entries.get((mod, va_int), {})
            # A data symbol's SIZE lives in rebrew-data.toml, so read it
            # from that store rather than the function store.  A DATA/GLOBAL
            # block resolved from the function store would report a size it
            # never read.
            if "size" in _ds_override:
                _metadata_size = str(_ds_override["size"]).strip() or None
            for _ds_key, _ds_found_key in _DS_TO_FOUND:
                if _ds_key not in _ds_override:
                    continue
                store_val = _ds_override[_ds_key]
                found_keys[_ds_found_key] = store_val if type(store_val) is str else str(store_val)

        module = found_keys.get("MODULE", "")

        # Collect summary data during the lint pass (used by _print_summary).
        if kind:
            result.kind_counts[kind] += 1
        if status:
            result.status_counts[status] += 1
            _file_statuses.add(status)

        in_library = names_library(module, _lib_mods)
        if kind != "FUNCTION" or in_library:
            check_E015_kind_consistency(result, kind, module, status, cfg)
        if status == "STUB" and "BLOCKER" not in found_keys:
            check_W005_blocker(result, status, found_keys)
        if in_library:
            check_W006_source(result, module, found_keys, cfg)
        if kind == "STUB":
            check_E017_contradictory(result, status, kind)
        if status and status not in _KNOWN_STATUSES:
            check_E004_status_value(result, status)
        if _metadata_size and not (_metadata_size.isascii() and _metadata_size.isdigit()):
            check_E008_size_value(result, _metadata_size)
        if cfg is not None and module and module != _own_module and module not in _known_folded:
            check_config_rules(
                result, found_keys, cfg, own_key=_own_key, known_folded=_known_folded
            )

        if va_str and not va_str.islower():
            check_W015_va_case(result, va_str)
        if kind in DATA_KINDS:
            check_W016_section(
                result,
                kind,
                found_keys,
                module=mod,
                va_int=_va_int,
                section_for_va=section_for_va,
                section_hits=section_hits,
            )

    result.context_prefix = ""
    if c_source:
        # Names of globals annotated section=".data" in rebrew-data.toml: W022
        # exemption (the original binary stored the zero-init data in .data).
        _data_section_names = (
            preloaded_data_section_names
            if preloaded_data_section_names is not None
            else data_section_names_for(_data_metadata_entries)
        )
        _needs_strip = (
            (strip_line is not None and strip_line is not strip_c_comments_strings)
            or "__declspec" in text
            or "__asm" in text
            or "_emit" in text
        )
        if _needs_strip:
            code_lines, code_text = _strip_all_with_text(
                lines, strip_line=strip_line, source=text
            )  # one strip pass shared by E023/W020/W022
        else:
            code_lines, code_text = [], ""
        if not _file_modules and _own_module:
            _file_modules.add(_own_module)
        if "__declspec(naked)" in code_text or "__declspec( naked" in code_text:
            _documented_assembly = documented_assembly_spans(
                text,
                filepath,
                _file_modules,
                directory,
                preloaded_provenance=preloaded_provenance,
                relative_path=relative,
            )
            check_E023_naked_asm(
                result,
                lines,
                code_lines,
                _file_statuses,
                _documented_assembly,
                strip_line=strip_line,
            )
        if "__asm" in code_text or "_emit" in code_text:
            _function_rows = function_rows_for_file(
                filepath, directory, _metadata_entries, project_root=getattr(cfg, "root", None)
            )
            _module_key = preset_module_key(_own_module) if _own_module else ""
            _condition = _assembly_compile_condition(
                cfg,
                filepath,
                text,
                [
                    row
                    for module, _, row in _function_rows
                    if not _module_key or preset_module_key(module) == _module_key
                ],
                _module_key,
            )
            check_W020_asm_dump(
                result,
                _compiled_lines(code_lines, text, _condition),
                text,
                _function_rows,
                all_headers,
                _own_module,
                filepath,
                directory,
                preloaded_provenance=preloaded_provenance,
                relative_path=relative,
                provenance_hashes_cache=provenance_hashes_cache,
                condition=compile_condition(cfg),
            )
        _extern_vars: list[Any] | None = None
        has_data_binding = any(binding.kind in DATA_KINDS for binding in bindings)
        if seen_globals is not None and has_data_binding:
            _extern_vars = find_extern_variables(text, include_definitions=True)
            check_W021_duplicate_globals(
                result, lines, filepath, seen_globals, bindings, text, extern_variables=_extern_vars
            )
        check_W022_zero_init_bss(
            result,
            code_lines,
            _data_section_names,
            source=text,
            code_text=code_text,
            compiler_profile=getattr(cfg, "compiler_profile", ""),
        )
        if cfg is not None and not (
            preloaded_data_index is not None
            and relative.isascii()
            and relative not in preloaded_data_index
        ):
            check_W037_data_definition(
                result,
                text,
                filepath,
                cfg,
                directory,
                data_entries=_data_metadata_entries,
                data_index=preloaded_data_index,
                extern_variables=_extern_vars,
                relative_path=relative,
            )
    check_body_rules(
        result, lines, metadata_backed or (all_headers[0][1]["has_new"] if all_headers else False)
    )
    if c_source and pedantic:
        check_W023_default_func_names(result, lines, pedantic, source=text)
    if len(all_headers) >= 2:
        folded = (
            folded_link_functions(cfg)
            if preloaded_folded_functions is None
            else preloaded_folded_functions
        )
        if folded:
            source_changed = last_change_ns(filepath.stat())
            own_objects = {f"{name}.obj".casefold() for name in (filepath.name, filepath.stem)}
            outside_unit = set()
            for binding in bindings:
                module = preset_module_key(binding.module)
                linked = folded.get((module, binding.va, binding.symbol))
                if linked and linked[0] not in own_objects and linked[1] >= source_changed:
                    outside_unit.add((module, f"0x{binding.va:08x}"))
            all_headers = [
                header
                for header in all_headers
                if (preset_module_key(header[0]["MODULE"]), header[0]["VA"]) not in outside_unit
            ]
        check_W030_va_order(result, all_headers, lines)
    if cfg is not None and (
        getattr(cfg, "lint_brace_style", "none") != "none"
        or getattr(cfg, "lint_indent_style", "none") != "none"
        or getattr(cfg, "lint_naming_convention", "none") != "none"
    ):
        check_style_rules(result, cfg, source=text, c_syntax=c_source)
    return result
