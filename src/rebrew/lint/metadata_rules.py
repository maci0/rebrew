"""Metadata store, path identity, data extent, provenance, type, and scaffold lint rules."""

import functools
import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
lazy import unicodedata
lazy from collections.abc import Callable
lazy from typing import Any

lazy import msgspec

from rebrew.metadata.bindings import DATA_KINDS, MIN_VALID_VA, SYMBOL_KINDS
lazy from rebrew.c_syntax.conditionals import compile_condition
lazy from rebrew.config import ProjectConfig, load_config
lazy from rebrew.metadata.data import load_data_metadata
lazy from rebrew.metadata.functions import (
    FUNCTION_IDENTITY_FIELDS,
    METADATA_FIELDS,
    canonical_status,
    has_answered_missing_size,
)
lazy from rebrew.metadata.source_provenance import (
    SOURCE_PROVENANCE_FILENAME,
    function_definition_hashes,
    load_source_provenance,
)
lazy from rebrew.utils import (
    agree,
    atomic_write_text,
    console,
    counted,
    error_text,
    file_bytes_equal,
    library_module_keys,
    names_library,
    older_library_module,
    preset_module_key,
    read_source_text,
    rel_display_path,
    resolved_path,
    shell_quote,
    untrusted_ident,
    within_char_limit,
)
lazy from rebrew.workspace.status import EARNED_STATUSES, KNOWN_STATUSES

log = logging.getLogger(__name__)

__all__ = [
    "METADATA_TO_FOUND",
    "UNCLAIMED_STATUSES",
    "LintResult",
    "MissingSection",
    "block_defines",
    "check_E001_kind",
    "check_E002_va",
    "check_E004_status_value",
    "check_E008_size_value",
    "check_E013_duplicate_va",
    "check_E015_kind_consistency",
    "check_E017_contradictory",
    "check_W005_blocker",
    "check_W006_source",
    "check_W015_va_case",
    "check_W016_section",
    "check_W018_cflags",
    "check_W031_metadata_store",
    "check_W031_source_provenance",
    "check_W031_type_metadata",
    "check_W033_agent_scaffold",
    "check_W034_identity_paths",
    "check_W035_unknown_modules",
    "check_W036_stray_metadata_store",
    "check_W037_data_definition",
    "check_W038_data_row_overlap",
    "check_W039_answered_missing_size",
    "check_config_rules",
    "check_format_errors",
    "store_cache_digest",
    "tiled_extent",
    "type_spelling",
]

_TYPE_SPELLING_RE = re.compile(r"\s*([^\w\s])\s*")
_EXTERN_DECL_RE = re.compile(r"\s*extern\b")

# Statuses that carry no claim about a function's body, so they cannot
# contradict what a check found. A file claiming only these does not gain
# a "but STATUS claims ..." suffix.
UNCLAIMED_STATUSES = frozenset({"STUB", "SKIP"})

#: TOML field name -> uppercase ``found_keys`` name.
METADATA_TO_FOUND: dict[str, str] = {
    "status": "STATUS",
    "size": "SIZE",
    "cflags": "CFLAGS",
    "toolchain": "TOOLCHAIN",
    "blocker": "BLOCKER",
    "blocker_delta": "BLOCKER_DELTA",
    "ghidra": "GHIDRA",
    "analysis": "ANALYSIS",
    "note": "NOTE",
    "skip": "SKIP",
    "globals": "GLOBALS",
    "locals": "LOCALS",
    "comments": "COMMENTS",
    "section": "SECTION",
    "source": "SOURCE",
}


# ---------------------------------------------------------------------------
# Diagnostics and per-binding metadata checks
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class LintResult:
    """Accumulated lint errors and warnings for a single source file."""

    filepath: Path
    errors: list[tuple[int, str, str]] = field(default_factory=list)
    warnings: list[tuple[int, str, str]] = field(default_factory=list)
    context_prefix: str = ""
    binding_line: int = 1
    # Counters collected during lint for --summary (avoids re-reading files).
    status_counts: Counter[str] = field(default_factory=Counter)
    kind_counts: Counter[str] = field(default_factory=Counter)
    lines: list[str] = field(default_factory=list)
    # Address anchors parsed from lines: reused by the batch W029 VA index
    # instead of re-parsing every file (was a second full header pass).
    headers: list[tuple[dict[str, str], dict[str, bool]]] | None = None

    def error(self, line: int, code: str, msg: str) -> None:
        """Record an error diagnostic at *line*."""
        self.errors.append((line, code, self.context_prefix + msg))

    def warning(self, line: int, code: str, msg: str) -> None:
        """Record a warning diagnostic at *line*."""
        self.warnings.append((line, code, self.context_prefix + msg))

    @property
    def passed(self) -> bool:
        """True if no errors were recorded."""
        return not self.errors

    def display_lines(self, quiet: bool = False) -> list[str]:
        """Formatted error/warning lines; callers batch them into one print."""

        def shown(msg: str) -> str:
            """*msg* after ``W001:``, behind the ``[MODULE 0x...]`` of a file with more functions."""
            context = re.match(r"\[\S+ \S+\] ", msg)
            start = context.end() if context else 0
            return untrusted_ident(msg[:start]) + error_text(untrusted_ident(msg[start:]))

        rel = untrusted_ident(self.filepath.name)
        lines = [
            f"  [bold]{rel}[/bold]:{line}: [red]{code}[/red]: {shown(msg)}"
            for line, code, msg in self.errors
        ]
        if not quiet:
            lines += [
                f"  [bold]{rel}[/bold]:{line}: [yellow]{code}[/yellow]: {shown(msg)}"
                for line, code, msg in self.warnings
            ]
        return lines

    def display(self, quiet: bool = False) -> None:
        """Print errors (and optionally warnings) to the console."""
        lines = self.display_lines(quiet)
        if lines:
            # One console.print per call: per-line prints each paid Rich's
            # full markup+highlight+wrap pipeline (2401 calls: half of
            # batch-lint time).  highlight=False drops the ReprHighlighter
            # decoration only; the explicit colour tags above still apply.
            console.print("\n".join(lines), highlight=False)

    def to_dict(self) -> dict[str, Any]:
        """Serialize for JSON output."""
        return {
            "file": str(self.filepath.name),
            "path": str(self.filepath),
            "errors": [{"line": ln, "code": c, "message": m} for ln, c, m in self.errors],
            "warnings": [{"line": ln, "code": c, "message": m} for ln, c, m in self.warnings],
            "passed": self.passed,
        }


@dataclass(frozen=True, slots=True)
class MissingSection:
    """A DATA/GLOBAL binding whose VA resolves to a known binary section (W016)."""

    module: str
    va: int
    section: str


def block_defines(lines: list[str] | None, binding_line: int) -> bool:
    """True when the declaration after a binding line is a definition.

    Skips blanks/comments; a first code line with an initializer (``=``)
    that is not ``extern`` counts as a definition.  Tentative definitions
    (``int x;``) and pure bindings (next binding follows) do not.
    """
    if not lines or binding_line < 1:
        return False
    for raw in lines[binding_line:]:
        stripped = raw.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        if stripped.startswith("extern"):
            return False
        return "=" in stripped
    return False


def check_format_errors(result: LintResult, flags: dict[str, bool]) -> bool:
    """Check format-level errors (E001). Returns True if validation should proceed."""
    if not flags["has_new"]:
        result.error(result.binding_line, "E001", "Missing function metadata binding")
        return False

    return True


def check_E001_kind(result: LintResult, kind: str) -> None:
    """Flag an unrecognised binding kind (E001)."""
    if kind not in SYMBOL_KINDS:
        result.error(result.binding_line, "E001", f"Invalid metadata kind: {kind}")


def check_E002_va(result: LintResult, va_str: str, min_va: int = MIN_VALID_VA) -> int | None:
    """Validate hex VA formatting and minimum target address (E002)."""
    try:
        va_int = int(va_str, 16)
        if not (min_va <= va_int <= 0xFFFFFFFF):
            result.error(result.binding_line, "E002", f"VA {va_str} is suspicious (outside range)")
        return va_int
    except ValueError:
        result.error(result.binding_line, "E002", f"Invalid VA format: {va_str}")
        return None


def check_E013_duplicate_va(
    result: LintResult,
    va_int: int | None,
    va_str: str,
    filepath: Path,
    seen_vas: dict[Any, str] | None,
    module: str = "",
    kind: str = "",
    lines: list[str] | None = None,
    binding_line: int = 0,
    seen_va_defines: dict[Any, bool] | None = None,
    filepath_display: str | None = None,
) -> None:
    """Flag duplicate VA claims within a module (E013)."""
    if va_int is None or seen_vas is None:
        return
    # Key on (module, va) so a multi-module file whose blocks share a VA
    # (a valid layout) is not flagged, while a true duplicate (same module
    # + VA, in the same or another file) is.
    key: Any = (module, va_int) if module else va_int
    defines = block_defines(lines, binding_line) if kind in DATA_KINDS else True
    if key in seen_vas:
        # Data-binding duplicates collide only when BOTH sides define the
        # symbol (two initializers = LNK4006 risk).  The normal
        # progressive-ownership shape, where the owner TU extern-declares (or bare
        # claim) while link scaffolding holds the single definition, is
        # unambiguous and must not fail the gate.
        if kind in DATA_KINDS and not (defines and (seen_va_defines or {}).get(key, False)):
            if seen_va_defines is not None:
                seen_va_defines[key] = seen_va_defines.get(key, False) or defines
            seen_vas[key] = (
                filepath_display if filepath_display is not None else rel_display_path(filepath)
            )
            return
        result.error(result.binding_line, "E013", f"Duplicate VA {va_str}: also in {seen_vas[key]}")
    else:
        if seen_va_defines is not None:
            seen_va_defines[key] = defines
        seen_vas[key] = (
            filepath_display if filepath_display is not None else rel_display_path(filepath)
        )


def check_W018_cflags(
    result: LintResult, found_keys: dict[str, str], cfg: ProjectConfig | None
) -> None:
    """Warn when a function has neither per-function CFLAGS nor a project default (W018)."""
    has_annotation = "CFLAGS" in found_keys and found_keys["CFLAGS"].strip()
    if has_annotation:
        return
    # Only warn if the target config also has no default cflags.  cfg.cflags
    # (the user-facing default, empty when unset) is the right fallback:
    # cfg.base_cflags is always-on /nologo /c /MT glue, so checking it would
    # make this warning never fire.
    has_config_default = bool(getattr(cfg, "cflags", "") if cfg else "")
    if not has_config_default:
        result.warning(
            result.binding_line,
            "W018",
            "Missing CFLAGS in metadata and no default cflags in project config",
        )


def _library_modules(cfg: ProjectConfig | None) -> Any:
    return (getattr(cfg, "library_modules", None) if cfg is not None else None) or ()


def check_E015_kind_consistency(
    result: LintResult, kind: str, module: str, status: str, cfg: ProjectConfig | None = None
) -> None:
    """Check that binding kind aligns with module ownership and STUB status (E015)."""
    # E015's intent is library-module attribution: a FUNCTION kind on a
    # module configured as library should be LIBRARY.  A STUB-status function
    # may legitimately keep either its STUB kind or the FUNCTION kind
    # (status lives in rebrew-functions.toml per the metadata convention), so
    # both are allowed. Explicit LIBRARY bindings may use the target module
    # for vendored source.
    if kind == "LIBRARY" or names_library(module, _library_modules(cfg)):
        expected_kind = "LIBRARY"
        allowed = {"LIBRARY"}
    elif status == "STUB":
        expected_kind = "FUNCTION"
        allowed = {"FUNCTION", "STUB"}
    else:
        expected_kind = "FUNCTION"
        allowed = {"FUNCTION"}
    if kind not in allowed and kind in SYMBOL_KINDS and kind not in DATA_KINDS:
        result.error(
            result.binding_line,
            "E015",
            f"Kind {kind} inconsistent with module {module!r} (expected {expected_kind})",
        )


def check_E004_status_value(result: LintResult, status: str) -> None:
    """Flag a persisted STATUS outside KNOWN_STATUSES (E004).

    ``canonical_status`` upper-cases and maps the ``NEAR_MATCH`` alias; an
    unknown word still flows through the overlay as if valid, so flag it
    instead of silently treating it as a real classification.
    """
    if status and canonical_status(status) not in KNOWN_STATUSES:
        result.error(
            result.binding_line,
            "E004",
            f"Unknown STATUS {status!r}; known values: {', '.join(sorted(KNOWN_STATUSES))}",
        )


def check_E008_size_value(result: LintResult, metadata_size: str | None) -> None:
    """Flag a store SIZE that is not an integer (E008).

    Validates the size on the binding's owning store (``rebrew-functions.toml``
    for a function, ``rebrew-data.toml`` for data).  A non-numeric SIZE would
    make a consumer slice the wrong byte count or silently fall back.
    """
    if not metadata_size:
        return
    try:
        from rebrew.utils import parse_int_literal

        parse_int_literal(metadata_size)
    except ValueError:
        result.error(
            result.binding_line, "E008", f"metadata SIZE {metadata_size!r} is not an integer"
        )


def check_E017_contradictory(result: LintResult, status: str, kind: str) -> None:
    """Flag STUB kind paired with matched/near-matching status (E017)."""
    if status == "NEAR_MATCHING" and kind == "STUB":
        result.error(
            result.binding_line, "E017", f"Contradictory: status is {status} but kind is STUB"
        )
    elif kind == "STUB" and status in EARNED_STATUSES:
        # A byte-matched or proven function marked STUB (stale address from
        # stub generation, metadata later promoted).  The STUB kind hides a
        # developed function from status/todo and misleads reversers.
        result.error(
            result.binding_line,
            "E017",
            f"Contradictory: status is {status} but kind is STUB; "
            "remove the stale STUB kind (function is developed)",
        )


def check_W005_blocker(result: LintResult, status: str, found_keys: dict[str, str]) -> None:
    """Warn when a STUB function lacks a BLOCKER note (W005)."""
    # BLOCKER lives in rebrew-functions.toml metadata; the metadata overlay already injects it
    # into found_keys before this check runs, so this fires only when absent from both.
    if status == "STUB" and "BLOCKER" not in found_keys:
        result.warning(
            result.binding_line,
            "W005",
            "STUB function missing 'blocker' explanation "
            '(run: rebrew blocker set <file|0xVA> "<reason>"; or: rebrew diff --fix-blocker)',
        )


def check_W006_source(
    result: LintResult, module: str, found_keys: dict[str, str], cfg: ProjectConfig | None = None
) -> None:
    """Warn when a library module entry lacks SOURCE reference metadata (W006)."""
    if "SOURCE" not in found_keys and names_library(module, _library_modules(cfg)):
        result.warning(
            result.binding_line,
            "W006",
            f"Library module {module!r} missing source metadata "
            "(reference file, e.g. SBHEAP.C:195 or deflate.c)",
        )


def check_W015_va_case(result: LintResult, va_str: str) -> None:
    """Warn on mixed-case hex digits in a VA literal (W015)."""
    if va_str and va_str.startswith("0x"):
        hex_digits = va_str[2:]
        if hex_digits != hex_digits.lower() and hex_digits != hex_digits.upper():
            result.warning(
                result.binding_line,
                "W015",
                f"VA '{va_str}' has mixed-case hex digits (prefer consistent case)",
            )


def check_config_rules(
    result: LintResult,
    found_keys: dict[str, str],
    cfg: ProjectConfig | None,
    *,
    own_key: str | None = None,
    known_folded: frozenset[str] | set[str] | None = None,
) -> None:
    """Config-aware checks (E012).

    A stacked shared-source address anchor for ANOTHER target (``/* ADDRESS: V1 0xVA */``
    in a file linted under V2) is not a mismatch: one ``src/shared`` file
    serves every target with one address anchor per target (ADR-010).  Accept any
    module that names a known project target; only a module naming NO
    target fires E012.
    """
    if cfg is None:
        return

    module = found_keys.get("MODULE", "")
    target_module_name = getattr(cfg, "module", None)
    if not module or not target_module_name:
        return
    mod_key = preset_module_key(module)
    target_key = own_key if own_key is not None else preset_module_key(str(target_module_name))
    if mod_key != target_key:
        if known_folded is not None:
            if mod_key in known_folded:
                return
        else:
            known = {target_key} | {
                preset_module_key(str(item))
                for item in (getattr(cfg, "target_modules", None) or ())
                if item
            }
            if mod_key in known:
                return
        result.error(
            result.binding_line,
            "E012",
            f"Module '{module}' doesn't match configured module '{target_module_name}'",
        )


def check_W016_section(
    result: LintResult,
    kind: str,
    found_keys: dict[str, str],
    module: str = "",
    va_int: int | None = None,
    section_for_va: Any = None,
    section_hits: list[MissingSection] | None = None,
) -> None:
    """Warn when a DATA/GLOBAL entry lacks SECTION metadata and record autofix hits (W016)."""
    if kind in DATA_KINDS and "SECTION" not in found_keys:
        result.warning(
            result.binding_line, "W016", f"{kind} metadata missing SECTION: (.data, .rdata, .bss)"
        )
        if (
            module
            and va_int is not None
            and section_for_va is not None
            and section_hits is not None
        ):
            section = section_for_va(va_int)
            if section:
                section_hits.append(MissingSection(module=module, va=va_int, section=section))


# ---------------------------------------------------------------------------
# Batch metadata store, data extent, provenance, type, and scaffold checks
# ---------------------------------------------------------------------------


def _read_store_doc(
    path: Path, description: str, raw_docs: dict[Path, tuple[Any, Exception | None]] | None
) -> tuple[Any, Exception | None]:
    """Read a metadata store once and optionally share across batch checks."""
    if raw_docs is not None and path in raw_docs:
        return raw_docs[path]
    from rebrew.metadata.storage import metadata_store, read_metadata_readonly

    store = metadata_store(path)
    if not store.exists():
        entry: tuple[Any, Exception | None] = (None, None)
    else:
        try:
            entry = (read_metadata_readonly(store, description), None)
        except (OSError, ValueError) as exc:
            entry = (None, exc)
    if raw_docs is not None:
        raw_docs[path] = entry
    return entry


_LINT_STORE_CACHE_VERSION = 1
_LINT_STORE_CACHE_MIN_BYTES = 262_144
_SAFE_IDENT_FILE_RE = re.compile(
    r"\A(?:[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}/)*[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}\.[A-Za-z0-9]{1,8}\Z"
)
_WIN_RESERVED_RE = re.compile(
    r"(?:^|/)(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|/|$)", re.IGNORECASE
)
_UTC_SAFE_STAMP_RE = re.compile(
    r"\A\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])"
    r"|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)"
    r"|02-(?:0[1-9]|1\d|2[0-8]))"
    r"T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|\+00:00)\Z"
)
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_SAFE_IDENT_FILE_MATCH = _SAFE_IDENT_FILE_RE.match
_WIN_RESERVED_SEARCH = _WIN_RESERVED_RE.search
_UTC_SAFE_STAMP_MATCH = _UTC_SAFE_STAMP_RE.match
_HEX64_MATCH = _HEX64_RE.match


def _lint_store_cache_path(path: Path) -> Path:
    """Sidecar path storing verified W031/W034 problems for a large metadata store."""
    return path.parent / ".rebrew" / "metadata-doc" / f"{path.name}.lint.json"


def _fingerprint_json(fingerprint: Any) -> list[Any]:
    """Normalize a store fingerprint tuple tree into JSON-comparable lists."""
    return [list(part) if isinstance(part, tuple) else part for part in fingerprint]


def _store_total_bytes(fingerprint: Any) -> int:
    """Total byte size across file-backed store members (0 for non-file stores)."""
    if not isinstance(fingerprint, tuple):
        return 0
    total = 0
    for part in fingerprint:
        if isinstance(part, tuple) and len(part) >= 4 and type(part[3]) is int:
            total += part[3]
        else:
            return 0
    return total


def _load_cached_store_lint(path: Path, store: Any) -> tuple[list[str], list[str]] | None:
    """Return cached ``(w031_problems, w034_problems)`` when fingerprint and content digest match."""
    try:
        fp = store.fingerprint()
    except OSError:
        return None
    if _store_total_bytes(fp) < _LINT_STORE_CACHE_MIN_BYTES:
        return None
    cache_path = _lint_store_cache_path(path)
    try:
        raw = cache_path.read_bytes()
    except OSError:
        return None
    try:
        payload = msgspec.json.decode(raw)
    except msgspec.DecodeError, ValueError:
        return None
    if (
        not isinstance(payload, dict)
        or payload.get("version") != _LINT_STORE_CACHE_VERSION
        or payload.get("fingerprint") != _fingerprint_json(fp)
    ):
        return None
    w031 = payload.get("w031")
    w034 = payload.get("w034")
    if not (isinstance(w031, list) and isinstance(w034, list)):
        return None
    try:
        digest = store_cache_digest(store)
    except OSError:
        return None
    if not digest or payload.get("digest") != digest:
        return None
    return w031, w034


def store_cache_digest(store: Any) -> str | None:
    """Content token of *store*, using its fast internal token where it has one."""
    cache_digest = getattr(store, "cache_digest", None)
    return store.digest() if cache_digest is None else cache_digest()


def _save_cached_store_lint(path: Path, store: Any, w031: list[str], w034: list[str]) -> None:
    """Best-effort atomic write of content-verified W031/W034 problems for large stores."""
    cache_path: Path | None = None
    try:
        fp = store.fingerprint()
        if _store_total_bytes(fp) < _LINT_STORE_CACHE_MIN_BYTES:
            return
        digest = store_cache_digest(store)
        if not digest:
            return
        cache_path = _lint_store_cache_path(path)
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        encoded = msgspec.json.encode(
            {
                "version": _LINT_STORE_CACHE_VERSION,
                "fingerprint": _fingerprint_json(fp),
                "digest": digest,
                "w031": w031,
                "w034": w034,
            }
        )
        atomic_write_text(cache_path, encoded.decode("utf-8"), encoding="utf-8")
    except OSError as exc:
        # Best-effort cache: a failed write only costs the next lint its
        # re-derivation, but the failure must stay diagnosable.
        log.debug("lint store cache write skipped for %s: %s", cache_path or path, exc)


def _w034_problems_for_doc(doc: dict[str, Any]) -> list[str]:
    """Collect W034 identity-path problems for a parsed metadata store mapping."""
    from rebrew.metadata.functions import validate_identity_file

    safe_file_match = _SAFE_IDENT_FILE_RE.match
    win_reserved_search = _WIN_RESERVED_RE.search
    seen_valid_files: set[str] = set()
    problems: list[str] = []
    for key, entry in doc.items():
        if not isinstance(entry, dict):
            continue
        raw_file = entry.get("file")
        if not raw_file:
            continue
        value = raw_file if type(raw_file) is str else str(raw_file)
        if value in seen_valid_files:
            continue
        if (
            len(value) <= 240
            and ".." not in value
            and safe_file_match(value) is not None
            and win_reserved_search(value) is None
        ):
            seen_valid_files.add(value)
            continue
        try:
            validate_identity_file(value)
            seen_valid_files.add(value)
        except ValueError as exc:
            problems.append(f"{key}: {exc}")
    return problems


def check_W031_metadata_store(
    cfg: ProjectConfig,
    *,
    raw_docs: dict[Path, tuple[Any, Exception | None]] | None = None,
    store_lint_cache: dict[Path, tuple[list[str], list[str]]] | None = None,
) -> list[LintResult]:
    """W031: the metadata TOMLs carry something a reader will not honour.

    Report unknown fields, invalid statuses or provenance, duplicate identities,
    and missing or incompatible format stamps. Valid top-level entries are the
    format stamp, binding rows, and the function store's ``source`` table. An
    unsupported format can prevent consumers from loading the store.
    """
    from rebrew.metadata.data import (
        DATA_METADATA_FIELDS,
        DATA_METADATA_FILENAME,
        DATA_STATUSES,
        DATA_STORAGE_KINDS,
        validate_data_field,
    )
    from rebrew.metadata.document import (
        FORMAT_KEY,
        FORMAT_VERSION,
        FUNCTION_FORMAT_VERSION,
        parse_metadata_key,
    )
    from rebrew.metadata.functions import (
        PROVENANCE_TAGS,
        SYNC_FIELD_RULES,
        validate_metadata_field,
    )
    from rebrew.metadata.source_schema import validate_source_metadata

    _utc_safe_stamp_match = _UTC_SAFE_STAMP_MATCH
    _hex64_match = _HEX64_MATCH
    _safe_ident_file_match = _SAFE_IDENT_FILE_MATCH
    _win_reserved_search = _WIN_RESERVED_SEARCH

    _safe_file_seen: set[str] = set()
    _valid_stamps: set[str] = set()
    _valid_ident_mods: set[str] = set()

    def _is_safe_ident_file(v: str) -> bool:
        if v in _safe_file_seen:
            return True
        if (
            len(v) <= 240
            and ".." not in v
            and _safe_ident_file_match(v) is not None
            and _win_reserved_search(v) is None
        ):
            _safe_file_seen.add(v)
            return True
        return False

    def _is_valid_utc_stamp(v: str) -> bool:
        if v in _valid_stamps:
            return True
        if _utc_safe_stamp_match(v) is not None:
            _valid_stamps.add(v)
            return True
        return False

    _history_event_keys = frozenset({"old_status", "new_status", "changed_at", "updated_by"})
    _history_statuses = frozenset(KNOWN_STATUSES) | {"UNKNOWN", ""}
    _all_verif_statuses = frozenset(KNOWN_STATUSES) | frozenset(DATA_STATUSES)
    _verif_writers = frozenset({"test", "verify"})
    _verif_non_str = frozenset(
        {"similarity", "aligned_pairs", "target_instructions", "candidate_instructions", "hunks"}
    )
    _verif_common_str_keys = frozenset(
        {"status", "writer", "input_hash", "measured_at", "linked_image"}
    )
    _verif_common_with_sim_keys = _verif_common_str_keys | {"similarity"}
    _bh_event_keys = frozenset(
        {"action", "reason", "changed_at", "previous", "replacement", "counterpart_va"}
    )
    _bh_actions = frozenset({"retire", "rebind"})
    _bh_prev_fields = frozenset(FUNCTION_IDENTITY_FIELDS) | {
        "status",
        "similarity",
        "size",
        "cflags",
        "toolchain",
        "verification",
        "blocker",
        "blocker_delta",
    }
    _bh_repl_fields = frozenset(FUNCTION_IDENTITY_FIELDS)
    _ident_fields = tuple(FUNCTION_IDENTITY_FIELDS)
    _origin_allowed = frozenset(name for rules in SYNC_FIELD_RULES.values() for name in rules)
    _plain_str_func_fields = frozenset(
        [
            "cflags",
            "toolchain",
            "blocker",
            "ghidra",
            "analysis",
            "note",
            "section",
            "source",
            "struct",
            "callers",
            "updated_by",
            "file",
            "symbol",
            "name",
            "kind",
        ]
    )
    _plain_str_data_fields = frozenset(
        [
            "name",
            "section",
            "type",
            "note",
            "link_symbol",
            "backing",
            "moved_from",
            "source",
            "updated_by",
            "symbol",
        ]
    )

    _verif_count_fields = frozenset(
        {"aligned_pairs", "target_instructions", "candidate_instructions", "hunks"}
    )

    _type = type
    _str = str
    _int = int
    _float = float
    _list = list
    _dict = dict

    def _fast_verification_ok(val: Any) -> bool:
        if _type(val) is not _dict:
            return False
        raw_status = val.get("status")
        writer = val.get("writer")
        input_hash = val.get("input_hash")
        if (
            _type(raw_status) is not _str
            or _type(writer) is not _str
            or _type(input_hash) is not _str
            or raw_status not in _all_verif_statuses
            or writer not in _verif_writers
            or _hex64_match(input_hash) is None
        ):
            return False
        measured_at = val.get("measured_at")
        if measured_at is not None:
            if _type(measured_at) is not _str or not _is_valid_utc_stamp(measured_at):
                return False
        elif "measured_at" in val:
            return False
        linked_image = val.get("linked_image")
        if linked_image is not None:
            if _type(linked_image) is not _str or not _is_safe_ident_file(linked_image):
                return False
        elif "linked_image" in val:
            return False
        vkeys = val.keys()
        if vkeys <= _verif_common_str_keys:
            return True
        if vkeys <= _verif_common_with_sim_keys:
            sim = val.get("similarity")
            return (_type(sim) is _float or _type(sim) is _int) and 0.0 <= sim <= 100.0
        if _verif_count_fields.isdisjoint(val):
            sim = val.get("similarity")
            if sim is None:
                if "similarity" in val:
                    return False
                return all(_type(v) is _str for v in val.values())
            if not ((_type(sim) is _float or _type(sim) is _int) and 0.0 <= sim <= 100.0):
                return False
            return all(_type(v) is _str or k == "similarity" for k, v in val.items())
        for k, v in val.items():
            if k in _verif_non_str:
                if k == "similarity":
                    if not ((_type(v) is _float or _type(v) is _int) and 0.0 <= v <= 100.0):
                        return False
                elif _type(v) is not _int or v < 0:
                    return False
            elif _type(v) is not _str:
                return False
        return True

    def _fast_status_history_ok(val: Any) -> bool:
        if _type(val) is not _list:
            return False
        for row in val:
            if _type(row) is not _dict or row.keys() != _history_event_keys:
                return False
            old_s = row["old_status"]
            new_s = row["new_status"]
            changed_at = row["changed_at"]
            updated_by = row["updated_by"]
            if (
                _type(old_s) is not _str
                or _type(new_s) is not _str
                or _type(changed_at) is not _str
                or _type(updated_by) is not _str
                or old_s not in _history_statuses
                or new_s not in _history_statuses
                or not _is_valid_utc_stamp(changed_at)
            ):
                return False
        return True

    def _fast_origins_ok(val: Any) -> bool:
        if _type(val) is not _dict:
            return False
        for origin_field, origin in val.items():
            if (
                _type(origin_field) is not _str
                or origin_field not in _origin_allowed
                or _type(origin) is not _dict
            ):
                return False
            for k, v in origin.items():
                if _type(k) is not _str or _type(v) is not _str:
                    return False
        return True

    def _fast_binding_history_ok(val: Any) -> bool:
        if _type(val) is not _list:
            return False
        for ev in val:
            if _type(ev) is not _dict or ev.keys() != _bh_event_keys:
                return False
            if ev["action"] not in _bh_actions:
                return False
            reason = ev["reason"]
            if (
                _type(reason) is not _str
                or not reason.strip()
                or not within_char_limit(reason, 2000)
            ):
                return False
            changed_at = ev["changed_at"]
            if _type(changed_at) is not _str or not _is_valid_utc_stamp(changed_at):
                return False
            counterpart = ev["counterpart_va"]
            if _type(counterpart) is not _int or counterpart < 0:
                return False
            prev = ev["previous"]
            repl = ev["replacement"]
            if _type(prev) is not _dict or not (prev.keys() <= _bh_prev_fields):
                return False
            if "verification" in prev and not _fast_verification_ok(prev["verification"]):
                return False
            if _type(repl) is not _dict or not (repl.keys() <= _bh_repl_fields):
                return False
            for claim in (prev, repl):
                for k in _ident_fields:
                    if k in claim and _type(claim[k]) is not _str:
                        return False
                fval = claim.get("file")
                if fval and (_type(fval) is not _str or not _is_safe_ident_file(fval)):
                    return False
        return True

    results: list[LintResult] = []

    def check_store(path: Path, fields: frozenset[str], *, data_store: bool) -> None:
        from rebrew.metadata.functions import validate_identity_file
        from rebrew.metadata.storage import metadata_store

        store: Any = None
        if raw_docs is None or path not in raw_docs:
            cached_pair = store_lint_cache.get(path) if store_lint_cache is not None else None
            if cached_pair is None:
                store = metadata_store(path)
                if not store.exists():
                    return
                cached_pair = _load_cached_store_lint(path, store)
                if cached_pair is not None and store_lint_cache is not None:
                    store_lint_cache[path] = cached_pair
            if cached_pair is not None:
                w031_cached = cached_pair[0]
                if w031_cached:
                    res = LintResult(path)
                    for problem in w031_cached:
                        res.warning(1, "W031", problem)
                    results.append(res)
                return
        doc, exc = _read_store_doc(path, "metadata lint", raw_docs)
        if exc is not None:
            # Returning here would report a clean run over a store this check
            # could not read, losing every W031 finding it holds.
            res = LintResult(path)
            res.warning(1, "W031", f"store could not be parsed, contents unchecked: {exc}")
            results.append(res)
            return
        if doc is None:
            return
        if not isinstance(doc, dict):
            res = LintResult(path)
            res.warning(1, "W031", "store is not a TOML table, contents unchecked")
            results.append(res)
            return
        problems: list[str] = []
        collect_w034 = store is not None
        w034_problems: list[str] = []
        expected_format = FORMAT_VERSION if data_store else FUNCTION_FORMAT_VERSION
        stamp = doc.get(FORMAT_KEY)
        if stamp is None:
            problems.append(
                f"no {FORMAT_KEY} stamp (a writer adds {FORMAT_KEY} = {expected_format})"
            )
        elif isinstance(stamp, bool) or stamp != expected_format:
            problems.append(f"{FORMAT_KEY} = {stamp!r}, this rebrew reads {expected_format}")
        known_fields_upper = {f.upper() for f in fields}
        known_fields_lower = frozenset(f.lower() for f in fields)
        meta_fields_lower = frozenset(f.lower() for f in METADATA_FIELDS)
        plain_str_fields = _plain_str_data_fields if data_store else _plain_str_func_fields
        identities: dict[tuple[str, int], str] = {}
        for key, entry in doc.items():
            if key == FORMAT_KEY:
                continue
            if collect_w034 and isinstance(entry, dict):
                raw_file = entry.get("file")
                if raw_file:
                    fvalue = raw_file if _type(raw_file) is _str else _str(raw_file)
                    if not _is_safe_ident_file(fvalue):
                        try:
                            validate_identity_file(fvalue)
                            _safe_file_seen.add(fvalue)
                        except ValueError as exc:
                            w034_problems.append(f"{key}: {exc}")
            if key == "source" and not data_store:
                try:
                    validate_source_metadata(entry)
                except ValueError as exc:
                    problems.append(f"source: {exc}")
                continue
            if not isinstance(entry, dict):
                problems.append(
                    f"top-level {key!r} is neither {FORMAT_KEY!r} nor a MODULE.0xVA entry"
                )
                continue
            dot = key.rfind(".")
            identity: tuple[str, int] | None = None
            if dot > 0 and key.startswith("0x", dot + 1):
                mod_part = key[:dot]
                if mod_part in _valid_ident_mods:
                    va_hex = key[dot + 3 :]
                    if va_hex.isalnum() and va_hex.isascii():
                        try:
                            identity = (mod_part, _int(va_hex, 16))
                        except ValueError:
                            identity = parse_metadata_key(key)
                    else:
                        identity = parse_metadata_key(key)
                elif key.isascii() and mod_part.isidentifier() and key[dot + 3 :].isalnum():
                    _valid_ident_mods.add(mod_part)
                    try:
                        identity = (mod_part, _int(key[dot + 3 :], 16))
                    except ValueError:
                        identity = parse_metadata_key(key)
                else:
                    identity = parse_metadata_key(key)
            else:
                identity = parse_metadata_key(key)
            if identity is None:
                problems.append(f"top-level {key!r} is not a MODULE.0xVA entry")
            elif identity in identities:
                problems.append(
                    f"duplicate metadata keys {identities[identity]!r} and {key!r} "
                    "resolve to the same module and VA; writes require consolidation"
                )
            else:
                identities[identity] = key
            all_known = entry.keys() <= known_fields_lower
            has_similarity = False
            has_updated_by = False
            has_updated_at = False
            updated_by_val: Any = None
            if all_known:
                for name, value in entry.items():
                    if name == "similarity":
                        has_similarity = True
                    elif name == "updated_by":
                        has_updated_by = True
                        updated_by_val = value
                    elif name == "updated_at":
                        has_updated_at = True
                    vtype = _type(value)
                    if vtype is _str:
                        if name in plain_str_fields:
                            continue
                        if name == "updated_at" and (not value or _is_valid_utc_stamp(value)):
                            continue
                        if data_store:
                            if (
                                (name == "storage_kind" and value in DATA_STORAGE_KINDS)
                                or (name == "status" and value in DATA_STATUSES)
                                or (name == "kind" and value in DATA_KINDS)
                            ):
                                continue
                        elif name == "status" and value in KNOWN_STATUSES:
                            continue
                    elif vtype is _int:
                        if name == "size" and value >= 0:
                            continue
                        if not data_store and name == "similarity" and 0 <= value <= 100:
                            continue
                    elif (
                        vtype is _float
                        and not data_store
                        and name == "similarity"
                        and 0 <= value <= 100
                    ):
                        continue
                    elif vtype is _list and not data_store:
                        if name == "status_history" and _fast_status_history_ok(value):
                            continue
                        if name == "binding_history" and _fast_binding_history_ok(value):
                            continue
                    elif vtype is _dict:
                        if name == "verification" and _fast_verification_ok(value):
                            continue
                        if name == "origins" and _fast_origins_ok(value):
                            continue
                    try:
                        if data_store:
                            validate_data_field(name, value)
                        elif name in meta_fields_lower:
                            validate_metadata_field(name, value, validate_only=True)
                            if (
                                name == "status"
                                and value not in KNOWN_STATUSES
                                and canonical_status(value) not in KNOWN_STATUSES
                            ):
                                raise ValueError(f"unknown STATUS {value!r}")
                        elif not isinstance(value, _str):
                            raise ValueError(f"{name} must be a string, got {value!r}")
                    except (TypeError, ValueError) as exc:
                        problems.append(f"{key}: {exc}")
            else:
                for name, value in entry.items():
                    name_str = name if _type(name) is _str else _str(name)
                    if name_str in known_fields_lower:
                        name_lower = name_str
                        canonical_key = True
                    else:
                        canonical_key = False
                        name_lower = name_str.lower()
                        if name_str.upper() not in known_fields_upper:
                            problems.append(
                                f"{key}: unknown field {name!r} (every reader ignores it)"
                            )
                            continue
                        if name_str != name_lower:
                            problems.append(f"{key}: field {name!r} must use lower-case spelling")
                    if name_lower == "similarity":
                        has_similarity = True
                    elif name_lower == "updated_by":
                        has_updated_by = True
                        updated_by_val = value
                    elif name_lower == "updated_at":
                        has_updated_at = True
                    if canonical_key:
                        vtype = _type(value)
                        if vtype is _str:
                            if name_lower in plain_str_fields:
                                continue
                            if name_lower == "updated_at" and (
                                not value or _is_valid_utc_stamp(value)
                            ):
                                continue
                            if data_store:
                                if (
                                    (name_lower == "storage_kind" and value in DATA_STORAGE_KINDS)
                                    or (name_lower == "status" and value in DATA_STATUSES)
                                    or (name_lower == "kind" and value in DATA_KINDS)
                                ):
                                    continue
                            elif name_lower == "status" and value in KNOWN_STATUSES:
                                continue
                        elif vtype is _int:
                            if name_lower == "size" and value >= 0:
                                continue
                            if not data_store and name_lower == "similarity" and 0 <= value <= 100:
                                continue
                        elif (
                            vtype is _float
                            and not data_store
                            and name_lower == "similarity"
                            and 0 <= value <= 100
                        ):
                            continue
                        elif vtype is _list and not data_store:
                            if name_lower == "status_history" and _fast_status_history_ok(value):
                                continue
                            if name_lower == "binding_history" and _fast_binding_history_ok(value):
                                continue
                        elif vtype is _dict:
                            if name_lower == "verification" and _fast_verification_ok(value):
                                continue
                            if name_lower == "origins" and _fast_origins_ok(value):
                                continue
                    try:
                        if data_store:
                            validate_data_field(name_str, value)
                        elif name_lower in meta_fields_lower:
                            validate_metadata_field(name_str, value, validate_only=True)
                            if (
                                name_lower == "status"
                                and value not in KNOWN_STATUSES
                                and canonical_status(value) not in KNOWN_STATUSES
                            ):
                                raise ValueError(f"unknown STATUS {value!r}")
                        elif not isinstance(value, _str):
                            raise ValueError(f"{name} must be a string, got {value!r}")
                    except (TypeError, ValueError) as exc:
                        problems.append(f"{key}: {exc}")
            if (
                not data_store
                and has_similarity
                and (
                    not entry.get("status")
                    or not isinstance(entry.get("verification"), _dict)
                    or entry.get("status") != entry.get("verification", {}).get("status")
                )
            ):
                problems.append(f"{key}: similarity requires a comparison verdict")
            if has_updated_by != has_updated_at:
                problems.append(
                    f"{key}: half a provenance pair (updated_by / updated_at are written together)"
                )
            if has_updated_by:
                tag = _str(updated_by_val or "")
                if tag and tag not in PROVENANCE_TAGS:
                    problems.append(f"{key}: unknown provenance tag {tag!r}")
        if store is not None:
            if store_lint_cache is not None:
                store_lint_cache[path] = (problems, w034_problems)
            _save_cached_store_lint(path, store, problems, w034_problems)
        if problems:
            res = LintResult(path)
            for problem in problems:
                res.warning(1, "W031", problem)
            results.append(res)

    # METADATA_FIELDS is upper-case while FUNCTION_IDENTITY_FIELDS is lower-case
    # (`file`, `symbol`, `name`, `kind`): compare both spellings, or a
    # canonical identity field reads as unknown.
    function_fields = frozenset(f.upper() for f in METADATA_FIELDS) | frozenset(
        f.upper() for f in FUNCTION_IDENTITY_FIELDS
    )
    check_store(
        (Path(cfg.metadata_dir) / "rebrew-functions.toml").resolve(),
        function_fields,
        data_store=False,
    )
    check_store(
        (Path(cfg.metadata_dir) / DATA_METADATA_FILENAME).resolve(),
        DATA_METADATA_FIELDS,
        data_store=True,
    )
    return results


def check_W034_identity_paths(
    cfg: ProjectConfig,
    *,
    raw_docs: dict[Path, tuple[Any, Exception | None]] | None = None,
    store_lint_cache: dict[Path, tuple[list[str], list[str]]] | None = None,
) -> list[LintResult]:
    """W034: invalid stored file identities or a store that cannot be checked."""
    from rebrew.metadata.data import DATA_METADATA_FILENAME
    from rebrew.metadata.storage import metadata_store

    results: list[LintResult] = []
    for filename in ("rebrew-functions.toml", DATA_METADATA_FILENAME):
        path = (Path(cfg.metadata_dir) / filename).resolve()
        problems: list[str] | None = None
        if store_lint_cache is not None and path in store_lint_cache:
            problems = store_lint_cache[path][1]
        elif raw_docs is None or path not in raw_docs:
            store = metadata_store(path)
            if not store.exists():
                continue
            cached_pair = _load_cached_store_lint(path, store)
            if cached_pair is not None:
                if store_lint_cache is not None:
                    store_lint_cache[path] = cached_pair
                problems = cached_pair[1]
        if problems is None:
            doc, exc = _read_store_doc(path, "metadata identity lint", raw_docs)
            if exc is not None:
                # An unreadable store hides every W034 finding in it, which reads
                # as a clean run over identities this check never saw.
                res = LintResult(path)
                res.warning(1, "W034", f"store could not be parsed, identities unchecked: {exc}")
                results.append(res)
                continue
            if doc is None:
                continue
            if not isinstance(doc, dict):
                res = LintResult(path)
                res.warning(1, "W034", "store is not a TOML table, identities unchecked")
                results.append(res)
                continue
            problems = _w034_problems_for_doc(doc)
        if not problems:
            continue
        res = LintResult(path)
        for problem in problems:
            res.warning(1, "W034", problem)
        results.append(res)
    return results


def check_W035_unknown_modules(
    cfg: ProjectConfig, *, preloaded_metadata: dict[tuple[str, int], dict[str, Any]] | None = None
) -> list[LintResult]:
    """W035: a store row whose module belongs to no target in this project.

    ``status`` / ``todo`` / the dashboards filter rows by module, so a row left
    behind by a renamed target is invisible everywhere while still sitting in
    the store.  Known modules are the project module, every target module, the
    active target's library modules, and every target's external libraries —
    a D3DX8 row is read while server.dll is the default, but only the TL client
    links d3dx8.lib, so that row is live, not stale.
    """
    from rebrew.metadata.functions import load_metadata

    known = {preset_module_key(str(getattr(cfg, "module", "") or ""))}
    known |= {preset_module_key(str(name)) for name in (getattr(cfg, "target_modules", None) or ())}
    for names in (
        getattr(cfg, "library_modules", None),
        getattr(cfg, "all_library_modules", None),
    ):
        for name in names or ():
            known |= library_module_keys(str(name))
    known.discard("")
    if not known:
        return []
    entries = (
        preloaded_metadata
        if preloaded_metadata is not None
        else load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    )
    distinct_modules = {str(module) for module, _va in entries}
    unmatched = {m for m in distinct_modules if known.isdisjoint(library_module_keys(m))}
    # One library whose older rows have the older name: one warning, for the name in the file.
    unknown = sorted(unmatched - {older_library_module(m) for m in unmatched})
    if not unknown:
        return []
    res = LintResult(Path("rebrew-functions.toml"))
    for module in unknown:
        res.warning(
            1,
            "W035",
            f"module {module!r} matches no target module or library module"
            " (rows for a renamed or removed target stay invisible to status/todo)",
        )
    return [res]


def check_W036_stray_metadata_store(cfg: ProjectConfig) -> list[LintResult]:
    """W036: a metadata store living outside the directory the readers use.

    The stores are resolved by directory, not by search: a tool asked for a
    module reads ``<metadata_dir>/rebrew-data.toml`` and gets **whatever is
    there**, with no fallback to another copy.  So a second ``rebrew-data.toml``
    somewhere else in the tree is not a backup -- it is a file that answers for
    a directory if a tool is pointed at it, and is invisible otherwise.

    Measured on guild-rebrew: a stray ``./rebrew-data.toml`` at the
    project root held **1** entry while the store in ``src/`` held **1170**,
    and `rebrew lint` reported 0 warnings.  Loaded against the root, the store
    resolves and returns the 1 entry with no complaint.

    Warn-only: a stray copy is not itself a defect, it is a thing that will be
    read by accident.
    """
    from rebrew.metadata.storage import project_metadata_stores

    store_names = {"rebrew-data.toml", "rebrew-functions.toml", SOURCE_PROVENANCE_FILENAME}
    dirs: set[Path] = set()
    for attr in ("metadata_dir", "reversed_dir", "shared_dir"):
        value = getattr(cfg, attr, None)
        if value:
            dirs.add(resolved_path(Path(value)))
    results: list[LintResult] = []
    skip = {".git", "build", ".scratch", "node_modules", ".venv"}
    project_root = resolved_path(Path(cfg.root))
    for store in project_metadata_stores(cfg.root, recursive=True):
        path = store.path
        if path.name not in store_names:
            continue
        # Ignore project descendants, not a parent hosting this project.
        parent = resolved_path(path.parent)
        parts = parent.relative_to(project_root, walk_up=True).parts
        if any(part in skip for part in parts):
            continue
        if parent in dirs:
            continue
        res = LintResult(filepath=path)
        res.warning(
            1,
            "W036",
            "metadata store outside the configured directory; readers resolve "
            "stores by directory, so this one answers for "
            f"{path.parent} and is invisible otherwise",
        )
        results.append(res)
    return results


def type_spelling(text: str) -> str:
    """*text* with whitespace collapsed and dropped beside punctuation."""
    # Spellings repeat per row and per source extent; memoize the reduction
    # so a store-wide lint pays it once per distinct type text.
    return _type_spelling(text)


@functools.lru_cache(maxsize=4096)
def _type_spelling(text: str) -> str:
    return _TYPE_SPELLING_RE.sub(r"\1", " ".join(text.split()))


def tiled_extent(
    end: int, tiles: list[tuple[int, str]], measure: Callable[..., tuple[str, int, int] | None]
) -> tuple[int, tuple[int, int, str] | None]:
    """End of a tiled allocation's contiguous definitions, and the first hole.

    *end* is where the leading definition stops; *tiles* are the backed
    ``(va, name)`` pieces in VA order.  A piece that starts inside the covered
    bytes is skipped: the walk measures coverage, and ``rebrew verify --data``
    checks where each definition lands.  A piece that starts later leaves a
    hole ``(start, stop, next piece)``; an unmeasurable piece ends the walk.
    """
    for piece_va, piece_name in tiles:
        if piece_va < end:
            continue
        if piece_va > end:
            return end, (end, piece_va, piece_name)
        piece = measure(piece_name, span=False)
        if piece is None:
            break
        end += piece[1]
    return end, None


def check_W037_data_definition(
    result: LintResult,
    text: str,
    filepath: Path,
    cfg: ProjectConfig,
    directory: Path,
    *,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    data_index: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None,
    extern_variables: list[Any] | None = None,
    relative_path: str | None = None,
) -> None:
    """W037: a data row's ``type`` / ``size`` disagree with its owning source.

    For every ``rebrew-data.toml`` row whose ``file`` names *filepath* and
    whose module belongs to the active target, find the file-scope definition
    of the row's ``name`` and compare its byte size with the extent of the
    row.  A row's ``size`` drives layout, verification and accounting, so a
    stale one silently claims bytes its symbol no longer owns (guild-rebrew
    ``g_gap_10034644``: the row said ``char[44]`` after a generator shrank the
    definition to 36 bytes, and the stale extent overlapped two globals).

    ``extern`` declarations are users, not the definition, and are ignored,
    except for ``storage_kind = "span"`` rows: a layout span has no standalone
    owner, so its owning file may hold only an ``extern`` inventory view
    (``extern unsigned char g_span[0x7];``), and that view is the extent the
    file records.  A definition still wins when the file has one.

    A tiled allocation is one reference allocation the source splits into a
    short leading definition plus separate definitions for its interior names
    and pads (guild-rebrew ``g_slot_table``: code needs the interior names as
    separate symbols for byte-identical codegen).  Its row keeps the full
    extent; each piece is an ``alias`` row whose ``backing`` names the
    allocation and whose name is defined in the same file.  The source extent
    is then the leading definition plus the pieces, walked in VA order while
    each starts where the previous one ends; a backed row without a definition
    here is a view and takes no part.  A hole before the next piece is
    reported as such; a tiling that ends short of or past the row is compared
    like a single definition.

    Skipped rather than guessed: a row or file without the name, a name with
    no definition (or span view) in the file, definitions that disagree with
    each other (``#if`` branches), and any size the x86_32 data model of
    :func:`rebrew.data.layout.data_symbol_size` cannot compute (struct, union
    and unknown typedef types, unsized arrays, other architectures).  Only
    byte sizes are compared, the row's ``size`` and its ``type``'s extent each
    against the source's: a spelling difference with equal size (``[0x104]``
    against ``[260]``, a typedef against its expansion) is not reported.
    """
    raw_rows: list[tuple[str, int, dict[str, Any]]] | None = None
    if data_index is not None and relative_path is not None:
        candidate = (
            relative_path
            if relative_path.isascii()
            else unicodedata.normalize("NFC", relative_path)
        )
        raw_rows = data_index.get(candidate)
        if not raw_rows:
            return
    from rebrew.c_syntax.parser import find_extern_variables
    from rebrew.data.layout import data_symbol_size
    from rebrew.metadata.data import data_file_index, data_rows_for_path, module_visible_to_target

    if raw_rows is not None:
        seen: set[tuple[str, int]] = set()
        rows: list[tuple[str, int, dict[str, Any]]] = []
        for module, va, entry in raw_rows:
            identity = (module, va)
            if identity in seen:
                continue
            seen.add(identity)
            if entry.get("name") and module_visible_to_target(module, cfg):
                rows.append((module, va, entry))
    else:
        try:
            index = (
                data_index
                if data_index is not None
                else (
                    data_file_index(directory, copy=False, data_entries=data_entries)
                    if data_entries is not None
                    else None
                )
            )
            rows = data_rows_for_path(directory, filepath, index=index)
        except OSError, ValueError:
            return  # W031 reports an unreadable store.
        rows = [
            (module, va, entry)
            for module, va, entry in rows
            if entry.get("name") and module_visible_to_target(module, cfg)
        ]
    if not rows:
        return
    variables = (
        extern_variables
        if extern_variables is not None
        else find_extern_variables(text, include_definitions=True)
    )
    defined: set[str] = set()
    for var in variables:
        if var.is_definition:
            defined.add(var.name)
    arch = str(getattr(cfg, "arch", "") or "x86_32")

    # Pre-partition declarations once: source_extent runs per data row (and
    # per tile), re-matching ``extern`` and re-deriving spellings each call.
    definitions_by_name: dict[str, list[Any]] = {}
    externs_by_name: dict[str, list[Any]] = {}
    for var in variables:
        bucket = externs_by_name if _EXTERN_DECL_RE.match(var.declaration) else definitions_by_name
        bucket.setdefault(var.name, []).append(var)

    extent_cache: dict[tuple[str, bool], tuple[str, int, int] | None] = {}

    def source_extent(name: str, *, span: bool) -> tuple[str, int, int] | None:
        """``(type, bytes, line)`` of *name*'s definition (or span view) here."""
        cache_key = (name, span)
        if cache_key in extent_cache:
            return extent_cache[cache_key]
        externs = externs_by_name.get(name, [])
        if name in defined:
            candidates = definitions_by_name.get(name) or externs
        elif span:
            candidates = externs
        else:
            extent_cache[cache_key] = None
            return None
        spellings = {type_spelling(v.type_str) for v in candidates}
        if len(spellings) != 1:
            extent_cache[cache_key] = None
            return None
        source_type = spellings.pop()
        size = data_symbol_size({"type": source_type}, arch=arch)
        result = (source_type, size, candidates[0].line) if size else None
        extent_cache[cache_key] = result
        return result

    pieces: dict[tuple[str, str], list[tuple[int, str]]] = {}
    for module, va, entry in rows:
        if (
            entry.get("storage_kind") == "alias"
            and entry.get("backing")
            and str(entry["name"]) in defined
        ):
            pieces.setdefault((module, str(entry["backing"])), []).append((va, str(entry["name"])))
    for module, va, entry in rows:
        name = str(entry["name"])
        found = source_extent(name, span=entry.get("storage_kind") == "span")
        if found is None:
            continue
        source_type, source_size, line = found
        row_type = type_spelling(str(entry.get("type") or ""))
        row_type_size = data_symbol_size({"type": row_type}, arch=arch) if row_type else 0
        row_size = data_symbol_size({"size": entry.get("size")}, arch=arch)
        row_desc = f"type {row_type!r} ({row_type_size or '?'} bytes)" if row_type else "no type"
        if row_size:
            row_desc += f", size {row_size}"
        where = f"data row {module}.0x{va:08x} {untrusted_ident(name)} says {row_desc}"
        tiles = sorted(p for p in pieces.get((module, name), []) if p[0] > va)
        if tiles:
            source_size, hole = tiled_extent(va + source_size, tiles, source_extent)
            source_size -= va
            if hole is not None and hole[0] < va + max(row_size, row_type_size):
                result.warning(
                    line,
                    "W037",
                    f"{where} but its tiled definition here leaves "
                    f"[0x{hole[0]:08x}, 0x{hole[1]:08x}) uncovered before "
                    f"{untrusted_ident(hole[2])}; define the missing piece and record it "
                    "with rebrew data set --storage-kind 0xVA=alias and "
                    f"rebrew data set --backing {shell_quote(f'0xVA={name}')}",
                )
                continue
            source_type = f"{source_type} plus {counted(len(tiles), 'backed definition')}"
        fixes: list[str] = []
        if row_type_size and row_type_size != source_size:
            fixes.append(
                f"rebrew data set --type 0x{va:08x}=TYPE ({source_size} bytes)"
                if tiles
                else f"rebrew data set --type {shell_quote(f'0x{va:08x}={source_type}')}"
            )
        if row_size and row_size != source_size:
            fixes.append(f"rebrew data set --size 0x{va:08x}={source_size}")
        if not fixes:
            continue
        kind = "tiled definition" if tiles else "definition" if name in defined else "span view"
        result.warning(
            line,
            "W037",
            f"{where} but its {kind} here is {source_type!r} ({source_size} bytes); "
            f"fix: {' and '.join(fixes)}",
        )


def check_W038_data_row_overlap(
    cfg: ProjectConfig,
    *,
    preloaded_data_metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> list[LintResult]:
    """W038: two named ``rebrew-data.toml`` rows of one module overlap.

    Each row's extent is ``[va, va + size)`` with the size from
    :func:`rebrew.data.layout.data_symbol_size` (explicit ``size``, else a
    computable ``type``); a row with no computable extent is skipped.  An
    ``alias`` row with a ``backing`` is a view inside another allocation and
    is excluded.  Two storage owners cannot share a byte, so an overlap is a
    stale extent (W037 usually names which row) or a view not yet recorded
    as one; ``rebrew status`` otherwise reports only the byte count it had to
    discount.  Rows touching end-to-start do not overlap.
    """
    from rebrew.data.layout import data_symbol_size
    from rebrew.metadata.data import DATA_METADATA_FILENAME

    arch = str(getattr(cfg, "arch", "") or "x86_32")
    by_module: dict[str, list[tuple[int, int, str]]] = {}
    entries = (
        preloaded_data_metadata
        if preloaded_data_metadata is not None
        else load_data_metadata(cfg.metadata_dir, deepcopy=False)
    )
    _int = int
    _str = str
    type_size_cache: dict[str, int] = {}
    for (module, va), entry in entries.items():
        name_raw = entry.get("name")
        if not name_raw:
            continue
        name = name_raw if type(name_raw) is _str else _str(name_raw)
        if entry.get("storage_kind") == "alias" and entry.get("backing"):
            continue
        raw_size = entry.get("size")
        if type(raw_size) is _int and raw_size > 0:
            size = raw_size
        elif raw_size is None or (type(raw_size) is _int and raw_size == 0):
            type_raw = entry.get("type")
            if not type_raw or not isinstance(type_raw, _str):
                continue
            cached_sz = type_size_cache.get(type_raw)
            if cached_sz is None:
                cached_sz = data_symbol_size({"type": type_raw}, arch=arch)
                type_size_cache[type_raw] = cached_sz
            size = cached_sz
        else:
            size = data_symbol_size(entry, arch=arch)
        if size > 0:
            mod_str = module if type(module) is _str else _str(module)
            by_module.setdefault(mod_str, []).append((va, va + size, name))
    problems: list[str] = []
    for module, spans in sorted(by_module.items()):
        spans.sort()
        reach: tuple[int, int, str] | None = None
        for span in spans:
            if reach is not None and span[0] < reach[1]:
                shared = min(reach[1], span[1]) - span[0]
                problems.append(
                    f"{module}.0x{reach[0]:08x} {untrusted_ident(reach[2])} "
                    f"[0x{reach[0]:08x}, 0x{reach[1]:08x}) overlaps "
                    f"{module}.0x{span[0]:08x} {untrusted_ident(span[2])} by {shared} bytes; "
                    "correct the stale size/type, or record a view with "
                    "rebrew data set --storage-kind 0xVA=alias --backing 0xVA=GLOBAL"
                )
            if reach is None or span[1] > reach[1]:
                reach = span
    if not problems:
        return []
    res = LintResult((Path(cfg.metadata_dir) / DATA_METADATA_FILENAME).resolve())
    for problem in problems:
        res.warning(1, "W038", problem)
    return [res]


def check_W039_answered_missing_size(
    cfg: ProjectConfig,
    *,
    preloaded_metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> list[LintResult]:
    """W039: a function row says ``MISSING_SIZE`` although it stores a size.

    Size writers drop the status now. Rows written before that keep it, and a
    LIBRARY row has no body whose comparison would replace it.
    """
    from rebrew.metadata.functions import METADATA_FILENAME, load_metadata

    entries = (
        preloaded_metadata
        if preloaded_metadata is not None
        else load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    )
    rows = sorted(key for key, entry in entries.items() if has_answered_missing_size(entry))
    if not rows:
        return []
    res = LintResult((Path(cfg.metadata_dir) / METADATA_FILENAME).resolve())
    for module, va in rows:
        res.warning(
            1,
            "W039",
            f"{untrusted_ident(module)}.0x{va:08x} has status MISSING_SIZE and size "
            f"{entries[module, va]['size']}; remove the status with rebrew verify --fix-sizes",
        )
    return [res]


def check_W033_agent_scaffold(
    cfg: ProjectConfig, *, skill_files_fn: Callable[[str], dict[str, bytes]] | None = None
) -> list[LintResult]:
    """W033: the rendered agent workflow instructions have drifted.

    ``rebrew init`` writes `AGENTS.md`, `PRINCIPLES.md` and `.agents/skills/`
    from the packaged sources; an installed rebrew that gained a workflow fact
    (a new command, a new lint code, a store the tools now read) leaves every
    existing project describing the old one, and an agent follows the file it
    finds.  Compared against the same public renderer `--refresh-agents` uses,
    so the check cannot drift from the fix.  `AGENTS.md` is not compared here:
    its content is profile-rendered, and `rebrew init --refresh-agents --check`
    covers it with the full report.
    """
    if skill_files_fn is None:
        raise ValueError("skill_files_fn is required to check rendered agent skills")

    # The shared scaffold follows the configured default, independently of
    # the target selected for lint. Programmatic configs may have no TOML.
    targets = getattr(cfg, "all_targets", [])
    target_name = str((targets[0] if targets else getattr(cfg, "target_name", "")) or "")
    if not target_name or not getattr(cfg, "root", None):
        return []
    if (Path(cfg.root) / "rebrew-project.toml").is_file():
        target_name = load_config(Path(cfg.root)).target_name

    expected = {f".agents/skills/{rel}": data for rel, data in skill_files_fn(target_name).items()}
    principles = Path(__file__).resolve().parent.parent / "PRINCIPLES.md"
    if principles.is_file():
        expected["PRINCIPLES.md"] = principles.read_bytes()

    drifted: list[str] = []
    for rel, want in sorted(expected.items()):
        path = Path(cfg.root) / rel
        if not path.is_file() or not file_bytes_equal(path, want):
            drifted.append(rel)
    # A rendered skill file the packaged tree no longer ships is stale too
    # (`--refresh-agents` prunes it): the agent would read a workflow that
    # describes commands the installed rebrew does not have.
    skills_root = Path(cfg.root) / ".agents" / "skills"
    if skills_root.is_dir():
        # Paths relative to the skills root, the unit the listing yields.
        prefix = ".agents/skills/"
        packaged = {rel[len(prefix) :] for rel in expected if rel.startswith(prefix)}
        for path in sorted(skills_root.rglob("*")):
            rel = path.relative_to(skills_root).as_posix()
            # `.rebrew-scaffold.json` is the render manifest `--refresh-agents`
            # writes beside the skills, not a skill; a dotfile is never one.
            if path.is_file() and not rel.startswith(".") and rel not in packaged:
                drifted.append(f".agents/skills/{rel}")
    if not drifted:
        return []

    res = LintResult(Path("AGENTS.md"))
    shown = ", ".join(drifted[:6]) + (f" and {len(drifted) - 6} more" if len(drifted) > 6 else "")
    res.warning(
        1,
        "W033",
        f"{counted(len(drifted), 'generated instruction file')} {agree(len(drifted), 'differs', 'differ')} from the installed "
        f"rebrew ({shown}); run rebrew init --refresh-agents",
    )
    return [res]


def check_W031_source_provenance(
    cfg: ProjectConfig,
    *,
    preloaded_records: list[Any] | None = None,
    preloaded_error: Exception | None = None,
    provenance_hashes_cache: dict[str, dict[str, str]] | None = None,
) -> list[LintResult]:
    """Surface invalid or stale source evidence rather than silently trusting it."""
    result = LintResult(Path(SOURCE_PROVENANCE_FILENAME))
    # The store root does not move while the check runs; the property walks the
    # ancestors, and one file can carry many provenance records.
    metadata_dir = cfg.metadata_dir
    if preloaded_error is not None:
        result.warning(1, "W031", f"invalid source provenance store: {preloaded_error}")
        return [result]
    if preloaded_records is not None:
        records = preloaded_records
    else:
        try:
            records = load_source_provenance(metadata_dir)
        except (OSError, ValueError) as exc:
            result.warning(1, "W031", f"invalid source provenance store: {exc}")
            return [result]
    known = {
        preset_module_key(str(module))
        for module in (getattr(cfg, "target_modules", None) or [cfg.module])
        if module
    }
    hashes: dict[str, dict[str, str]] = {}
    condition = compile_condition(cfg)
    metadata_root: Path | None = None
    target_mod_key = preset_module_key(cfg.module) if cfg.module else ""
    for record in records:
        label = f"{record.module}:{record.file}:{record.symbol}"
        if known and record.module not in known:
            result.warning(1, "W031", f"source provenance {label} names an unknown target module")
            continue
        if target_mod_key and record.module != target_mod_key:
            continue
        try:
            if record.file not in hashes:
                if provenance_hashes_cache is not None and record.file in provenance_hashes_cache:
                    hashes[record.file] = provenance_hashes_cache[record.file]
                else:
                    if metadata_root is None:
                        metadata_root = resolved_path(metadata_dir)
                    path = resolved_path(metadata_dir / record.file)
                    path.relative_to(metadata_root)
                    source, _ = read_source_text(path)
                    computed = function_definition_hashes(source, condition)
                    hashes[record.file] = computed
                    if provenance_hashes_cache is not None:
                        provenance_hashes_cache[record.file] = computed
            current = hashes[record.file].get(record.symbol)
        except (OSError, ValueError, ImportError) as exc:
            result.warning(1, "W031", f"source provenance {label} cannot be checked: {exc}")
            continue
        if current != record.source_hash:
            result.warning(
                1,
                "W031",
                f"stale source provenance for {label}; definition changed, moved or "
                "is ambiguous; review evidence again or use rebrew source document-assembly --clear",
            )
    return [result] if result.warnings else []


def check_W031_type_metadata(cfg: ProjectConfig) -> list[LintResult]:
    """Report invalid/stale managed type bindings without invoking the compiler."""
    from rebrew.c_syntax.type_metadata import TYPE_METADATA_FILENAME, check_types

    result = LintResult(Path(TYPE_METADATA_FILENAME))
    for finding in check_types(cfg):
        result.warning(1, "W031", f"type {finding['id']}:{finding['module']}: {finding['issue']}")
    return [result] if result.warnings else []
