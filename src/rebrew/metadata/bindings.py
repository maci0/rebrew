"""Join address-only source locations with authoritative function and data stores."""

from __future__ import annotations

import contextlib
import contextvars
import logging
import re
import threading
from dataclasses import dataclass, field, fields
from typing import override
lazy import bisect
lazy import copy
lazy import os
lazy import unicodedata
lazy from collections.abc import Callable, Generator, Iterable, Iterator
lazy from collections.abc import Set as AbstractSet
lazy from operator import attrgetter
lazy from pathlib import Path
lazy from typing import Any, ClassVar, Final

lazy import msgspec

from rebrew.errors import RebrewError
lazy from rebrew.c_syntax.parser import extract_function_name_from_line, strip_declspecs
lazy from rebrew.metadata.anchors import AddressAnchor, metadata_comments, parse_address_anchors
lazy from rebrew.metadata.document import copy_file_index, nfc_module
lazy from rebrew.utils import (
    atomic_write_bytes,
    fold_ident,
    is_library_header_name,
    is_racy_stat,
    library_module_keys,
    names_library,
    older_library_module,
    posix_child,
    preset_module_key,
    read_source_text,
    rel_display_path,
    resolved_path,
    split_source_lines,
    try_parse_int,
    within_char_limit,
)
lazy from rebrew.workspace.status import MATCHED_STATUSES

logger = logging.getLogger(__name__)


class SourceRefusal(RebrewError, ValueError):
    """Report source input that needs a contributor correction.

    Examples include forbidden metadata in a comment, an unreadable, ambiguous
    or conflicting address anchor, or a stored record bound to another file.
    The message names the file and line. :attr:`path` is the source as read and
    :attr:`line` the 1-based line, None when the refusal names none (an
    unparsable anchor).
    """

    STRUCTURED_FIELDS = (*RebrewError.STRUCTURED_FIELDS, "path", "line")
    #: Read back as None by :meth:`from_dict`, which omits a None field.
    line: int | None = None

    def __init__(self, message: str, *, path: str, line: int | None) -> None:
        super().__init__(message)
        self.path = path
        self.line = line


class BindingConflictError(RebrewError, ValueError):
    """A source's address anchor names another function than the record at its address."""

    STRUCTURED_FIELDS = (*RebrewError.STRUCTURED_FIELDS, "module", "va")

    def __init__(self, message: str, *, module: str = "", va: int = 0) -> None:
        super().__init__(message)
        self.module = module
        self.va = va


#: The open :func:`binding_conflicts` collectors, outermost first: each holds the
#: ``(module, va)`` keys of the function records skipped while it was open.
_BINDING_CONFLICTS: contextvars.ContextVar[tuple[set[tuple[str, int]], ...]] = (
    contextvars.ContextVar("rebrew_binding_conflicts", default=())
)
#: Guards every collector set: ``copy_context().run`` workers (``verify -j``,
#: GA pools under the top-level collector in ``rebrew.cli``) inherit the same
#: set objects, so the seen-check plus add in :func:`_record_conflict` must be
#: one locked section, not a check-then-act two peers can both pass (duplicate
#: warnings) or tear on a free-threaded build. Reentrant: owner-internal
#: locked sections read through :class:`ConflictCollector` snapshot methods,
#: which re-acquire it on the same thread.
_BINDING_CONFLICTS_LOCK = threading.RLock()
#: Set by :func:`strict_bindings`: a disagreeing record raises instead of being skipped.
_STRICT_BINDINGS: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "rebrew_strict_bindings", default=False
)


class ConflictCollector(set[tuple[str, int]]):
    """One :func:`binding_conflicts` collector, locked against its own workers.

    ``copy_context().run`` workers inherit the same set object and add to
    it under :data:`_BINDING_CONFLICTS_LOCK`; a plain ``set`` yielded from
    here would leave every owner-side read (``sorted(...)``, ``len(...)``,
    equality) iterating a set a late worker may still be adding to --
    ``RuntimeError: Set changed size during iteration``. Copying on read
    keeps the public ``set`` shape (tests compare it to set literals)
    while reads snapshot under the lock.
    """

    # Defining __eq__ without __hash__ (PLW1641): collectors are mutable
    # set views, unhashable like set itself; equality stays member-wise.
    __hash__: ClassVar[None] = None

    def _snapshot(self) -> set[tuple[str, int]]:
        with _BINDING_CONFLICTS_LOCK:
            return set(super().__iter__())

    @override
    def __iter__(self) -> Iterator[tuple[str, int]]:
        return iter(self._snapshot())

    @override
    def __len__(self) -> int:
        with _BINDING_CONFLICTS_LOCK:
            return super().__len__()

    @override
    def __contains__(self, key: object) -> bool:
        with _BINDING_CONFLICTS_LOCK:
            return super().__contains__(key)

    def __bool__(self) -> bool:
        with _BINDING_CONFLICTS_LOCK:
            return set.__len__(self) > 0

    @override
    def __eq__(self, other: object) -> bool:
        if isinstance(other, (set, frozenset)):
            return self._snapshot() == other
        return NotImplemented

    @override
    def copy(self) -> set[tuple[str, int]]:
        return self._snapshot()


@contextlib.contextmanager
def binding_conflicts() -> Generator[set[tuple[str, int]]]:
    """Collect the records reads skip because their source's anchor names another function.

    A record is logged once, by its key, while any collector that already saw it is open:
    one call wrapped in a collector logs it once however many readers walk the tree.
    """
    collected = ConflictCollector()
    token = _BINDING_CONFLICTS.set((*_BINDING_CONFLICTS.get(), collected))
    try:
        yield collected
    finally:
        _BINDING_CONFLICTS.reset(token)


@contextlib.contextmanager
def strict_bindings() -> Generator[None]:
    """Raise :class:`BindingConflictError` for a disagreeing record instead of skipping it.

    For writers: a write must not act on a function whose record and source disagree.
    """
    token = _STRICT_BINDINGS.set(True)
    try:
        yield
    finally:
        _STRICT_BINDINGS.reset(token)


def strict_bindings_active() -> bool:
    """True inside :func:`strict_bindings`."""
    return _STRICT_BINDINGS.get()


@dataclass(frozen=True, slots=True)
class _ReusedBindings:
    """One source's batch-read bindings and every input they were read from."""

    text: str
    syntax: Any
    anchors: tuple[Any, ...]
    inputs: tuple[Any, ...]
    bindings: tuple[SourceBinding, ...]


#: Set by :func:`reuse_source_bindings`: batch-read bindings by source and read options.
_REUSED_BINDINGS: contextvars.ContextVar[dict[tuple[Any, ...], _ReusedBindings] | None] = (
    contextvars.ContextVar("rebrew_reused_bindings", default=None)
)
#: Guards the shared ``_REUSED_BINDINGS`` dict: ``copy_context().run`` workers
#: inherit the same dict object, so its get/pop/store need this lock (the
#: input comparison and re-bind stay outside it). Same shape as
#: ``source.rename_ops._REUSED_BOUND_LOCK``.
_REUSED_BINDINGS_LOCK = threading.Lock()


@contextlib.contextmanager
def reuse_source_bindings() -> Generator[None]:
    """Reuse a source's batch-read bindings while every input they were read from is unchanged.

    For one process that rescans a tree between small edits (``rebrew source
    rename-batch``). Inside :func:`strict_bindings`, a :func:`read_source_bindings`
    call given all three store snapshots returns copies of its previous result
    when the source text, its address-comment syntax, the function rows whose
    ``file`` names it, the rows at its anchors and its data rows all compare
    equal. A source whose anchors reach a row with binding history is read again
    every time: that check looks at other sources.
    """
    token = _REUSED_BINDINGS.set({})
    try:
        yield
    finally:
        _REUSED_BINDINGS.reset(token)


def recorded_binding_conflicts() -> frozenset[tuple[str, int]]:
    """Return the records seen by all open :func:`binding_conflicts` collectors.

    Collectors include skipped records and records refused by
    :func:`strict_bindings`.
    """
    collectors = _BINDING_CONFLICTS.get()
    if not collectors:
        return frozenset()
    return frozenset(collectors[0])


#: Set by ``rebrew.ops.run_rebrew`` for a child command: the file the child writes the
#: ``[module, va]`` keys of the records its reads skipped to, as one JSON list, at exit.
SKIPPED_RECORDS_ENV = "REBREW_SKIPPED_RECORDS_FILE"


@contextlib.contextmanager
def report_skipped_records() -> Generator[None]:
    """Around a CLI command: write the records its reads skipped to :data:`SKIPPED_RECORDS_ENV`."""
    import json

    from rebrew.utils import atomic_write_text

    target = os.environ.get(SKIPPED_RECORDS_ENV)
    if not target:
        yield
        return
    with binding_conflicts() as skipped:
        try:
            yield
        finally:
            # Temp+rename: a child killed mid-write must not leave a truncated
            # JSON file the parent then parses (or fails to) as skipped keys.
            # The collector snapshots reads itself; no lock needed here.
            # A write failure must not mask the command's own outcome: the
            # parent tolerates a missing file as "no skipped records", so log
            # the loss instead of replacing the body's result or error.
            try:
                skipped_keys = sorted([m, va] for m, va in skipped)
                atomic_write_text(
                    Path(target),
                    json.dumps(skipped_keys),
                    encoding="utf-8",
                    durable=False,
                )
            except OSError as exc:
                logger.warning(
                    "could not write skipped-records file %s (%s: %s); "
                    "parent will see no skipped records",
                    target,
                    type(exc).__name__,
                    exc,
                )


def note_skipped_records(keys: Iterable[tuple[str, int]]) -> None:
    """Add records a child command skipped (and logged) to the open collectors."""
    items = tuple(keys)
    with _BINDING_CONFLICTS_LOCK:
        for collected in _BINDING_CONFLICTS.get():
            collected.update(items)


def replay_binding_conflicts(keys: Iterable[object]) -> None:
    """Report cached ``[module, va]`` keys of skipped records as a fresh read would.

    Malformed keys are ignored: they come from a derived cache.
    """
    for key in keys:
        if type(key) is list and len(key) == 2 and type(key[0]) is str and type(key[1]) is int:
            _record_conflict(key[0], key[1])


def _record_conflict(module: str, va: int) -> None:
    collectors = _BINDING_CONFLICTS.get()
    with _BINDING_CONFLICTS_LOCK:
        seen = any((module, va) in collected for collected in collectors)
        for collected in collectors:
            collected.add((module, va))
    if not seen and not _STRICT_BINDINGS.get():
        logger.warning(
            "skipping function record %s.0x%08x: its source's address anchor names another "
            "function (rebrew doctor reports it; rebrew intake repairs a generated stub)",
            module,
            va,
        )


MIN_VALID_VA = 0x1000
SYMBOL_KINDS = {"FUNCTION", "LIBRARY", "STUB", "GLOBAL", "DATA", "VTABLE", "STRING"}
FUNCTION_KINDS = frozenset({"FUNCTION", "LIBRARY", "STUB"})
DATA_KINDS = frozenset({"GLOBAL", "DATA", "VTABLE", "STRING"})
_STDCALL_RE = re.compile(r"\b(?:__stdcall|WINAPI|CALLBACK|APIENTRY)\b")
_FASTCALL_RE = re.compile(r"\b__fastcall\b")
_VECTORCALL_RE = re.compile(r"\b__vectorcall\b")
_CFLAGS_GLUED_RE = re.compile(r"^/\w+/\w+")
_ANGLE_BRACKET_RE = re.compile(r"[<>]")


def min_valid_va_for(cfg: Any) -> int:
    """The lowest legitimate function VA for a target's architecture.

    16-bit DOS targets (MZ/NE, ``x86_16``) address code from segment 0 —
    VAs legitimately start at 0 (the MZ code region base), so the 0x1000
    PE-era floor does not apply.  Returns ``0`` for ``x86_16`` targets,
    ``MIN_VALID_VA`` otherwise.
    """
    if getattr(cfg, "arch", "") == "x86_16":
        return 0
    return MIN_VALID_VA


def kind_for_module(module: str, status: str, library_modules: set[str] | None = None) -> str:
    """Derive expected kind type from module name and status.

    Args:
        module: Module identifier from metadata (e.g. "SERVER", "MSVCRT").
        status: Status string (e.g. "EXACT", "STUB").
        library_modules: Set of module names that should use LIBRARY kind.
                         ``None`` (default) is treated as empty.

    Returns:
        ``"STUB"`` if status is STUB, ``"LIBRARY"`` if module is in
        *library_modules*, otherwise ``"FUNCTION"``.

    """
    if status == "STUB":
        return "STUB"
    if names_library(module, library_modules):
        return "LIBRARY"
    return "FUNCTION"


def has_skip_annotation(
    filepath: Path,
    metadata_dir: Path | None = None,
    *,
    annotations: list[SourceBinding] | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> bool:
    """Return True if a function in *filepath* is marked as skippable.

    Checks ``rebrew-functions.toml`` metadata for a truthy ``skip`` field **or**
    ``status = "SKIP"`` on THIS file's own (module, va) entries only — a skip
    anywhere else in the project must not empty ``match batch``'s stub
    collection.  Both parking signals mean the same thing; matching only the
    ``skip`` field left ``status=SKIP`` entries in the GA/match batch.
    Returns ``False`` immediately when *metadata_dir* is ``None``.

    Pass *annotations* when the caller already parsed the file (with or
    without metadata overlay) to avoid a second structural parse.
    """
    if metadata_dir is None:
        return False
    from rebrew.metadata.functions import canonical_status, load_metadata

    entries = (
        function_entries
        if function_entries is not None
        else load_metadata(metadata_dir, deepcopy=False, slim=True)
    )
    anns = (
        annotations
        if annotations is not None
        else read_source_bindings(
            filepath, metadata_dir=metadata_dir, function_entries=function_entries
        )
    )
    for ann in anns:
        entry = entries.get((ann.module, ann.va), {})
        raw_skip = entry.get("skip", "")
        if raw_skip and str(raw_skip).strip().lower() not in ("", "0", "false", "no"):
            return True
        raw_status = entry.get("status", "")
        if raw_status and canonical_status(str(raw_status)) == "SKIP":
            return True
        # Metadata-overlaid parses already put STATUS on the SourceBinding.
        if canonical_status(getattr(ann, "status", "") or "") == "SKIP":
            return True
    return False


def resolve_symbol(entry: SourceBinding, filepath: Path) -> str:
    """Resolve a usable symbol name from an annotation, falling back to filename."""
    if entry.is_data:
        return entry.name
    symbol = entry.symbol
    if symbol and symbol != "?":
        return symbol
    if entry.name and entry.name != "?":
        return derive_c_symbol(entry.name, entry.prototype)
    return "_" + filepath.stem


def find_source_binding_by_symbol(
    bindings: Iterable[SourceBinding], symbol: str
) -> SourceBinding | None:
    """Pick the binding named by *symbol* through its C name or compiled symbol.

    A decorated symbol (``hook@@12``) also answers ``hook``, and ``__foo``
    answers ``_foo`` rather than ``foo``.
    """
    from rebrew.source.c_rename import c_name_from_symbol

    want = fold_ident(symbol.strip())
    for binding in bindings:
        candidates: list[str] = []
        if binding.name:
            candidates.append(fold_ident(binding.name.strip()))
        if binding.symbol and binding.symbol.strip():
            raw = binding.symbol.strip()
            candidates.append(fold_ident(raw))
            candidates.append(fold_ident(c_name_from_symbol(raw)))
        if want in candidates:
            return binding
    return None


_FIELD_ALIASES: Final[dict[str, str]] = {"globals": "globals_list"}

# Exact types SourceBinding.__deepcopy__ shares instead of copying: immutable
# scalars only (exact type match; a subclass or a tuple that could hold
# mutables never takes this path).
_COPY_SCALAR_TYPES: tuple[type, ...] = (
    str,
    bytes,
    int,
    float,
    complex,
    bool,
    type(None),
    frozenset,
)

#: Exact container types an empty value can be rebuilt from directly.  Only
#: these: a non-empty container, or one whose type may hold mutables, still
#: goes through ``copy.deepcopy``.
_EMPTY_CONTAINER_TYPES: tuple[type, ...] = (list, dict)


@dataclass
class SourceBinding:
    """A function or data identity with its source location and stored fields.

    Supports dict-like access (``ann["va"]``, ``ann["status"] = "EXACT"``)
    for interoperability with generic dict-processing code.
    """

    va: int = 0
    size: int = 0
    name: str = ""
    symbol: str = ""
    module: str = ""
    status: str = ""
    cflags: str = ""
    toolchain: str = ""  # per-function toolchain override (e.g. "msvc-5.0")
    kind: str = ""
    filepath: str = ""
    source: str = ""
    blocker: str = ""
    blocker_delta: int | None = None
    note: str = ""
    ghidra: str = ""
    # Parking signal from rebrew-functions.toml; distinct from status=SKIP
    # (a STUB entry can still be parked).
    skip: str = ""
    prototype: str = ""
    struct: str = ""
    callers: str = ""
    globals_list: list[str] = field(default_factory=list)
    locals: dict[str, Any] = field(default_factory=dict)
    comments: dict[str, Any] = field(default_factory=dict)
    section: str = ""  # .data, .rdata, .bss — used by DATA annotations
    line: int = 0  # 1-based address anchor line, or 0 without an anchor
    prove_constraints: dict[str, Any] = field(default_factory=dict)
    updated_by: str = ""
    updated_at: str = ""
    origins: dict[str, Any] = field(default_factory=dict)
    verification: dict[str, Any] = field(default_factory=dict)
    similarity: float | None = None
    comparison_inputs: dict[str, str] | None = field(default=None, repr=False)
    #: Identity the last comparison was measured under, stamped by verify
    #: before compiling.  The cache writer refuses to store a verdict when the
    #: current source/header state no longer matches it.  Not part of identity
    #: equality; it describes how the row was produced, not what the row is.
    verify_snapshot: dict[str, Any] | None = field(default=None, repr=False, compare=False)
    explicit_symbol: str = field(default="", repr=False, compare=False)

    # -- Dict-like access and field aliases --

    def __getitem__(self, key: str) -> Any:
        """Return the field value for *key* (supports field aliases)."""
        attr = _FIELD_ALIASES.get(key, key)
        try:
            return getattr(self, attr)
        except AttributeError:
            raise KeyError(key) from None

    def __setitem__(self, key: str, value: Any) -> None:
        """Set the field *key* to *value* (supports field aliases)."""
        attr = _FIELD_ALIASES.get(key, key)
        if hasattr(self, attr):
            object.__setattr__(self, attr, value)
        else:
            raise KeyError(key)

    # Per-class field-name cache, computed once per class, not per
    # __contains__ call.  Keyed by type: a subclass that adds a field must
    # not publish its names for the base (or the reverse), and the lock
    # makes the lazy fill one publication under concurrent workers.
    _field_names: ClassVar[dict[type[SourceBinding], frozenset[str]]] = {}
    _field_names_lock: ClassVar[threading.Lock] = threading.Lock()

    def __contains__(self, key: str) -> bool:
        """Return True if *key* (or its alias) is a field of this SourceBinding."""
        attr = _FIELD_ALIASES.get(key, key)
        # Map get and publish under one lock: an unlocked ``.get`` races a
        # peer's first ``__setitem__`` under free-threaded builds (lint /
        # match / verify workers share the class-level cache).
        with SourceBinding._field_names_lock:
            names = SourceBinding._field_names.get(type(self))
            if names is None:
                names = frozenset(f.name for f in fields(type(self)))
                SourceBinding._field_names[type(self)] = names
        return attr in names

    def get(self, key: str, default: Any = None) -> Any:
        """Return the value for *key*, or *default* if not present."""
        try:
            if type(self) is SourceBinding:
                return getattr(self, _FIELD_ALIASES.get(key, key), default)
            return self[key]
        except KeyError:
            return default

    def __deepcopy__(self, memo: dict[int, Any]) -> SourceBinding:
        """Copy mutable fields with isolation while sharing exact immutable scalars.

        Register the twin before copying fields to preserve cycles. Empty exact
        lists/dicts can be allocated directly; other values follow deepcopy
        without truth testing. One dictionary assignment installs the fields.
        """
        cls = type(self)
        twin = cls.__new__(cls)
        memo[id(self)] = twin
        fields_copy: dict[str, Any] = {}
        for name, value in self.__dict__.items():
            value_type = type(value)
            if value_type in _COPY_SCALAR_TYPES:
                fields_copy[name] = value
            elif value_type in _EMPTY_CONTAINER_TYPES and not value:
                fields_copy[name] = value_type()
            else:
                fields_copy[name] = copy.deepcopy(value, memo)
        twin.__dict__ = fields_copy
        return twin

    @property
    def is_data(self) -> bool:
        """True for data annotations (GLOBAL/DATA/VTABLE/STRING kinds) — never compiled."""
        return self.kind in DATA_KINDS

    @property
    def is_function(self) -> bool:
        """True for compilable code annotations (FUNCTION/LIBRARY/STUB).

        An empty ``kind`` also counts, so a caller scanning raw records
        can read this before the kind has been resolved.
        """
        if not self.kind:
            return True
        return self.kind in FUNCTION_KINDS

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dict for JSON output and generic dict processing."""
        d = {
            "va": self.va,
            "size": self.size,
            "name": self.name,
            "symbol": self.symbol,
            "module": self.module,
            "status": self.status,
            "cflags": self.cflags,
            "toolchain": self.toolchain,
            "kind": self.kind,
            "filepath": self.filepath,
            "source": self.source,
            "blocker": self.blocker,
            "blocker_delta": self.blocker_delta,
            "note": self.note,
            "ghidra": self.ghidra,
            "prototype": self.prototype,
            "struct": self.struct,
            "callers": self.callers,
            "globals": self.globals_list,
            "line": self.line,
            "skip": self.skip,
        }
        if self.section:
            d["section"] = self.section
        if self.prove_constraints:
            d["prove_constraints"] = self.prove_constraints
        if self.locals:
            d["locals"] = self.locals
        if self.comments:
            d["comments"] = self.comments
        if self.updated_by:
            d["updated_by"] = self.updated_by
        if self.updated_at:
            d["updated_at"] = self.updated_at
        if self.origins:
            d["origins"] = self.origins
        if self.verification:
            d["verification"] = self.verification
        if self.similarity is not None:
            d["similarity"] = self.similarity
        if self.comparison_inputs is not None:
            d["comparison_inputs"] = self.comparison_inputs
        if self.verify_snapshot is not None:
            d["verify_snapshot"] = self.verify_snapshot
        # Derived predicates ride along so dict-shaped annotations answer
        # the same "compilable?" question without re-spelling the sets.
        d["is_data"] = self.is_data
        d["is_function"] = self.is_function
        return d

    def validate(
        self,
        library_modules: set[str] | None = None,
        min_va: int = MIN_VALID_VA,
    ) -> tuple[list[str], list[str]]:
        """Validate annotation fields. Returns (errors, warnings)."""
        errors: list[str] = []
        warnings: list[str] = []

        if self.kind and self.kind not in SYMBOL_KINDS:
            errors.append(f"Invalid metadata kind: {self.kind}")

        if self.va < min_va:
            errors.append(f"VA 0x{self.va:x} is suspicious (below 0x{min_va:x})")

        # Only code annotations carry a byte size.  A data kind
        # (GLOBAL/DATA/VTABLE/STRING, see DATA_KINDS) describes a global whose
        # extent lives in rebrew-data.toml, so demanding size > 0 here rejected
        # files that `rebrew lint` accepts: one data kind in an
        # otherwise-valid source made `rebrew diff --fix-blocker` abort with
        # "Invalid SIZE: 0" and refuse to refresh that function's blocker.
        if not self.is_data and self.size <= 0:
            errors.append(f"Invalid SIZE: {self.size}")

        if self.cflags.strip():
            flags = self.cflags.strip().split()
            warnings.extend(
                f"CFLAGS token '{flag}' doesn't start with '/' or '-' "
                "(expected MSVC-style flags like /O2 /Gd)"
                for flag in flags
                if not flag.startswith("/") and not flag.startswith("-")
            )
            # Detect common typo: flags glued together like "/O2/Gd"
            warnings.extend(
                f"CFLAGS token '{flag}' looks like multiple flags glued together (missing space?)"
                for flag in flags
                if _CFLAGS_GLUED_RE.match(flag)
            )

        # A STUB-status function may keep either its STUB or FUNCTION kind
        # (status lives in rebrew-functions.toml). LIBRARY may use the binary's
        # target module: vendored source is still target-scoped, even when
        # attributed to a library.
        in_library = names_library(self.module, library_modules)
        if in_library or self.kind == "LIBRARY":
            expected_kind = "LIBRARY"
            kind_ok = self.kind == "LIBRARY"
        elif self.status == "STUB":
            expected_kind = "FUNCTION"
            kind_ok = self.kind in ("FUNCTION", "STUB")
        else:
            expected_kind = "FUNCTION"
            kind_ok = self.kind == "FUNCTION"
        if self.kind and not kind_ok:
            warnings.append(
                f"Kind {self.kind} inconsistent with module {self.module!r} "
                f"(expected {expected_kind})"
            )

        if self.status == "STUB" and not self.blocker:
            warnings.append("STUB function missing BLOCKER annotation")

        if in_library and not self.source:
            warnings.append(
                f"Library module {self.module!r} missing SOURCE annotation "
                "(reference file, e.g. SBHEAP.C:195 or deflate.c)"
            )

        if self.status == "NEAR_MATCHING" and self.kind == "STUB":
            warnings.append(f"Contradictory: status is {self.status} but kind is STUB")

        return errors, warnings


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

#: Stack bytes each of these types pushes under MSVC x86 stdcall/fastcall/
#: vectorcall decoration (``_name@N`` / ``@name@N`` / ``name@@N``). Missing
#: spellings fell through to :data:`_STDCALL_DEFAULT_SIZE` (4) and minted the
#: wrong symbol: ``void __stdcall foo(long double x)`` became ``_foo@4``
#: instead of ``_foo@8``, and the same for ``int64_t`` / ``DOUBLE`` /
#: ``DWORD64``. Keep this set aligned with the 8-byte names in
#: ``rebrew.data.layout._TYPE_SIZES`` plus ``long double`` (MSVC's 8-byte
#: long double) and the Windows ``DOUBLE`` typedef.
_STDCALL_TYPE_SIZES: dict[str, int] = {
    "double": 8,
    "DOUBLE": 8,
    "long double": 8,
    "__int64": 8,
    "unsigned __int64": 8,
    "signed __int64": 8,
    "long long": 8,
    "unsigned long long": 8,
    "signed long long": 8,
    "long long int": 8,
    "unsigned long long int": 8,
    "signed long long int": 8,
    "LONGLONG": 8,
    "ULONGLONG": 8,
    "DWORDLONG": 8,
    "DWORD64": 8,
    "INT64": 8,
    "UINT64": 8,
    "LONG64": 8,
    "ULONG64": 8,
    "int64_t": 8,
    "uint64_t": 8,
}
_STDCALL_DEFAULT_SIZE = 4  # int, char, short, pointers, etc. all push 4 bytes
_INDIRECT_DECLARATOR_TYPES = frozenset(
    {
        "pointer_declarator",
        "abstract_pointer_declarator",
        "array_declarator",
        "abstract_array_declarator",
        "function_declarator",
        "abstract_function_declarator",
        "parenthesized_declarator",
        "abstract_parenthesized_declarator",
    }
)


def _find_outer_param_list(root: Any) -> Any | None:
    """Return the outermost function_declarator's ``parameter_list`` node, or None."""
    pending = list(reversed(root.named_children))
    while pending:
        node = pending.pop()
        if node.type == "parameter_list":
            continue
        if node.type == "function_declarator":
            params = node.child_by_field_name("parameters")
            if params is not None and params.type == "parameter_list":
                return params
        pending.extend(reversed(node.named_children))
    return None


def _param_is_indirect(param_node: Any) -> bool:
    """True when *param_node* is a pointer, reference, array, or function pointer."""
    decl = param_node.child_by_field_name("declarator")
    if decl is None:
        return False
    return decl.type in _INDIRECT_DECLARATOR_TYPES


def _param_base_type(param_node: Any, data: bytes) -> str:
    """Normalized non-qualifier base type text of a ``parameter_declaration``."""
    from rebrew.c_syntax.parser import node_text

    parts: list[str] = []
    for child in param_node.named_children:
        if child.type in (
            "primitive_type",
            "sized_type_specifier",
            "type_identifier",
            "struct_specifier",
            "union_specifier",
            "enum_specifier",
        ):
            parts.append(" ".join(node_text(child, data).split()))
    return " ".join(parts)


def _without_template_arguments(text: str) -> str:
    """Remove matched angle brackets and their contents in one pass."""
    parts: list[str] = []
    openings: list[int] = []
    previous = 0
    for bracket in _ANGLE_BRACKET_RE.finditer(text):
        offset = bracket.start()
        parts.append(text[previous:offset])
        previous = bracket.end()
        if bracket[0] == "<":
            openings.append(len(parts))
            parts.append("<")
        elif openings:
            del parts[openings.pop() :]
        else:
            parts.append(">")
    parts.append(text[previous:])
    return "".join(parts)


def _calc_stdcall_param_size(proto: str) -> int | None:
    """Calculate the total parameter stack size for a __stdcall prototype.

    Parses the parameter list from a C prototype string via ``tree-sitter-c``
    and sums the stack sizes of each parameter.  Returns None if the prototype
    cannot be parsed (e.g. variadic ``...`` or missing parens).

    Examples::

        >>> _calc_stdcall_param_size("int __stdcall handler(int a, int b, int c)")
        12
        >>> _calc_stdcall_param_size("int WINAPI func(EXCEPTION_POINTERS* p)")
        4
        >>> _calc_stdcall_param_size("void __stdcall noargs(void)")
        0
    """
    from rebrew.c_syntax.parser import mask_msvc_syntax, node_text, parse_c_source

    # Strip C++ template argument lists (e.g. ``std::pair<int, int>``) so
    # nested commas inside angle brackets never split a parameter.
    cleaned = proto.strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].rstrip()
    cleaned = _without_template_arguments(cleaned)

    # Normalise C++ scope qualifiers (``::``) and reference declarators (``&``)
    # so the C grammar parses C++ prototypes cleanly (references push 4 bytes
    # on x86-32 just like pointers).
    cleaned = cleaned.replace("::", "__").replace("&", "*")
    masked = mask_msvc_syntax(cleaned)
    tree, data = parse_c_source(masked + ";")
    param_list = _find_outer_param_list(tree.root_node)
    if param_list is None:
        return None

    param_nodes: list[Any] = []
    for child in param_list.named_children:
        if child.type == "comment":
            continue
        if child.type == "variadic_parameter":
            return None
        if child.type == "parameter_declaration":
            param_nodes.append(child)
        elif "..." in node_text(child, data):
            return None

    if not param_nodes:
        return 0
    if len(param_nodes) == 1:
        only = param_nodes[0]
        if (
            only.child_by_field_name("declarator") is None
            and _param_base_type(only, data) == "void"
        ):
            return 0

    total = 0
    for param in param_nodes:
        if _param_is_indirect(param):
            total += _STDCALL_DEFAULT_SIZE
        else:
            base_type = _param_base_type(param, data)
            total += _STDCALL_TYPE_SIZES.get(base_type, _STDCALL_DEFAULT_SIZE)

    return total


def _convention_head(proto: str) -> str:
    """Return the text before the parameter list, without ``__declspec``.

    A convention inside a parameter (``void (__vectorcall *cb)(int)``) is
    not the function's own convention.
    """
    cleaned = strip_declspecs(proto)
    paren = cleaned.find("(")
    return cleaned if paren < 0 else cleaned[:paren]


def derive_c_symbol(name: str, c_func_proto: str) -> str:
    """MSVC symbol decoration for *name* from its prototype.

    ``"_" + name`` for __cdecl (default), ``"_" + name + "@N"`` for
    __stdcall/WINAPI, ``"@" + name + "@N"`` for __fastcall (ecx/edx args
    are still counted in the decoration's N on MSVC), ``name + "@@N"`` for
    __vectorcall (the whole parameter list, including register arguments).
    """
    if not name:
        return ""
    if not c_func_proto or (
        "__" not in c_func_proto
        and "WINAPI" not in c_func_proto
        and "CALLBACK" not in c_func_proto
        and "APIENTRY" not in c_func_proto
    ):
        return "_" + name
    symbol = "_" + name
    # Only conventions before the parameter list describe the function itself.
    head = _convention_head(c_func_proto)
    if head and "__vectorcall" in head and _VECTORCALL_RE.search(head):
        param_size = _calc_stdcall_param_size(c_func_proto)
        if param_size is not None:
            symbol = f"{name}@@{param_size}"
    elif head and "__fastcall" in head and _FASTCALL_RE.search(head):
        param_size = _calc_stdcall_param_size(c_func_proto)
        if param_size is not None:
            symbol = f"@{name}@{param_size}"
    elif head and _STDCALL_RE.search(head):
        param_size = _calc_stdcall_param_size(c_func_proto)
        if param_size is not None:
            symbol = f"_{name}@{param_size}"
    return symbol


_METADATA_FILE_INDEX: dict[int, dict[str, list[tuple[str, int, dict[str, Any]]]]] = {}
_METADATA_FILE_INDEX_MAX = 4

#: Pins each indexed document so a freed entry's ``id`` is never reused as a
#: live cache key.
_METADATA_FILE_INDEX_OWNER: dict[int, dict[tuple[str, int], dict[str, Any]]] = {}
_METADATA_MODULE_INDEX: dict[int, dict[tuple[str, int], list[tuple[str, dict[str, Any]]]]] = {}
_METADATA_MODULE_INDEX_OWNER: dict[int, dict[tuple[str, int], dict[str, Any]]] = {}
#: The owner hit, the oldest-entry eviction, and the two stores are one
#: check-then-act over two parallel dicts; ``rebrew match batch --jobs N`` reaches
#: this from pool threads.  Held only for the dict work; the index build below
#: walks the whole entry table and stays outside.
_METADATA_FILE_INDEX_LOCK = threading.Lock()


def clear_metadata_indexes() -> None:
    """Drop the file/module indexes; next lookups re-index the cached stores."""
    global _LAST_FILE_INDEX, _BH_CACHE_OWNER_ID, _BH_CACHE_OWNER_REF
    with _METADATA_FILE_INDEX_LOCK:
        _METADATA_FILE_INDEX.clear()
        _METADATA_FILE_INDEX_OWNER.clear()
        _METADATA_MODULE_INDEX.clear()
        _METADATA_MODULE_INDEX_OWNER.clear()
        _LAST_FILE_INDEX = (None, {})
    with _BH_CACHE_LOCK:
        _BH_CACHE_ROWS.clear()
        _BH_CACHE_OWNER_ID = 0
        _BH_CACHE_OWNER_REF = None


def _module_index_copy(
    index: dict[tuple[str, int], list[tuple[str, dict[str, Any]]]],
) -> dict[tuple[str, int], list[tuple[str, dict[str, Any]]]]:
    """A per-call copy of a built module index: new dict, new lists, new row dicts."""
    return {key: [(module, dict(entry)) for module, entry in rows] for key, rows in index.items()}


def _metadata_module_index(
    entries: dict[tuple[str, int], dict[str, Any]],
    *,
    copy: bool = True,
) -> dict[tuple[str, int], list[tuple[str, dict[str, Any]]]]:
    key = id(entries)
    with _METADATA_FILE_INDEX_LOCK:
        if _METADATA_MODULE_INDEX_OWNER.get(key) is entries:
            # ``.get``: owner and index are updated as a pair under this lock,
            # but a divergent miss must rebuild rather than KeyError.
            cached = _METADATA_MODULE_INDEX.get(key)
            if cached is not None:
                return _module_index_copy(cached) if copy else cached
    index: dict[tuple[str, int], list[tuple[str, dict[str, Any]]]] = {}
    for (module, va), entry in entries.items():
        for module_key in library_module_keys(module):
            index.setdefault((module_key, va), []).append((module, entry))
    with _METADATA_FILE_INDEX_LOCK:
        # A full clear drops the documents a peer worker is still matching
        # against, and a second worker that built the same document while
        # this one walked the table would overwrite a newer index.  Keep the
        # stored one, and evict the oldest entries past the cap.
        if _METADATA_MODULE_INDEX_OWNER.get(key) is entries:
            cached = _METADATA_MODULE_INDEX.get(key)
            if cached is not None:
                return _module_index_copy(cached) if copy else cached
        _METADATA_MODULE_INDEX[key] = index
        _METADATA_MODULE_INDEX_OWNER[key] = entries
        while len(_METADATA_MODULE_INDEX) > _METADATA_FILE_INDEX_MAX:
            oldest = next(iter(_METADATA_MODULE_INDEX))
            del _METADATA_MODULE_INDEX[oldest]
            _METADATA_MODULE_INDEX_OWNER.pop(oldest, None)
    return _module_index_copy(index) if copy else index


def _module_index_rows(
    entries: dict[tuple[str, int], dict[str, Any]], module: str, va: int
) -> list[tuple[str, dict[str, Any]]]:
    """Copies of the cached module-index rows for one *module* and *va* only.

    The rows of an ELF library are found by either of its names
    (:func:`~rebrew.utils.library_module_keys`).

    Anchor resolution looks up one key per anchor; copying the whole index
    per lookup made a file with many misses O(anchors x rows).  The copies
    still isolate row dicts, as in :func:`_metadata_module_index`.
    """
    ident = id(entries)
    index = None
    with _METADATA_FILE_INDEX_LOCK:
        if _METADATA_MODULE_INDEX_OWNER.get(ident) is entries:
            index = _METADATA_MODULE_INDEX.get(ident)
    if index is None:
        index = _metadata_module_index(entries, copy=False)
    rows = index.get((preset_module_key(module), va))
    if rows is None and (older := older_library_module(module)):
        rows = index.get((preset_module_key(older), va))
    return [(stored_module, dict(entry)) for stored_module, entry in rows or ()]


def _file_index_rows(
    entries_by_key: dict[tuple[str, int], dict[str, Any]], rel: str
) -> list[tuple[str, int, dict[str, Any]]]:
    """Copies of the cached-index rows for one ``file`` key only.

    ``function_rows_for_file`` is called once per source file; copying the
    whole index per call made a whole-tree scan O(files x rows).  The copy
    still isolates row dicts, as in :func:`_metadata_file_index`.
    """
    index = _metadata_file_index(entries_by_key, copy=False)
    return [(module, va, dict(entry)) for module, va, entry in index.get(rel, ())]


_LAST_FILE_INDEX: tuple[Any, dict[str, list[tuple[str, int, dict[str, Any]]]]] = (None, {})


def _metadata_file_index(
    entries_by_key: dict[tuple[str, int], dict[str, Any]],
    *,
    copy: bool = True,
) -> dict[str, list[tuple[str, int, dict[str, Any]]]]:
    """Index *entries_by_key* by its normalized ``file`` field.

    Keyed on the identity of the cached document, so a metadata reload
    invalidates the index and a fresh caller that mutated a deepcopy builds
    its own.

    When *copy* is True (default), each call returns copies of the rows.
    Read-only batch callers may pass ``copy=False`` to avoid cloning every
    row dict in the store.
    """
    global _LAST_FILE_INDEX
    # The (owner, index) pair is one snapshot read under the lock every
    # rebind takes: an unlocked unpack can tear across a peer's rebind
    # between the load and the check, returning another document's rows.
    with _METADATA_FILE_INDEX_LOCK:
        last_owner, last_index = _LAST_FILE_INDEX
    if last_owner is entries_by_key:
        return copy_file_index(last_index) if copy else last_index
    key = id(entries_by_key)
    with _METADATA_FILE_INDEX_LOCK:
        if _METADATA_FILE_INDEX_OWNER.get(key) is entries_by_key:
            cached = _METADATA_FILE_INDEX.get(key)
            if cached is not None:
                _LAST_FILE_INDEX = (entries_by_key, cached)
                return copy_file_index(cached) if copy else cached
    index: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    isascii = str.isascii
    normalize = unicodedata.normalize
    index_get = index.get
    for (module, va), entry in entries_by_key.items():
        raw_file = entry.get("file")
        if not raw_file:
            continue
        if type(raw_file) is str:
            bucket = index_get(raw_file)
            if bucket is not None:
                bucket.append((module, va, entry))
                continue
            stored = raw_file
        else:
            stored = str(raw_file)
        if "\\" in stored:
            stored = stored.replace("\\", "/")
        # NFC on both sides: stored identities are NFC (validate_identity_file),
        # but a decomposing volume hands back NFD path spellings from scan_files.
        norm = stored if isascii(stored) else normalize("NFC", stored)
        bucket = index_get(norm)
        if bucket is None:
            index[norm] = [(module, va, entry)]
        else:
            bucket.append((module, va, entry))
    with _METADATA_FILE_INDEX_LOCK:
        existing_index = _METADATA_FILE_INDEX.get(key)
        if existing_index is not None and _METADATA_FILE_INDEX_OWNER.get(key) is entries_by_key:
            _LAST_FILE_INDEX = (entries_by_key, existing_index)
            return copy_file_index(existing_index) if copy else existing_index
        _METADATA_FILE_INDEX[key] = index
        _METADATA_FILE_INDEX_OWNER[key] = entries_by_key
        _LAST_FILE_INDEX = (entries_by_key, index)
        while len(_METADATA_FILE_INDEX) > _METADATA_FILE_INDEX_MAX:
            oldest = next(iter(_METADATA_FILE_INDEX))
            del _METADATA_FILE_INDEX[oldest]
            _METADATA_FILE_INDEX_OWNER.pop(oldest, None)
    return copy_file_index(index) if copy else index


def _relative_posix(path: Path, base: Path) -> str:
    """``os.path.relpath`` with a slice for the common in-tree case.

    Both sides are already normalized ``Path`` spellings in the whole-tree
    binding pass, so an absolute *path* under an absolute *base* has the same
    relative spelling as ``os.path.relpath`` without the component walk.
    Returned NFC so it keys the metadata file index, whose stored identities
    are NFC: an NFD filename from a decomposing volume must hit them.
    """

    child = posix_child(os.fspath(path), os.fspath(base))
    rel = (child or ".") if child is not None else os.path.relpath(path, base).replace(os.sep, "/")
    return rel if rel.isascii() else unicodedata.normalize("NFC", rel)


def function_rows_for_file(
    filepath: Path,
    metadata_dir: Path,
    function_entries: dict[tuple[str, int], dict[str, Any]],
    *,
    project_root: Path | None = None,
) -> list[tuple[str, int, dict[str, Any]]]:
    """Exact source rows, respecting compiled libraries' project-root namespace.

    Without a prebuilt index only this file's rows are copied out of the
    cached index; whole-tree callers use :func:`_indexed_function_rows`
    over one index built for the scan.
    """
    from rebrew.metadata.functions import resolve_metadata_dir

    metadata_dir = resolve_metadata_dir(metadata_dir)
    project_root = project_root or _binding_project_root(metadata_dir)
    rel = _relative_posix(filepath, metadata_dir)
    if project_root == metadata_dir:
        return _file_index_rows(function_entries, rel)
    project_rel = _relative_posix(filepath, project_root)
    rows = [
        row for row in _file_index_rows(function_entries, rel) if row[2].get("kind") != "LIBRARY"
    ]
    # LIBRARY identities are written in two namespaces: project-relative by
    # the retired-rebind path, metadata-relative by the import mark writer.
    # Both spellings name this file; ``library_bindings_for_file`` decides a
    # VA is already covered, so the stored spelling must match one of them.
    seen = {(row[0], row[1]) for row in rows}
    rows.extend(
        row
        for row in _file_index_rows(function_entries, project_rel)
        if row[2].get("kind") == "LIBRARY" and (row[0], row[1]) not in seen
    )
    return rows


def _indexed_function_rows(
    filepath: Path,
    metadata_dir: Path,
    project_root: Path,
    index: dict[str, list[tuple[str, int, dict[str, Any]]]],
    *,
    relative_path: str | None = None,
) -> list[tuple[str, int, dict[str, Any]]]:
    rel = relative_path if relative_path is not None else _relative_posix(filepath, metadata_dir)
    if os.fspath(project_root) == os.fspath(metadata_dir) or project_root == metadata_dir:
        rows = index.get(rel)
        return list(rows) if rows else []
    project_rel = _relative_posix(filepath, project_root)
    non_library = [row for row in index.get(rel, ()) if row[2].get("kind") != "LIBRARY"]
    proj_rows = index.get(project_rel)
    if not proj_rows:
        return non_library
    seen = {(row[0], row[1]) for row in non_library}
    for row in proj_rows:
        if row[2].get("kind") == "LIBRARY" and (row[0], row[1]) not in seen:
            non_library.append(row)
    return non_library


def file_backed_by_metadata(
    filepath: Path,
    metadata_dir: Path,
    *,
    project_root: Path | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> bool:
    """True when a store row's ``file`` matches *filepath*.

    Lint can use this to recognize a canonical binding even when the source
    has no address anchor.
    *function_entries* and *data_entries* are the caller's already-loaded
    maps; omitted maps are read from *metadata_dir*. Explicit LIBRARY source
    bindings use exact paths relative to *project_root*, when supplied.
    """
    from rebrew.metadata.functions import resolve_metadata_dir

    metadata_dir = resolve_metadata_dir(metadata_dir)
    if function_entries is None:
        from rebrew.metadata.functions import load_metadata

        function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    if function_rows_for_file(filepath, metadata_dir, function_entries, project_root=project_root):
        return True
    # Indexed by stored file path (NFC, backslashes folded) instead of
    # rescanning every data row per anchor-free file; the index is memoized
    # per loaded document. The key is the file's own path, not its symlink
    # target, as for function rows and iter_source_bindings.
    from rebrew.metadata.data import data_file_index

    # ``_relative_posix`` matches ``function_rows_for_file`` above: ASCII skip
    # and the in-tree ``posix_child`` slice, not a fresh ``relpath``+NFC.
    rel = _relative_posix(filepath, metadata_dir)
    return bool(data_file_index(metadata_dir, copy=False, data_entries=data_entries).get(rel))


def _annotations_from_metadata(
    filepath: Path,
    target_name: str | None,
    base_dir: Path | None,
    metadata_dir: Path | None,
    *,
    project_root: Path | None = None,
    text: str | None = None,
    prototypes_needed: bool = True,
    anchored_prototypes: dict[str, str] | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    preloaded_data_rows: list[tuple[str, int, dict[str, Any]]] | None = None,
    include_evidence: bool = True,
    relative_path: str | None = None,
) -> list[SourceBinding]:
    """Build source bindings from canonical rows for this file.

    Function and data stores own identity and state. Optional address anchors
    provide declaration locations. Invalid stores raise instead of omitting rows.
    """
    if metadata_dir is None:
        return []
    results = _function_annotations_from_metadata(
        filepath,
        target_name,
        base_dir,
        metadata_dir,
        text=text,
        project_root=project_root,
        prototypes_needed=prototypes_needed,
        anchored_prototypes=anchored_prototypes,
        function_entries=function_entries,
        include_evidence=include_evidence,
        relative_path=relative_path,
    )
    if preloaded_data_rows is None or preloaded_data_rows:
        results.extend(
            _data_annotations_from_metadata(
                filepath,
                target_name,
                base_dir,
                metadata_dir,
                rows=preloaded_data_rows,
                relative_path=relative_path,
            )
        )
    if len(results) > 1:
        results.sort(key=attrgetter("va"))
    return results


def _binding_project_root(metadata_dir: Path) -> Path:
    """Resolve standalone reads from their metadata context, never the caller's CWD."""
    from rebrew.workspace.config import walk_up_to_root

    return walk_up_to_root(metadata_dir) or metadata_dir


def _function_annotations_from_metadata(
    filepath: Path,
    target_name: str | None,
    base_dir: Path | None,
    metadata_dir: Path,
    *,
    project_root: Path | None = None,
    text: str | None = None,
    prototypes_needed: bool = True,
    anchored_prototypes: dict[str, str] | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    rows: list[tuple[str, int, dict[str, Any]]] | None = None,
    library_only: bool = False,
    include_evidence: bool = True,
    relative_path: str | None = None,
    display_path: str | None = None,
    apply_fn: Any = None,
    target_key: str | None = None,
    default_apply: Any = None,
    known_statuses: Any = None,
) -> list[SourceBinding]:
    """Function rows from ``rebrew-functions.toml`` whose ``file`` matches."""
    if apply_fn is None:
        from rebrew.metadata.functions import apply_metadata_entry

        apply_fn = apply_metadata_entry

    if rows is None:
        if function_entries is None:
            from rebrew.metadata.functions import load_metadata

            entries_by_key = load_metadata(metadata_dir, deepcopy=False, slim=not include_evidence)
        else:
            entries_by_key = function_entries
        effective_root = project_root or _binding_project_root(metadata_dir)
        file_index = _metadata_file_index(entries_by_key, copy=False)
        rows = _indexed_function_rows(
            filepath, metadata_dir, effective_root, file_index, relative_path=relative_path
        )
        if library_only and project_root is not None and Path(project_root) != Path(metadata_dir):
            # Headers carry LIBRARY rows written in both namespaces:
            # project-relative (the rebind path, the current mark writer)
            # and metadata-relative (rows recorded by the earlier mark
            # writer).  A library header is never a compiled source, so the
            # metadata-relative spelling counts here and only here; the
            # compiled-source namespace guard in ``function_rows_for_file``
            # is unchanged.
            seen = {(row[0], row[1]) for row in rows}
            meta_rel = (
                relative_path
                if relative_path is not None
                else _relative_posix(filepath, metadata_dir)
            )
            for row in file_index.get(meta_rel, ()):
                if row[2].get("kind") == "LIBRARY" and (row[0], row[1]) not in seen:
                    rows.append(row)
                    seen.add((row[0], row[1]))

    rel = (
        display_path
        if display_path is not None
        else (filepath.name if base_dir is None else rel_display_path(filepath, base_dir))
    )
    results: list[SourceBinding] = []
    prototypes: _DefinitionPrototypes | None = None
    # The target spelling is fixed for this file; folding it once keeps a
    # whole-tree pass from normalizing the same name per metadata row.
    if target_key is None:
        target_key = (
            target_name
            if target_name and target_name.isascii() and target_name.isupper()
            else (preset_module_key(target_name) if target_name else "")
        )
    sb_cls = SourceBinding
    results_append = results.append
    if not prototypes_needed:
        if default_apply is None or known_statuses is None:
            from rebrew.metadata.functions import KNOWN_STATUSES, apply_metadata_entry

            if default_apply is None:
                default_apply = apply_metadata_entry
            if known_statuses is None:
                known_statuses = KNOWN_STATUSES
        use_fast_path = apply_fn is default_apply
        for module, va, entry in rows:
            if (
                target_key
                and module
                and module != target_name
                and preset_module_key(module) != target_key
            ):
                continue
            if use_fast_path and type(entry) is dict:
                kind = "FUNCTION"
                symbol = ""
                name = ""
                size = 0
                status = ""
                cflags = ""
                note = ""
                globals_list: list[str] | None = None
                updated_by = ""
                updated_at = ""
                origins: dict[str, Any] | None = None
                verification: dict[str, Any] | None = None
                fallback = False
                for k, v in entry.items():
                    if k == "name":
                        name = v if type(v) is str else str(v)
                    elif k == "symbol":
                        symbol = v if type(v) is str else str(v)
                    elif k == "kind":
                        kind = v if type(v) is str else str(v)
                    elif k == "size":
                        if type(v) is int and v >= 0:
                            size = v
                        else:
                            fallback = True
                    elif k == "status":
                        if type(v) is str and v in known_statuses:
                            status = v
                        else:
                            fallback = True
                    elif k == "cflags":
                        cflags = v if type(v) is str else str(v)
                    elif k == "note":
                        note = v if type(v) is str else str(v)
                    elif k == "globals":
                        if v is not None:
                            if type(v) is list:
                                for g in v:
                                    if type(g) is not str:
                                        fallback = True
                                        break
                                else:
                                    globals_list = v.copy()
                            else:
                                fallback = True
                    elif k == "updated_by":
                        updated_by = v if type(v) is str else str(v)
                    elif k == "updated_at":
                        updated_at = v if type(v) is str else str(v)
                    elif k == "origins":
                        if include_evidence and v is not None:
                            if type(v) is dict:
                                if v:
                                    for sv in v.values():
                                        if type(sv) is not str:
                                            fallback = True
                                            break
                                    else:
                                        origins = v.copy()
                                else:
                                    origins = {}
                            else:
                                fallback = True
                    elif k == "verification":
                        if include_evidence and v is not None:
                            if type(v) is dict:
                                if v:
                                    for sk, sv in v.items():
                                        if type(sk) is not str or type(sv) is not str:
                                            fallback = True
                                            break
                                    else:
                                        verification = v.copy()
                                else:
                                    verification = {}
                            else:
                                fallback = True
                    elif k == "file":
                        continue
                    else:
                        fallback = True
                if not fallback:
                    ann = sb_cls(va, size, name, symbol, module, kind=kind, filepath=rel)
                    if status:
                        ann.status = status
                    if cflags:
                        ann.cflags = cflags
                    if note:
                        ann.note = note
                    if globals_list is not None:
                        ann.globals_list = globals_list
                    if updated_by:
                        ann.updated_by = updated_by
                    if updated_at:
                        ann.updated_at = updated_at
                    if origins is not None:
                        ann.origins = origins
                    if verification is not None:
                        ann.verification = verification
                    results_append(ann)
                    continue
            get = entry.get
            kind = get("kind", "FUNCTION")
            symbol = get("symbol", "")
            name = get("name", "")
            ann = sb_cls(
                va,
                0,
                name if type(name) is str else str(name),
                symbol if type(symbol) is str else str(symbol),
                module,
                kind=kind if type(kind) is str else str(kind),
                filepath=rel,
            )
            apply_fn(ann, entry, include_evidence=include_evidence)
            results_append(ann)
        return results
    for module, va, entry in rows:
        if (
            target_key
            and module
            and module != target_name
            and preset_module_key(module) != target_key
        ):
            continue
        get = entry.get
        kind = get("kind", "FUNCTION")
        symbol = get("symbol", "")
        name = get("name", "")
        ann = sb_cls(
            va,
            0,
            name if type(name) is str else str(name),
            symbol if type(symbol) is str else str(symbol),
            module,
            kind=kind if type(kind) is str else str(kind),
            filepath=rel,
        )
        apply_fn(ann, entry, include_evidence=include_evidence)
        if anchored_prototypes is not None and ann.name in anchored_prototypes:
            ann.prototype = anchored_prototypes[ann.name]
        else:
            if prototypes is None:
                prototypes = _DefinitionPrototypes(filepath, text)
            ann.prototype = prototypes.get(ann.name)
        results_append(ann)
    return results


class _DefinitionPrototypes:
    """Read function prototypes from C definitions, independently of anchors."""

    def __init__(self, filepath: Path, text: str | None = None) -> None:
        try:
            if text is None:
                text, _ = read_source_text(filepath)
        except OSError as exc:
            logger.warning("cannot read %s for its function prototypes: %s", filepath, exc)
            text = ""
        self._text = text
        self._lines = split_source_lines(text)
        self._found: dict[str, str] = {}
        self._parsed = not text
        self._simple_source = bool(
            text
            and "/*" not in text
            and "//" not in text
            and "#" not in text
            and '"' not in text
            and "'" not in text
        )
        self._first_probe = True
        self._by_name: dict[str, list[int]] | None = None

    def _ensure_parsed(self) -> None:
        if self._parsed:
            return
        from rebrew.c_syntax.parser import function_signatures

        self._found.update(function_signatures(self._text))
        self._parsed = True

    def _trivial_signature(self, name: str) -> str | None:
        """Extract a unique simple C definition header without invoking tree-sitter.

        Only runs on plain C sources free of comments, preprocessor directives,
        and literals. Returns ``None`` on any ambiguity so the caller falls back
        to tree-sitter ``function_signatures``.
        """
        needle = f"{name}("
        needle_sp = f"{name} ("
        matched: str | None = None
        lines = self._lines
        n_lines = len(lines)
        for index, raw_line in enumerate(lines):
            if needle not in raw_line and needle_sp not in raw_line:
                continue
            stripped = raw_line.strip()
            if stripped.endswith(";") or "(" not in stripped or ")" not in stripped:
                continue
            if "{" in stripped:
                header = stripped.split("{", 1)[0].strip()
            else:
                following = next(
                    (lines[i].strip() for i in range(index + 1, n_lines) if lines[i].strip()), ""
                )
                if not following.startswith("{"):
                    continue
                header = stripped
            if not header.endswith(")"):
                return None
            paren_idx = header.find("(")
            if paren_idx <= 0 or header.count("(") != header.count(")"):
                return None
            before = header[:paren_idx].strip()
            if not before or not all(ch.isalnum() or ch in "_ *" for ch in before):
                return None
            last_tok = before.replace("*", " ").split()[-1]
            if last_tok != name:
                return None
            sig = " ".join(header.split())
            if matched is not None:
                return None
            matched = sig
        return matched if matched is not None else ""

    def get(self, name: str) -> str:
        """The signature of *name*'s definition, or ``""``."""
        if not name:
            return ""
        found = self._found.get(name)
        if found is not None:
            return found
        if not self._parsed and self._simple_source:
            sig = self._trivial_signature(name)
            if sig is not None:
                self._found[name] = sig
                return sig
        self._ensure_parsed()
        if name not in self._found:
            self._found[name] = self._line_signature(name)
        return self._found[name]

    def _line_signature(self, name: str) -> str:
        lines = self._lines
        if self._by_name is None:
            # One absent name need not build the index. Further misses must
            # use it, even if every stored name is stale.
            if self._first_probe:
                self._first_probe = False
                text = "\n".join(lines)
                if f"{name}(" not in text and f"{name} (" not in text:
                    return ""
            by_name: dict[str, list[int]] = {}
            for pos, raw_line in enumerate(lines):
                stripped_line = raw_line.strip()
                if "(" not in stripped_line or stripped_line.endswith(";"):
                    continue
                head = stripped_line.split("(", 1)[0]
                for token in head.replace("*", " ").split():
                    by_name.setdefault(token, []).append(pos)
            self._by_name = by_name
        for index in self._by_name.get(name, ()):
            line = lines[index]
            stripped = line.strip()
            if f"{name}(" not in stripped.replace(" (", "(") or stripped.endswith(";"):
                continue
            following = next(
                (lines[i].strip() for i in range(index + 1, len(lines)) if lines[i].strip()), ""
            )
            if not (stripped.endswith("{") or following.startswith("{")):
                continue
            parsed = extract_function_name_from_line(stripped)
            if parsed is not None and parsed[0] == name:
                return " ".join(parsed[1].split())
        return ""


_DATA_MISSING = object()


def _data_annotations_from_metadata(
    filepath: Path,
    target_name: str | None,
    base_dir: Path | None,
    metadata_dir: Path,
    *,
    rows: list[tuple[str, int, dict[str, Any]]] | None = None,
    display_path: str | None = None,
    relative_path: str | None = None,
) -> list[SourceBinding]:
    """Data rows from ``rebrew-data.toml`` whose ``file`` matches.

    ``kind`` comes from the row, defaulting to ``DATA`` when unspecified.
    Data identities never compile as functions.
    The target filter matches function synthesis: another target's module
    is omitted when *target_name* is set.
    """
    if rows is None:
        from rebrew.metadata.data import data_rows_for_path

        rows = data_rows_for_path(metadata_dir, filepath, relative_path=relative_path)
    if not rows:
        return []
    rel = display_path if display_path is not None else rel_display_path(filepath, base_dir)
    results: list[SourceBinding] = []
    results_append = results.append
    sb_cls = SourceBinding
    data_kinds = DATA_KINDS
    missing = _DATA_MISSING
    parse_int: Any = None
    # Match the function synthesis filter: skip the fold when the raw
    # spelling already equals the target name.
    target_key = (
        target_name
        if target_name and target_name.isascii() and target_name.isupper()
        else (preset_module_key(target_name) if target_name else "")
    )
    for module, va, entry in rows:
        if (
            target_key
            and module
            and module != target_name
            and preset_module_key(module) != target_key
        ):
            continue
        get = entry.get
        raw_kind = get("kind")
        if raw_kind:
            kind = raw_kind if type(raw_kind) is str else str(raw_kind)
            if kind not in data_kinds:
                continue
        else:
            kind = "DATA"
        raw_name = get("name")
        name = raw_name if type(raw_name) is str else (str(raw_name) if raw_name else "")
        ann = sb_cls(va, 0, name, "", module, kind=kind, filepath=rel)
        raw_size = get("size", missing)
        if raw_size is not missing:
            if type(raw_size) is int:
                if raw_size >= 0:
                    ann.size = raw_size
                else:
                    logger.warning(
                        "rebrew-data.toml size for %s[0x%x] is negative (%r); "
                        "leaving the synthesized annotation's size at 0",
                        module or "?",
                        va,
                        raw_size,
                    )
            else:
                if parse_int is None:
                    from rebrew.metadata.functions import as_metadata_int

                    parse_int = as_metadata_int
                try:
                    parsed_size = parse_int(raw_size)
                except (TypeError, ValueError) as exc:
                    logger.warning(
                        "rebrew-data.toml size for %s[0x%x] is not an integer (%r: %s); "
                        "leaving the synthesized annotation's size at 0",
                        module or "?",
                        va,
                        raw_size,
                        exc,
                    )
                else:
                    # Writers refuse negatives; a hand-edited row must not become
                    # a back-facing extent in placement / pair / BSS consumers.
                    if parsed_size < 0:
                        logger.warning(
                            "rebrew-data.toml size for %s[0x%x] is negative (%r); "
                            "leaving the synthesized annotation's size at 0",
                            module or "?",
                            va,
                            raw_size,
                        )
                    else:
                        ann.size = parsed_size
        section = get("section")
        if section:
            ann.section = section if type(section) is str else str(section)
        note = get("note")
        if note:
            ann.note = note if type(note) is str else str(note)
        results_append(ann)
    return results


_ANCHOR_SIDECAR_VERSION = 1
_ANCHOR_SIDECAR_MAX_ENTRIES = 16384


def _anchor_sidecar_path(metadata_root: Path) -> Path:
    return metadata_root / ".rebrew" / "metadata-doc" / "source-anchors.json"


def _load_anchor_sidecar(metadata_root: Path) -> dict[str, list[Any]]:
    cache_path = _anchor_sidecar_path(metadata_root)
    try:
        raw = cache_path.read_bytes()
    except OSError:
        return {}
    try:
        payload = msgspec.json.decode(raw)
    except ValueError, TypeError, msgspec.DecodeError:
        return {}
    if not isinstance(payload, dict) or payload.get("v") != _ANCHOR_SIDECAR_VERSION:
        return {}
    entries = payload.get("entries")
    return entries if isinstance(entries, dict) else {}


def _save_anchor_sidecar(metadata_root: Path, entries: dict[str, list[Any]]) -> None:
    if len(entries) > _ANCHOR_SIDECAR_MAX_ENTRIES:
        excess = len(entries) - _ANCHOR_SIDECAR_MAX_ENTRIES
        for stale_key in list(entries)[:excess]:
            del entries[stale_key]
    cache_path = _anchor_sidecar_path(metadata_root)
    try:
        atomic_write_bytes(
            cache_path,
            msgspec.json.encode({"v": _ANCHOR_SIDECAR_VERSION, "entries": entries}),
            durable=False,
        )
    except OSError as exc:
        logger.debug("source-anchors sidecar write skipped for %s: %s", cache_path, exc)


def _check_stored_rows(
    src: Path,
    target: str | None,
    metadata_dir: Path,
    project_root: Path,
    annos: list[SourceBinding],
    function_entries: dict[tuple[str, int], dict[str, Any]],
    *,
    syntax: Any = None,
    text: str | None = None,
    anchors: list[Any] | None = None,
    include_data: bool = True,
) -> list[SourceBinding] | None:
    """Refuse the source and drop contradicted function rows as :func:`source_bindings` does.

    The inventory-only read takes rows from the store without parsing the
    source, so it reads the comments and address anchors alone. Forbidden
    metadata comments, an unparsable anchor and two anchors naming different
    functions at one address raise :class:`SourceRefusal`. A row whose anchor
    names another function, unless a reviewed rebind retired that anchor, is
    recorded in the open :func:`binding_conflicts` collectors and skipped
    (refused under :func:`strict_bindings`). Returns None when an anchor binds
    a function or variable no stored row of this file holds: the caller reads
    that source in full.
    """
    if anchors is None:
        if text is None:
            text, _ = read_source_text(src)
        if syntax is None:
            from rebrew.config import address_comments_for_file

            syntax = address_comments_for_file(src, module=target, project_root=project_root)
        forbidden = metadata_comments(text, syntax=syntax)
        if forbidden:
            line, forbidden_key = forbidden[0]
            raise SourceRefusal(
                f"{src}:{line}: {forbidden_key} is not a source field; use dedicated metadata",
                path=str(src),
                line=line,
            )
        try:
            anchors = parse_address_anchors(text, syntax=syntax)
        except ValueError as exc:
            raise SourceRefusal(f"{src}: {exc}", path=str(src), line=None) from exc
    if not anchors:
        return annos
    _mod_key = preset_module_key
    target_key = (
        target
        if target and target.isascii() and target.isupper()
        else (_mod_key(target) if target else "")
    )
    rows: dict[tuple[str, int], SourceBinding] = {}
    data_names: dict[tuple[str, int], set[str]] = {}
    for ann in annos:
        amod = ann.module
        akey = (
            target_key
            if target_key and amod == target
            else (amod if amod.isascii() and amod.isupper() else _mod_key(amod))
        )
        if ann.is_data:
            dnames = data_names.get((akey, ann.va))
            if dnames is None:
                data_names[akey, ann.va] = {ann.name}
            else:
                dnames.add(ann.name)
        else:
            rows[akey, ann.va] = ann
    named: dict[tuple[str, int], str] = {}
    unrowed = False
    history_funcs: tuple[Any, Any, Any] | None = None
    for anchor in anchors:
        amod = anchor.module
        akey = (
            target_key
            if target_key and amod == target
            else (amod if amod.isascii() and amod.isupper() else _mod_key(amod))
        )
        if target_key and akey != target_key:
            continue
        key = (akey, anchor.va)
        if anchor.kind != "FUNCTION":
            # The full read binds a variable anchor to an unnamed or same-named row.
            if include_data and not unrowed:
                dnames = data_names.get(key)
                if not dnames or ("" not in dnames and anchor.name not in dnames):
                    unrowed = True
            continue
        row = rows.get(key)
        if row is None:
            unrowed = True
        elif anchor.symbol or not row.symbol:
            return None
        elif row.name and anchor.name != row.name:
            stored = function_entries.get((row.module, row.va), {})
            if stored.get("binding_history"):
                if history_funcs is None:
                    from rebrew.metadata.binding_history import (
                        historical_source_anchor,
                        retired_source_elsewhere,
                        validated_history,
                    )

                    history_funcs = (
                        historical_source_anchor,
                        retired_source_elsewhere,
                        validated_history,
                    )
                historical_source_anchor, retired_source_elsewhere, validated_history = (
                    history_funcs
                )
                history = validated_history(stored)
                if history and (
                    historical_source_anchor(
                        stored, src, anchor.name, metadata_dir, project_root, validated=history
                    )
                    or retired_source_elsewhere(
                        stored, anchor.name, src, metadata_dir, project_root, validated=history
                    )
                ):
                    continue
        claimed = named.setdefault(key, anchor.name)
        if claimed != anchor.name:
            raise SourceRefusal(
                f"{src}:{anchor.line}: address anchor names {anchor.name!r}, "
                f"but another address anchor names {claimed!r}",
                path=str(src),
                line=anchor.line,
            )
    if unrowed:
        return None
    kept: list[SourceBinding] = []
    for ann in annos:
        if ann.is_data:
            kept.append(ann)
            continue
        amod = ann.module
        akey = (
            target_key
            if target_key and amod == target
            else (amod if amod.isascii() and amod.isupper() else _mod_key(amod))
        )
        anchored = named.get((akey, ann.va))
        if anchored is not None and ann.name and anchored != ann.name:
            _record_conflict(ann.module, ann.va)
            if _STRICT_BINDINGS.get():
                raise BindingConflictError(
                    f"{src}: address anchor names {anchored!r}, "
                    f"but the metadata names {ann.name!r}",
                    module=ann.module,
                    va=ann.va,
                )
            continue
        kept.append(ann)
    return kept


def iter_source_bindings(
    sources: list[Path],
    *,
    target: str | None = None,
    metadata_dir: Path | None = None,
    project_root: Path | None = None,
    base_dir: Path | None = None,
    inventory_only: bool = False,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    include_evidence: bool = True,
    check_sources: bool = True,
    include_data: bool = True,
    only_files: AbstractSet[str] | None = None,
) -> list[tuple[Path, list[SourceBinding]]]:
    """Load bindings from each source in *sources*; the first failing source raises.

    Returns ``(path, bindings)`` pairs, only for sources that yielded at
    least one binding.  The shared batch-mode loader over
    :func:`read_source_bindings`.

    Args:
        sources: Paths from :func:`rebrew.source.discovery.iter_sources`.
        target: Module passed to ``read_source_bindings``. Use
            :func:`rebrew.config.target_module` to obtain it.
        metadata_dir: Metadata root (``cfg.metadata_dir``). With ``None``,
            parse ADDRESS anchors without merging stored fields.
        project_root: Project root for compiled-library identities. If omitted,
            derive it from the metadata root.
        base_dir: Base used to display source paths in returned bindings.
        inventory_only: Read stored identities without source prototypes.
            Parse sources absent from both stores.
        function_entries: Optional preloaded function store, keyed by module and VA.
        include_evidence: When False, skip cloning nested provenance/evidence dicts
            (``origins``, ``verification``, ``locals``, ``comments``, ``prove_constraints``).
        check_sources: With *inventory_only*, read each stored file's comments and
            address anchors: raise on a source the full read refuses and drop a function record
            whose anchor names another function (recorded in :func:`binding_conflicts`),
            as the full read does. A source with an anchor no stored row of that
            file holds, or with a stored function row that has no ``symbol``, is
            read in full; the full read derives that symbol from the anchor
            (``_Name@8`` for a ``__stdcall`` prototype). Readers that serve the
            stored identity as is pass False.
        include_data: When False, skip loading ``rebrew-data.toml`` up front
            (for callers that only inspect function rows / binding conflicts).
        only_files: Optional set of POSIX metadata-relative paths or full source
            path strings. When given, skip sources outside the set in O(1).

    """
    from rebrew.metadata.functions import resolve_metadata_dir

    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None
    data_index: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    function_index: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None
    # The store root does not move while the batch runs, so resolve it once.
    # A walked source path is already under that root; spelling it relative is
    # pure string work, while ``relpath`` would realpath both sides per file.
    metadata_root: Path | None = None
    metadata_root_str = ""
    meta_prefix = ""
    meta_prefix_len = 0
    base_prefix = ""
    base_prefix_len = 0
    if base_dir is not None and os.sep == "/":
        base_str = os.fspath(base_dir)
        if base_str.startswith("/"):
            base_prefix = base_str if base_str.endswith("/") else base_str + "/"
            base_prefix_len = len(base_prefix)
    metadata_ready = False
    apply_fn: Any = None
    known_statuses: Any = None
    target_key = (
        target
        if target and target.isascii() and target.isupper()
        else (preset_module_key(target) if target else "")
    )
    syntax_cache: dict[tuple[str, str], Any] = {}
    anchor_sidecar: dict[str, list[Any]] | None = None
    sidecar_dirty = False
    same_roots = False
    stat_fn = os.stat
    va_key = attrgetter("va")
    results: list[tuple[Path, list[SourceBinding]]] = []
    for src in sources:
        # Reuse store indexes across files.
        if metadata_dir is not None and not metadata_ready:
            from rebrew.metadata.functions import (
                KNOWN_STATUSES,
                apply_metadata_entry,
                load_metadata,
            )

            apply_fn = apply_metadata_entry
            known_statuses = KNOWN_STATUSES
            metadata_dir = resolve_metadata_dir(metadata_dir)
            project_root = project_root or _binding_project_root(metadata_dir)
            same_roots = (
                os.fspath(project_root) == os.fspath(metadata_dir) or project_root == metadata_dir
            )
            if function_entries is None:
                if inventory_only and not include_evidence:
                    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
                else:
                    function_entries = load_metadata(metadata_dir, deepcopy=False)
            if include_data:
                from rebrew.metadata.data import data_file_index, load_data_metadata

                data_entries = load_data_metadata(metadata_dir, deepcopy=False)
                data_index = data_file_index(metadata_dir, data_entries=data_entries, copy=False)
            metadata_root = metadata_dir.resolve()
            metadata_root_str = str(metadata_root)
            if os.sep == "/" and metadata_root_str.startswith("/"):
                meta_prefix = (
                    metadata_root_str
                    if metadata_root_str.endswith("/")
                    else metadata_root_str + "/"
                )
                meta_prefix_len = len(meta_prefix)
            if inventory_only and check_sources:
                anchor_sidecar = _load_anchor_sidecar(metadata_root)
            metadata_ready = True
        src_str = os.fspath(src)
        if (
            meta_prefix
            and src_str.startswith(meta_prefix)
            and "/../" not in src_str
            and "/./" not in src_str
        ):
            store_rel = src_str[meta_prefix_len:]
        elif metadata_root is not None and src.is_absolute() and "/../" not in f"{src_str}/":
            child = posix_child(src_str, metadata_root_str)
            if child is not None:
                store_rel = child or "."
            else:
                # A walked source is already absolute; resolved_path memoizes
                # on lstat identity where bare resolve() re-walks per file.
                store_rel = os.path.relpath(resolved_path(src), metadata_root).replace(os.sep, "/")
        elif metadata_root is not None:
            store_rel = os.path.relpath(resolved_path(src), metadata_root).replace(os.sep, "/")
        else:
            store_rel = ""
        if not store_rel.isascii():
            store_rel = unicodedata.normalize("NFC", store_rel)
        if only_files is not None and store_rel not in only_files and src_str not in only_files:
            continue
        preread_text: str | None = None
        preread_syntax: Any = None
        fetched_data_rows: list[tuple[str, int, dict[str, Any]]] | None = None
        if (
            inventory_only
            and metadata_dir is not None
            and project_root is not None
            and function_entries is not None
        ):
            if function_index is None:
                function_index = _metadata_file_index(function_entries, copy=False)
            if same_roots:
                rows = function_index.get(store_rel) or []
            else:
                rows = _indexed_function_rows(
                    src, metadata_dir, project_root, function_index, relative_path=store_rel
                )
            data_rows = data_index.get(store_rel) if data_index else None
            fetched_data_rows = data_rows if data_rows is not None else []
            if rows or data_rows:
                if base_dir is None:
                    display_rel = src.name
                elif (
                    base_prefix
                    and src_str.startswith(base_prefix)
                    and "/../" not in src_str
                    and "/./" not in src_str
                ):
                    display_rel = src_str[base_prefix_len:]
                elif (
                    metadata_root is not None
                    and base_dir == metadata_root
                    and store_rel
                    and store_rel != "."
                ):
                    display_rel = store_rel
                else:
                    display_rel = rel_display_path(src, base_dir)
                annos = _function_annotations_from_metadata(
                    src,
                    target,
                    base_dir,
                    metadata_dir,
                    project_root=project_root,
                    prototypes_needed=False,
                    rows=rows,
                    include_evidence=include_evidence,
                    display_path=display_rel,
                    apply_fn=apply_fn,
                    target_key=target_key,
                    default_apply=apply_fn,
                    known_statuses=known_statuses,
                )
                if data_rows:
                    annos.extend(
                        _data_annotations_from_metadata(
                            src,
                            target,
                            base_dir,
                            metadata_dir,
                            rows=data_rows,
                            display_path=display_rel,
                        )
                    )
                if len(annos) > 1:
                    annos.sort(key=va_key)
                if check_sources:
                    parent_str, _, fname_str = src_str.rpartition(os.sep)
                    _, dot, ext = fname_str.rpartition(".")
                    syn_key = (parent_str, f".{ext.casefold()}" if dot else "")
                    cached_syntax = syntax_cache.get(syn_key)
                    if cached_syntax is None:
                        from rebrew.config import address_comments_for_file

                        cached_syntax = address_comments_for_file(
                            src, module=target, project_root=project_root
                        )
                        syntax_cache[syn_key] = cached_syntax
                    preread_syntax = cached_syntax
                    cached_anchors: list[Any] | None = None
                    src_stat: os.stat_result | None = None
                    if anchor_sidecar is not None and store_rel:
                        try:
                            src_stat = stat_fn(src_str)
                        except OSError:
                            src_stat = None
                        if src_stat is not None and not is_racy_stat(
                            max(src_stat.st_mtime_ns, src_stat.st_ctime_ns)
                        ):
                            sc_entry = anchor_sidecar.get(store_rel)
                            if (
                                sc_entry is not None
                                and len(sc_entry) == 7
                                and sc_entry[0] == src_stat.st_mtime_ns
                                and sc_entry[1] == src_stat.st_ctime_ns
                                and sc_entry[2] == src_stat.st_size
                                and sc_entry[3] == src_stat.st_ino
                                and sc_entry[4] == cached_syntax.regex
                                and sc_entry[5] == cached_syntax.style
                            ):
                                try:
                                    cached_anchors = [AddressAnchor(*row) for row in sc_entry[6]]
                                except TypeError, ValueError:
                                    cached_anchors = None
                    if cached_anchors is None:
                        preread_text, _ = read_source_text(src)
                        forbidden = metadata_comments(preread_text, syntax=cached_syntax)
                        if forbidden:
                            line, forbidden_key = forbidden[0]
                            raise SourceRefusal(
                                f"{src}:{line}: {forbidden_key} is not a source field; "
                                "use dedicated metadata",
                                path=str(src),
                                line=line,
                            )
                        try:
                            cached_anchors = parse_address_anchors(
                                preread_text, syntax=cached_syntax
                            )
                        except ValueError as exc:
                            raise SourceRefusal(f"{src}: {exc}", path=str(src), line=None) from exc
                        if (
                            anchor_sidecar is not None
                            and store_rel
                            and src_stat is not None
                            and not is_racy_stat(max(src_stat.st_mtime_ns, src_stat.st_ctime_ns))
                        ):
                            anchor_sidecar[store_rel] = [
                                src_stat.st_mtime_ns,
                                src_stat.st_ctime_ns,
                                src_stat.st_size,
                                src_stat.st_ino,
                                cached_syntax.regex,
                                cached_syntax.style,
                                [
                                    [
                                        a.module,
                                        a.va,
                                        a.line,
                                        a.definition_line,
                                        a.name,
                                        a.kind,
                                        a.prototype,
                                        a.symbol,
                                    ]
                                    for a in cached_anchors
                                ],
                            ]
                            sidecar_dirty = True
                    checked = _check_stored_rows(
                        src,
                        target,
                        metadata_dir,
                        project_root,
                        annos,
                        function_entries,
                        syntax=cached_syntax,
                        text=preread_text,
                        anchors=cached_anchors,
                        include_data=include_data,
                    )
                else:
                    checked = annos
                if checked is not None:
                    if checked:
                        results.append((src, checked))
                    continue
            elif not include_data and check_sources and anchor_sidecar is not None and store_rel:
                try:
                    sc_stat = stat_fn(src_str)
                except OSError:
                    sc_stat = None
                if sc_stat is not None and not is_racy_stat(
                    max(sc_stat.st_mtime_ns, sc_stat.st_ctime_ns)
                ):
                    sc_entry = anchor_sidecar.get(store_rel)
                    if (
                        sc_entry is not None
                        and len(sc_entry) == 7
                        and sc_entry[0] == sc_stat.st_mtime_ns
                        and sc_entry[1] == sc_stat.st_ctime_ns
                        and sc_entry[2] == sc_stat.st_size
                        and sc_entry[3] == sc_stat.st_ino
                    ):
                        parent_str, _, fname_str = src_str.rpartition(os.sep)
                        _, dot, ext = fname_str.rpartition(".")
                        syn_key = (parent_str, f".{ext.casefold()}" if dot else "")
                        cached_syntax = syntax_cache.get(syn_key)
                        if cached_syntax is None:
                            from rebrew.config import address_comments_for_file

                            cached_syntax = address_comments_for_file(
                                src, module=target, project_root=project_root
                            )
                            syntax_cache[syn_key] = cached_syntax
                        if (
                            sc_entry[4] == cached_syntax.regex
                            and sc_entry[5] == cached_syntax.style
                            and all(
                                type(row) is list and len(row) == 8 and row[5] != "FUNCTION"
                                for row in sc_entry[6]
                            )
                        ):
                            continue
        if metadata_root is not None and include_data:
            preloaded_data: list[tuple[str, int, dict[str, Any]]] | None = (
                fetched_data_rows
                if fetched_data_rows is not None
                else data_index.get(store_rel, [])
            )
        else:
            preloaded_data = None
        if preread_text is None and (
            inventory_only
            and check_sources
            and anchor_sidecar is not None
            and store_rel
            and _REUSED_BINDINGS.get() is None
        ):
            if preread_syntax is None:
                parent_str, _, fname_str = src_str.rpartition(os.sep)
                _, dot, ext = fname_str.rpartition(".")
                syn_key = (parent_str, f".{ext.casefold()}" if dot else "")
                cached_syntax = syntax_cache.get(syn_key)
                if cached_syntax is None:
                    from rebrew.config import address_comments_for_file

                    cached_syntax = address_comments_for_file(
                        src, module=target, project_root=project_root
                    )
                    syntax_cache[syn_key] = cached_syntax
                preread_syntax = cached_syntax
            fb_anchors: list[Any] | None = None
            fb_stat: os.stat_result | None = None
            try:
                fb_stat = stat_fn(src_str)
            except OSError:
                fb_stat = None
            if fb_stat is not None and not is_racy_stat(
                max(fb_stat.st_mtime_ns, fb_stat.st_ctime_ns)
            ):
                sc_entry = anchor_sidecar.get(store_rel)
                if (
                    sc_entry is not None
                    and len(sc_entry) == 7
                    and sc_entry[0] == fb_stat.st_mtime_ns
                    and sc_entry[1] == fb_stat.st_ctime_ns
                    and sc_entry[2] == fb_stat.st_size
                    and sc_entry[3] == fb_stat.st_ino
                    and sc_entry[4] == preread_syntax.regex
                    and sc_entry[5] == preread_syntax.style
                ):
                    try:
                        fb_anchors = [AddressAnchor(*row) for row in sc_entry[6]]
                    except TypeError, ValueError:
                        fb_anchors = None
            if fb_anchors is not None and not fb_anchors and not preloaded_data:
                continue
            preread_text, _ = read_source_text(src)
            if fb_anchors is None:
                forbidden = metadata_comments(preread_text, syntax=preread_syntax)
                if forbidden:
                    line, forbidden_key = forbidden[0]
                    raise SourceRefusal(
                        f"{src}:{line}: {forbidden_key} is not a source field; "
                        "use dedicated metadata",
                        path=str(src),
                        line=line,
                    )
                try:
                    fb_anchors = parse_address_anchors(preread_text, syntax=preread_syntax)
                except ValueError as exc:
                    raise SourceRefusal(f"{src}: {exc}", path=str(src), line=None) from exc
                if fb_stat is not None and not is_racy_stat(
                    max(fb_stat.st_mtime_ns, fb_stat.st_ctime_ns)
                ):
                    anchor_sidecar[store_rel] = [
                        fb_stat.st_mtime_ns,
                        fb_stat.st_ctime_ns,
                        fb_stat.st_size,
                        fb_stat.st_ino,
                        preread_syntax.regex,
                        preread_syntax.style,
                        [
                            [
                                a.module,
                                a.va,
                                a.line,
                                a.definition_line,
                                a.name,
                                a.kind,
                                a.prototype,
                                a.symbol,
                            ]
                            for a in fb_anchors
                        ],
                    ]
                    sidecar_dirty = True
            annos = source_bindings(
                preread_text,
                src,
                target,
                base_dir,
                metadata_dir,
                project_root=project_root,
                function_entries=function_entries,
                data_entries=data_entries,
                preloaded_data_rows=preloaded_data,
                syntax=preread_syntax,
                check_forbidden_comments=False,
                include_evidence=include_evidence,
                resolved_metadata_dir=metadata_dir,
                relative_path=store_rel or None,
                precomputed_anchors=fb_anchors,
            )
        elif preread_text is not None and _REUSED_BINDINGS.get() is None:
            annos = source_bindings(
                preread_text,
                src,
                target,
                base_dir,
                metadata_dir,
                project_root=project_root,
                function_entries=function_entries,
                data_entries=data_entries,
                preloaded_data_rows=preloaded_data,
                syntax=preread_syntax,
                check_forbidden_comments=False,
                include_evidence=include_evidence,
                resolved_metadata_dir=metadata_dir,
                relative_path=store_rel or None,
            )
        else:
            annos = read_source_bindings(
                src,
                target_name=target,
                base_dir=base_dir,
                metadata_dir=metadata_dir,
                project_root=project_root,
                function_entries=function_entries,
                data_entries=data_entries,
                preloaded_data_rows=preloaded_data,
            )
        if annos:
            results.append((src, annos))
    if sidecar_dirty and anchor_sidecar is not None and metadata_root is not None:
        _save_anchor_sidecar(metadata_root, anchor_sidecar)
    return results


def read_function_fields(
    source_path: str | Path, metadata_dir: Path | None = None
) -> dict[str, str]:
    """Project a source file's first binding into an uppercase-keyed field mapping.

    Use :func:`read_source_bindings` for resolution. The kind key maps to the
    VA string, for example ``{"FUNCTION": "0x10001a60"}``. Return ``{}`` when
    the file has no binding.

    Args:
        source_path: Path to the source file.
        metadata_dir: Metadata root. ``None`` leaves out stored fields.

    """
    annos = read_source_bindings(Path(source_path), metadata_dir=metadata_dir)
    anno = annos[0] if annos else None
    if anno is None:
        return {}

    meta: dict[str, str] = {}
    # Map SourceBinding fields → the uppercase keys callers look up
    if anno.kind:
        meta[anno.kind] = f"0x{anno.va:08x}"
    if anno.status:
        meta["STATUS"] = anno.status
    if anno.size > 0:
        meta["SIZE"] = str(anno.size)
    if anno.cflags:
        meta["CFLAGS"] = anno.cflags
    if anno.toolchain:
        meta["TOOLCHAIN"] = anno.toolchain
    # SYMBOL is derived from function name — don't emit as annotation
    if anno.blocker:
        meta["BLOCKER"] = anno.blocker
    if anno.source:
        meta["SOURCE"] = anno.source
    if anno.note:
        meta["NOTE"] = anno.note
    if anno.ghidra:
        meta["GHIDRA"] = anno.ghidra
    # PROTOTYPE is derived from C definition — don't emit as annotation
    if anno.struct:
        meta["STRUCT"] = anno.struct
    if anno.callers:
        meta["CALLERS"] = anno.callers
    return meta


def span_contains_factory(spans: list[tuple[int, int]]) -> Callable[[int], bool]:
    """Sort ``(start, end)`` spans and build a membership predicate.

    Shared by the todo recommender and the BinSync exporter: heuristic
    discovery emits switch arms and split bodies as pseudo-functions, so a
    bare start-VA membership check is not enough — anything strictly inside
    an already-annotated function must be recognized as covered, including
    the tail of an outer span past a shorter annotation nested inside it.
    The returned predicate is O(log n) per probe.  Empty and inverted spans
    (``end <= start``) are dropped, and the rest are sorted internally, so
    *spans* may arrive in any order.
    """
    ordered = sorted((start, end) for start, end in spans if end > start)
    starts = [start for start, _end in ordered]
    # Greatest end among spans that start strictly before this index.  A probe
    # sits in some span exactly when that end, over the prefix of starts
    # before the probe, is past the probe.  Checking only the latest such
    # start hides the outer function once a nested one has ended.
    prefix_max_end = [0] * (len(ordered) + 1)
    for i, (_start, end) in enumerate(ordered):
        prefix_max_end[i + 1] = max(prefix_max_end[i], end)

    def contains(probe: int) -> bool:
        i = bisect.bisect_left(starts, probe)
        return i > 0 and prefix_max_end[i] > probe

    return contains


def library_inventory_bindings(
    metadata_dir: Path,
    base_dir: Path,
    *,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> list[SourceBinding]:
    """LIBRARY rows whose ``file`` is a ``library_*.h`` header.

    Identities live in ``rebrew-functions.toml`` and do not require a header
    on disk. Existing headers are read through :func:`library_bindings_for_file`
    so each row is counted once.
    """
    from rebrew.metadata.functions import apply_metadata_entry, load_metadata

    entries_by_key = (
        load_metadata(metadata_dir, deepcopy=False)
        if function_entries is None
        else function_entries
    )
    results: list[SourceBinding] = []
    # Many rows name one header: stat each stored path once per call.
    on_disk: dict[str, bool] = {}
    for (module, va), entry in entries_by_key.items():
        if str(entry.get("kind", "")) != "LIBRARY":
            continue
        stored = str(entry.get("file", "")).replace("\\", "/")
        present = on_disk.get(stored)
        if present is None:
            name = Path(stored).name
            present = not is_library_header_name(name) or (
                (base_dir / stored).is_file() or (base_dir / name).is_file()
            )
            on_disk[stored] = present
        if present:
            continue
        ann = SourceBinding(
            va=va,
            module=module,
            kind="LIBRARY",
            symbol=str(entry.get("symbol", "")),
            name=str(entry.get("name", "")),
            filepath=stored,
        )
        apply_metadata_entry(ann, entry)
        results.append(ann)
    return results


def read_source_bindings(
    filepath: Path,
    target_name: str | None = None,
    base_dir: Path | None = None,
    metadata_dir: Path | None = None,
    *,
    project_root: Path | None = None,
    with_prototypes: bool = True,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    preloaded_data_rows: list[tuple[str, int, dict[str, Any]]] | None = None,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> list[SourceBinding]:
    """Read address anchors and canonical metadata; comments carry no state.

    *with_prototypes* recovers calling conventions from definitions. A caller
    that only needs identity, size, and section leaves it false and skips
    that parse.  *function_entries*, *preloaded_data_rows* and *data_entries*
    are a batch reader's store snapshot, as for :func:`source_bindings`; with
    all three, :func:`reuse_source_bindings` can answer from an earlier read.
    """
    text, _ = read_source_text(filepath)

    def _bind(syntax: Any = None) -> list[SourceBinding]:
        return source_bindings(
            text,
            filepath,
            target_name,
            base_dir,
            metadata_dir,
            project_root=project_root,
            with_prototypes=with_prototypes,
            function_entries=function_entries,
            preloaded_data_rows=preloaded_data_rows,
            data_entries=data_entries,
            syntax=syntax,
        )

    reused = _REUSED_BINDINGS.get()
    if (
        reused is None
        or not _STRICT_BINDINGS.get()
        or metadata_dir is None
        or function_entries is None
        or preloaded_data_rows is None
        or data_entries is None
    ):
        return _bind()
    from rebrew.config import address_comments_for_file

    key = (filepath, target_name, base_dir, metadata_dir, project_root, with_prototypes)
    syntax = address_comments_for_file(filepath, module=target_name, project_root=project_root)

    def _inputs(anchors: tuple[Any, ...]) -> Any:
        return _binding_inputs(
            filepath,
            metadata_dir,
            project_root,
            anchors,
            function_entries,
            preloaded_data_rows,
            data_entries,
        )

    with _REUSED_BINDINGS_LOCK:
        previous = reused.get(key)
    if (
        previous is not None
        and previous.text == text
        and previous.syntax == syntax
        and _inputs(previous.anchors) == previous.inputs
    ):
        return [copy.copy(binding) for binding in previous.bindings]
    bindings = _bind(syntax)
    # Bindings came back, so the anchors parsed; this is the parse cache's copy.
    anchors = tuple(parse_address_anchors(text, syntax=syntax))
    inputs = _inputs(anchors)
    with _REUSED_BINDINGS_LOCK:
        if inputs is None:
            reused.pop(key, None)
        else:
            reused[key] = _ReusedBindings(
                text, syntax, anchors, inputs, tuple(copy.copy(binding) for binding in bindings)
            )
    return bindings


def _binding_inputs(
    filepath: Path,
    metadata_dir: Path,
    project_root: Path | None,
    anchors: tuple[Any, ...],
    function_entries: dict[tuple[str, int], dict[str, Any]],
    preloaded_data_rows: list[tuple[str, int, dict[str, Any]]],
    data_entries: dict[tuple[str, int], dict[str, Any]],
) -> tuple[Any, ...] | None:
    """The store rows :func:`source_bindings` reads for one source with these *anchors*.

    A function anchor reads the row at its key, and the rows of its module
    spelling only when that key holds none. None when an anchor reaches a row
    with binding history, whose checks depend on where other sources are.
    """
    anchored: list[Any] = []
    for anchor in anchors:
        if anchor.kind == "DATA":
            anchored.append(data_entries.get((nfc_module(anchor.module), anchor.va)))
            continue
        stored = function_entries.get((anchor.module, anchor.va))
        if stored:
            if stored.get("binding_history"):
                return None
            anchored.append(stored)
            continue
        matches = _module_index_rows(function_entries, anchor.module, anchor.va)
        if any(row.get("binding_history") for _module, row in matches):
            return None
        anchored.append((stored, matches))
    rows = function_rows_for_file(
        filepath, metadata_dir, function_entries, project_root=project_root
    )
    return rows, preloaded_data_rows, anchored


_BH_UTC_RE = re.compile(
    r"\A\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])"
    r"|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)"
    r"|02-(?:0[1-9]|1\d|2[0-8]))"
    r"T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?\+00:00\Z"
)
_BH_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_BH_SAFE_FILE_RE = re.compile(
    r"\A(?:[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}/)*[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}\.[A-Za-z0-9]{1,8}\Z"
)
_BH_WIN_RESERVED_RE = re.compile(
    r"(?:^|/)(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|/|$)", re.IGNORECASE
)
_BH_EVENT_KEYS = frozenset(
    {"action", "reason", "changed_at", "previous", "replacement", "counterpart_va"}
)
_BH_ACTIONS = frozenset({"retire", "rebind"})
_BH_IDENT_FIELDS = ("file", "symbol", "name", "kind")
_BH_PREV_FIELDS = frozenset(
    {
        "file",
        "symbol",
        "name",
        "kind",
        "status",
        "similarity",
        "size",
        "cflags",
        "toolchain",
        "verification",
        "blocker",
        "blocker_delta",
    }
)
_BH_REPL_FIELDS = frozenset(_BH_IDENT_FIELDS)
_BH_VERIF_NON_STR = frozenset(
    {"similarity", "aligned_pairs", "target_instructions", "candidate_instructions", "hunks"}
)
_BH_VERIF_WRITERS = frozenset({"test", "verify"})
_BH_CACHE_LOCK = threading.Lock()
_BH_CACHE_OWNER_ID: int = 0
_BH_CACHE_OWNER_REF: Any = None
_BH_CACHE_ROWS: dict[
    int, tuple[tuple[int, int, int, int], list[dict[str, Any]], dict[str, Any]]
] = {}
_BH_CACHE_ROWS_MAX = 4096
_BH_ALL_VERIF_STATUSES: frozenset[str] | None = None
#: Guards the lazy status set below: lint / match / verify workers call
#: :func:`_bh_fast_valid` concurrently. Publish and warm-path load share this
#: lock so free-threaded readers acquire the same barrier the publisher
#: released (same discipline as :data:`rebrew.metadata.functions._ALL_VERIF_STATUSES_LOCK`).
_BH_ALL_VERIF_STATUSES_LOCK = threading.Lock()


def _bh_safe_file(value: str) -> bool:
    return (
        len(value) <= 240
        and ".." not in value
        and _BH_SAFE_FILE_RE.match(value) is not None
        and _BH_WIN_RESERVED_RE.search(value) is None
    )


def _bh_fast_valid(raw_hist: Any) -> bool:
    global _BH_ALL_VERIF_STATUSES
    if type(raw_hist) is not list:
        return False
    # Publish and load under the lock: an unlocked warm-path load can
    # observe the frozenset reference before its body is visible under
    # free-threading (same barrier rule as BinaryInfo.data).
    with _BH_ALL_VERIF_STATUSES_LOCK:
        if _BH_ALL_VERIF_STATUSES is None:
            from rebrew.metadata.data import DATA_STATUSES
            from rebrew.workspace.status import KNOWN_STATUSES

            _BH_ALL_VERIF_STATUSES = frozenset(KNOWN_STATUSES) | frozenset(DATA_STATUSES)
        all_statuses = _BH_ALL_VERIF_STATUSES
    utc_match = _BH_UTC_RE.match
    hex64_match = _BH_HEX64_RE.match
    for ev in raw_hist:
        if type(ev) is not dict or ev.keys() != _BH_EVENT_KEYS:
            return False
        if ev["action"] not in _BH_ACTIONS:
            return False
        reason = ev["reason"]
        if type(reason) is not str or not reason.strip() or not within_char_limit(reason, 2000):
            return False
        changed_at = ev["changed_at"]
        if type(changed_at) is not str or utc_match(changed_at) is None:
            return False
        counterpart = ev["counterpart_va"]
        if type(counterpart) is not int or counterpart < 0:
            return False
        prev = ev["previous"]
        repl = ev["replacement"]
        if type(prev) is not dict or not (prev.keys() <= _BH_PREV_FIELDS):
            return False
        if "verification" in prev:
            verif = prev["verification"]
            if type(verif) is not dict:
                return False
            rs = verif.get("status")
            wr = verif.get("writer")
            ih = verif.get("input_hash")
            if (
                type(rs) is not str
                or type(wr) is not str
                or type(ih) is not str
                or rs not in all_statuses
                or wr not in _BH_VERIF_WRITERS
                or hex64_match(ih) is None
            ):
                return False
            for vk, vv in verif.items():
                if vk in _BH_VERIF_NON_STR:
                    if vk == "similarity":
                        if not ((type(vv) is float or type(vv) is int) and 0.0 <= vv <= 100.0):
                            return False
                    elif type(vv) is not int or vv < 0:
                        return False
                elif type(vv) is str:
                    if vk == "linked_image" and not _bh_safe_file(vv):
                        return False
                    if vk == "measured_at" and utc_match(vv) is None:
                        return False
                else:
                    return False
        if type(repl) is not dict or not (repl.keys() <= _BH_REPL_FIELDS):
            return False
        for claim in (prev, repl):
            for k in _BH_IDENT_FIELDS:
                if k in claim and type(claim[k]) is not str:
                    return False
            fval = claim.get("file")
            if fval and (type(fval) is not str or not _bh_safe_file(fval)):
                return False
    return True


def _bh_fingerprint(raw_hist: Any) -> tuple[int, int, int, int]:
    """Cheap identity fingerprint of a live ``binding_history`` value.

    ``(type tag, id(list), len, id(last element))`` — enough to miss on
    replace/append/pop of the list or replacement of its tail, which are
    the in-place mutations writers perform. A same-length middle-element
    replacement with the same tail still hits: that mutation is not
    performed by any writer in this tree (writers replace or append the
    whole list), and a content hash would defeat the memo's purpose.
    """
    if type(raw_hist) is not list:
        return (0, 0, 0, 0)
    tail = id(raw_hist[-1]) if raw_hist else 0
    return (1, id(raw_hist), len(raw_hist), tail)


def _fast_binding_history_for_anchor(
    stored: dict[str, Any],
    functions: dict[tuple[str, int], dict[str, Any]] | None,
    validated_history_fn: Any,
) -> list[dict[str, Any]]:
    """Read-only validated binding_history for *stored*, cached per *functions* snapshot.

    Returns a fresh list each call: ``verify --jobs N`` workers share one
    ``deepcopy=False`` store snapshot, and aliasing the row's live
    ``binding_history`` (or a single cached list) would let one worker's
    mutation poison peers or the memo.
    """
    global _BH_CACHE_OWNER_ID, _BH_CACHE_OWNER_REF
    row_id = id(stored)
    raw_hist = stored.get("binding_history")
    # Fingerprint the live history list identity/content cheaply: a caller
    # that mutates the shared ``deepcopy=False`` row in place (replace or
    # append, as ``binding_history`` writers do) must not be served the
    # pre-mutation validated copy from this memo. The common case (same
    # list object, same length, same end elements) keeps the fast hit.
    fingerprint = _bh_fingerprint(raw_hist)
    if functions is not None:
        fn_id = id(functions)
        with _BH_CACHE_LOCK:
            if fn_id == _BH_CACHE_OWNER_ID and _BH_CACHE_OWNER_REF is functions:
                cached = _BH_CACHE_ROWS.get(row_id)
                # ``id(stored)`` alone is not identity: a row freed since the
                # memo store lets CPython reuse the address for a different
                # row, and a fingerprint collision (both histories empty ->
                # (1, id(empty-list)...)) — the id is freed/reused too —
                # could serve the dead row's validated history. Require the
                # cached entry to still name this exact row object.
                if cached is not None and cached[0] == fingerprint and cached[2] is stored:
                    return list(cached[1])
    if isinstance(raw_hist, list) and _bh_fast_valid(raw_hist):
        result: list[dict[str, Any]] = list(raw_hist)
    else:
        result = list(validated_history_fn(stored))
    if functions is not None:
        fn_id = id(functions)
        with _BH_CACHE_LOCK:
            if fn_id != _BH_CACHE_OWNER_ID or _BH_CACHE_OWNER_REF is not functions:
                _BH_CACHE_ROWS.clear()
                _BH_CACHE_OWNER_ID = fn_id
                _BH_CACHE_OWNER_REF = functions
            # Holding ``stored`` in the entry keeps its ``id`` from being
            # reused while cached; without a bound this map grows with every
            # distinct row ever validated in a long-lived host (ops server).
            if row_id not in _BH_CACHE_ROWS and len(_BH_CACHE_ROWS) >= _BH_CACHE_ROWS_MAX:
                _BH_CACHE_ROWS.pop(next(iter(_BH_CACHE_ROWS)), None)
            _BH_CACHE_ROWS[row_id] = (fingerprint, result, stored)
    return list(result)


def source_bindings(
    text: str,
    filepath: Path,
    target_name: str | None,
    base_dir: Path | None,
    metadata_dir: Path | None,
    *,
    project_root: Path | None = None,
    with_prototypes: bool = True,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    preloaded_data_rows: list[tuple[str, int, dict[str, Any]]] | None = None,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    syntax: Any = None,
    check_forbidden_comments: bool = True,
    include_evidence: bool = True,
    resolved_metadata_dir: Path | None = None,
    resolved_filepath: Path | None = None,
    relative_path: str | None = None,
    precomputed_anchors: list[Any] | None = None,
) -> list[SourceBinding]:
    """Join the pre-read source's address bindings with both metadata stores.

    A whole-tree caller passes one read-only snapshot of the stores:
    *function_entries* and *data_entries* from ``load_metadata`` /
    ``load_data_metadata`` with ``deepcopy=False``, and *preloaded_data_rows*,
    this file's rows from ``data_rows_for_path`` over that store.  Each one
    omitted is read here, which resolves and fingerprints its store again.
    """
    from rebrew.metadata.data import load_data_metadata
    from rebrew.metadata.functions import apply_metadata_entry, load_metadata, resolve_metadata_dir

    if resolved_metadata_dir is not None:
        metadata_dir = resolved_metadata_dir
    elif metadata_dir is not None:
        metadata_dir = resolve_metadata_dir(metadata_dir)

    if project_root is None and metadata_dir is not None:
        # When filepath sits directly in metadata_dir, both address_comments_for_file
        # and _function_annotations_from_metadata would otherwise walk up from the
        # exact same directory.
        meta_root = _binding_project_root(metadata_dir)
        syntax_root = meta_root if filepath.parent == metadata_dir else None
        effective_project_root: Path | None = meta_root
    else:
        syntax_root = project_root
        effective_project_root = project_root

    if syntax is None:
        from rebrew.config import address_comments_for_file

        syntax = address_comments_for_file(filepath, module=target_name, project_root=syntax_root)

    if check_forbidden_comments:
        forbidden = metadata_comments(text, syntax=syntax)
        if forbidden:
            line, forbidden_key = forbidden[0]
            raise SourceRefusal(
                f"{filepath}:{line}: {forbidden_key} is not a source field; use dedicated metadata",
                path=str(filepath),
                line=line,
            )
    if precomputed_anchors is not None:
        anchors = precomputed_anchors
    else:
        try:
            anchors = parse_address_anchors(text, syntax=syntax)
        except ValueError as exc:
            raise SourceRefusal(f"{filepath}: {exc}", path=str(filepath), line=None) from exc
    if (
        relative_path is None
        and metadata_dir is not None
        and filepath.parent == metadata_dir
        and not filepath.is_symlink()
    ):
        fname = filepath.name
        relative_path = fname if fname.isascii() else unicodedata.normalize("NFC", fname)
    if preloaded_data_rows is None and data_entries is not None and metadata_dir is not None:
        from rebrew.metadata.data import data_file_index, data_rows_for_path

        preloaded_data_rows = data_rows_for_path(
            metadata_dir,
            filepath,
            index=data_file_index(metadata_dir, copy=False, data_entries=data_entries),
            relative_path=relative_path,
        )
    if function_entries is None and metadata_dir is not None:
        function_entries = load_metadata(metadata_dir, deepcopy=False, slim=not include_evidence)
    prototypes_needed = with_prototypes and syntax.style != "delphi"
    rows = _annotations_from_metadata(
        filepath,
        target_name,
        base_dir,
        metadata_dir,
        text=text,
        project_root=effective_project_root,
        prototypes_needed=prototypes_needed,
        anchored_prototypes=(
            {anchor.name: anchor.prototype for anchor in anchors if anchor.kind == "FUNCTION"}
            if prototypes_needed and anchors
            else None
        ),
        function_entries=function_entries,
        preloaded_data_rows=preloaded_data_rows,
        include_evidence=include_evidence,
        relative_path=relative_path,
    )
    if not anchors:
        return rows
    indexed: dict[tuple[str, int, bool], SourceBinding] = {}
    data_rows: dict[tuple[str, int], list[SourceBinding]] = {}
    target = (
        target_name
        if target_name and target_name.isascii() and target_name.isupper()
        else (preset_module_key(target_name) if target_name else "")
    )
    for row in rows:
        row_is_data = row.kind in DATA_KINDS
        rmod = row.module
        rmod_key = (
            target
            if target and rmod == target_name
            else (rmod if rmod.isascii() and rmod.isupper() else preset_module_key(rmod))
        )
        indexed[rmod_key, row.va, row_is_data] = row
        if row_is_data:
            data_rows.setdefault((rmod, row.va), []).append(row)
    functions: dict[tuple[str, int], dict[str, Any]] | None = function_entries
    # Resolved lazily and once per source: a store row only needs the project
    # root when it carries binding history, while the walk costs a stat per
    # ancestor.  Resolving it per anchor made a 1000-anchor file pay 1000 walks.
    binding_project_root: Path | None = project_root
    resolved_filepath_cache: Path | None = resolved_filepath
    resolved_meta_cache: Path | None = resolved_metadata_dir
    resolved_history_root_cache: Path | None = None
    rel_to_meta_cache: str | None = relative_path
    display_path_cache: str | None = None
    # Share one data snapshot between anchor lookup and binding overlay.
    function_claims: dict[tuple[str, int, bool], str] = {}
    skipped: dict[tuple[str, int, bool], int] = {}
    history_funcs: tuple[Any, Any] | None = None
    fn_identity_funcs: tuple[Any, Any] | None = None
    for anchor in anchors:
        amod = anchor.module
        mod_key = (
            target
            if target and amod == target_name
            else (amod if amod.isascii() and amod.isupper() else preset_module_key(amod))
        )
        if target and mod_key != target:
            continue
        is_data = anchor.kind == "DATA"
        key = (mod_key, anchor.va, is_data)
        stored: dict[str, Any] = {}
        stored_module = anchor.module
        history_root: Path | None = None
        if not is_data and metadata_dir is not None:
            if functions is None:
                functions = load_metadata(metadata_dir, deepcopy=False)
            stored = functions.get((anchor.module, anchor.va), {})
            if not stored:
                matches = _module_index_rows(functions, anchor.module, anchor.va)
                if len(matches) > 1:
                    raise SourceRefusal(
                        f"{filepath}:{anchor.line}: ambiguous address anchor module",
                        path=str(filepath),
                        line=anchor.line,
                    )
                if matches:
                    stored_module, stored = matches[0]
                    key = (preset_module_key(stored_module), anchor.va, is_data)
            # One validation per anchor: the predicates below each re-validated
            # (and deepcopied) the same history up to three more times.
            if stored and stored.get("binding_history"):
                if history_funcs is None:
                    from rebrew.metadata.binding_history import (
                        retired_binding,
                        validated_history,
                    )

                    history_funcs = (
                        retired_binding,
                        validated_history,
                    )
                retired_binding, validated_history = history_funcs
                stored_history = _fast_binding_history_for_anchor(
                    stored, functions, validated_history
                )
                if stored_history:
                    if binding_project_root is None:
                        binding_project_root = _binding_project_root(metadata_dir)
                    history_root = binding_project_root
                    # Equivalent to ``historical_source_anchor(...) or retired_source_elsewhere(...)``:
                    # unless *stored* currently claims (filepath, anchor.name), any prior event
                    # for anchor.name with a non-empty previous file either matches or differs
                    # from filepath, so we skip without resolving every retired path on disk.
                    current_file = str(stored.get("file") or "")
                    is_current_claim = False
                    if current_file and stored.get("name") == anchor.name:
                        if resolved_filepath_cache is None:
                            resolved_filepath_cache = resolved_path(filepath)
                        if stored.get("kind") == "LIBRARY":
                            if resolved_history_root_cache is None:
                                resolved_history_root_cache = resolved_path(history_root)
                            is_current_claim = (
                                resolved_path(resolved_history_root_cache / current_file)
                                == resolved_filepath_cache
                            )
                        else:
                            if resolved_meta_cache is None:
                                resolved_meta_cache = resolved_path(metadata_dir)
                            if rel_to_meta_cache is None:
                                try:
                                    rel_to_meta_cache = resolved_filepath_cache.relative_to(
                                        resolved_meta_cache
                                    ).as_posix()
                                except ValueError:
                                    rel_to_meta_cache = ""
                            if rel_to_meta_cache and current_file == rel_to_meta_cache:
                                is_current_claim = True
                            else:
                                is_current_claim = (
                                    resolved_path(resolved_meta_cache / current_file)
                                    == resolved_filepath_cache
                                )
                    if not is_current_claim and any(
                        event["previous"].get("name") in (None, "", anchor.name)
                        and event["previous"].get("file")
                        for event in stored_history
                    ):
                        continue
                    if retired_binding(stored, validated=stored_history):
                        # A retired binding with a remaining ADDRESS comment is stale
                        # source, not a scan-fatal condition: another target, another
                        # module or a rebind may own the file. Skip this anchor and keep
                        # the rest of the tree scannable instead of failing every
                        # compile with an unrelated row's history.
                        logger.warning(
                            "%s:%s: anchor for %s 0x%x points at a retired source binding; "
                            "skipping this anchor (rebind the row or remove the file)",
                            filepath,
                            anchor.line,
                            anchor.module,
                            anchor.va,
                        )
                        continue
        if not is_data:
            claimed_name = function_claims.setdefault(key, anchor.name)
            if claimed_name != anchor.name:
                raise SourceRefusal(
                    f"{filepath}:{anchor.line}: address anchor names {anchor.name!r}, "
                    f"but another address anchor names {claimed_name!r}",
                    path=str(filepath),
                    line=anchor.line,
                )
            if key in skipped:
                continue
        existing = (
            indexed.get(key)
            if not is_data
            else next(
                (
                    row
                    for row in data_rows.get((anchor.module, anchor.va), ())
                    if not row.name or row.name == anchor.name
                ),
                None,
            )
        )
        if existing is not None:
            if existing.name and existing.name != anchor.name:
                message = (
                    f"{filepath}:{anchor.line}: address anchor names {anchor.name!r}, "
                    f"but the metadata names {existing.name!r}"
                )
                if is_data:
                    raise SourceRefusal(message, path=str(filepath), line=anchor.line)
                _record_conflict(existing.module, anchor.va)
                if _STRICT_BINDINGS.get():
                    raise BindingConflictError(message, module=existing.module, va=anchor.va)
                # Filter once after the walk. Repeated list.remove compared
                # every field of preceding bindings for each conflict.
                skipped[key] = id(existing)
                del indexed[key]
                continue
            if not existing.name:
                existing.name = anchor.name
            if not is_data:
                if anchor.symbol:
                    existing.symbol = anchor.symbol
                    existing.explicit_symbol = anchor.symbol
                elif not existing.symbol:
                    existing.symbol = derive_c_symbol(anchor.name, anchor.prototype)
            existing.line = anchor.line
            existing.prototype = anchor.prototype
            continue
        if display_path_cache is None:
            display_path_cache = rel_display_path(filepath, base_dir)
        ann = SourceBinding(
            va=anchor.va,
            module=stored_module,
            name=anchor.name,
            symbol=""
            if is_data
            else (anchor.symbol or derive_c_symbol(anchor.name, anchor.prototype)),
            explicit_symbol=anchor.symbol if not is_data else "",
            kind=anchor.kind,
            line=anchor.line,
            prototype=anchor.prototype,
            filepath=display_path_cache,
        )
        if metadata_dir is None:
            stored = {}
        elif is_data:
            if data_entries is None:
                data_entries = load_data_metadata(metadata_dir, deepcopy=False)
            stored = data_entries.get((nfc_module(anchor.module), anchor.va), {})
        if is_data:
            from rebrew.metadata.data import merge_into_data_binding

            if metadata_dir is not None:
                merge_into_data_binding(ann, metadata_dir, entries=data_entries)
            if not stored.get("name") or stored.get("name") == anchor.name:
                ann.kind = str(stored.get("kind", "DATA"))
        else:
            if fn_identity_funcs is None:
                from rebrew.metadata.functions import identity_file, stored_file_matches

                fn_identity_funcs = (identity_file, stored_file_matches)
            identity_file, stored_file_matches = fn_identity_funcs

            # Memoize the walk-up once per source (same cache as the
            # binding-history branch above); a LIBRARY anchor per file
            # otherwise re-walks ancestors for every anchor.
            if (
                stored.get("kind") == "LIBRARY"
                and metadata_dir is not None
                and not project_root
                and binding_project_root is None
            ):
                binding_project_root = _binding_project_root(metadata_dir)
            binding_root = (
                (project_root or binding_project_root)
                if stored.get("kind") == "LIBRARY" and metadata_dir is not None
                else metadata_dir
            )
            if (
                stored.get("file")
                and binding_root is not None
                and not stored_file_matches(
                    str(stored["file"]), identity_file(filepath, binding_root)
                )
            ):
                from rebrew.metadata.binding_history import retired_source_elsewhere

                if metadata_dir is not None:
                    if binding_project_root is None:
                        binding_project_root = (
                            project_root
                            if project_root is not None
                            else _binding_project_root(metadata_dir)
                        )
                    if stored.get("binding_history") and retired_source_elsewhere(
                        stored, anchor.name, filepath, metadata_dir, binding_project_root
                    ):
                        continue
                raise SourceRefusal(
                    f"{filepath}:{anchor.line}: address anchor conflicts with the "
                    f"stored source binding {stored['file']!r}",
                    path=str(filepath),
                    line=anchor.line,
                )
            apply_metadata_entry(ann, stored)
            ann.kind = str(stored.get("kind", "FUNCTION"))
        indexed[key] = ann
        rows.append(ann)
        if ann.is_data:
            data_rows.setdefault((ann.module, ann.va), []).append(ann)
    if skipped:
        excluded = set(skipped.values())
        rows = [row for row in rows if id(row) not in excluded]
    if len(rows) <= 1:
        return rows
    return sorted(rows, key=lambda a: (a.line or 2**31, a.va, a.module))


def module_for_va(filepath: Path, va: int, metadata_dir: Path | None = None) -> str:
    """Resolve one unambiguous module from address bindings and stored rows."""
    modules = {
        a.module for a in read_source_bindings(filepath, metadata_dir=metadata_dir) if a.va == va
    }
    if len(modules) > 1:
        raise ValueError(f"{filepath}: address {va:#x} belongs to several target modules")
    return next(iter(modules), "")


def grow_function_extent(
    filepath: Path,
    new_size: int,
    target_va: int | None = None,
    metadata_dir: Path | None = None,
    module: str = "",
) -> bool:
    """Grow the stored function extent without modifying source."""
    from rebrew.metadata.functions import get_entry, update_field

    directory = metadata_dir if metadata_dir is not None else filepath.parent
    if target_va is None:
        candidates = [
            a for a in read_source_bindings(filepath, metadata_dir=directory) if a.is_function
        ]
        if len(candidates) != 1:
            raise ValueError("select one function address when updating its extent")
        target_va = candidates[0].va
        module = module or candidates[0].module
    module = module or module_for_va(filepath, target_va, directory)
    if not module:
        return False
    old_size = try_parse_int(get_entry(directory, target_va, module=module).get("size", 0)) or 0
    if new_size <= old_size:
        return False
    update_field(directory, target_va, "size", new_size, module=module, updated_by="fix-sizes")
    return True


def set_function_extents(directory: Path, sizes: dict[int, int], *, module: str) -> int:
    """Set stored function SIZEs to reviewed extents in one store write.

    Unlike ``grow_function_extent``, this writer accepts a shrink as well as a
    grow; returns how many rows changed.
    """
    from rebrew.metadata.functions import load_metadata, set_fields_batch

    # One read-only snapshot for the whole comparison: a get_entry per VA
    # re-reads and re-hashes the whole store on every call (the doc cache
    # validates its fingerprint by content digest). The batch write below
    # is the only write, and it happens after every comparison.
    entries = load_metadata(directory, deepcopy=False, slim=True)
    module_key = nfc_module(module)
    updates = [
        {"module": module, "va": va, "fields": {"size": size}, "updated_by": "fix-sizes"}
        for va, size in sorted(sizes.items())
        if size > 0
        and size != (try_parse_int(entries.get((module_key, va), {}).get("size", 0)) or 0)
    ]
    return set_fields_batch(directory, updates) if updates else 0


def set_binding_field(
    filepath: Path, va: int, key: str, new_value: str, metadata_dir: Path | None = None
) -> bool:
    """Write one canonical metadata field; source comments are never writers."""
    from rebrew.metadata.functions import (
        is_metadata_key,
        update_field,
        update_source_status,
    )

    if not is_metadata_key(key):
        raise ValueError(f"{key!r} is not a function metadata field")
    directory = metadata_dir if metadata_dir is not None else filepath.parent
    module = module_for_va(filepath, va, directory)
    if key.upper() == "STATUS":
        return update_source_status(
            directory, new_value, module, va, clear_blockers=new_value in MATCHED_STATUSES
        )
    # update_field already short-circuits same-value writes and returns whether
    # the store changed. A before/after get_entry pair re-parsed the whole
    # document after the write invalidated the doc cache.
    return update_field(directory, va, key.casefold(), new_value, module=module)


def remove_binding_field(
    filepath: Path, va: int, key: str, metadata_dir: Path | None = None
) -> bool:
    """Remove one canonical metadata field without modifying source."""
    from rebrew.metadata.functions import is_metadata_key, remove_field

    if not is_metadata_key(key):
        raise ValueError(f"{key!r} is not a function metadata field")
    directory = metadata_dir if metadata_dir is not None else filepath.parent
    return remove_field(
        directory, va, key.casefold(), module=module_for_va(filepath, va, directory)
    )


def library_basename_key(name: str) -> str:
    """Basename of a stored ``file`` or listed header name, NFC-normalized and casefolded.

    Stored identities are NFC while a directory listing may return NFD, so both
    sides of a LIBRARY header lookup go through this key.
    """
    base = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    return (base if base.isascii() else unicodedata.normalize("NFC", base)).casefold()


def library_rows_by_basename(
    rows: dict[tuple[str, int], dict[str, Any]],
) -> dict[str, dict[tuple[str, int], dict[str, Any]]]:
    """Bucket LIBRARY rows by :func:`library_basename_key` of their stored ``file``."""
    by_name: dict[str, dict[tuple[str, int], dict[str, Any]]] = {}
    for key, row in rows.items():
        if row.get("kind") != "LIBRARY":
            continue
        stored = row.get("file")
        if isinstance(stored, str) and stored:
            by_name.setdefault(library_basename_key(stored), {})[key] = row
    return by_name


def library_bindings_for_file(
    filepath: Path,
    metadata_dir: Path | None = None,
    *,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    inventory_only: bool = False,
    project_root: Path | None = None,
) -> list[SourceBinding]:
    """Read library identities from metadata; a header carries no inventory state."""
    if metadata_dir is None:
        return []
    return [
        a
        for a in _function_annotations_from_metadata(
            filepath,
            None,
            None,
            metadata_dir,
            project_root=project_root,
            function_entries=function_entries,
            prototypes_needed=not inventory_only,
            library_only=True,
        )
        if a.kind == "LIBRARY"
    ]


def split_address_sections(text: str, *, syntax: Any = None) -> tuple[str, list[str]]:
    """Split source at declaration-bound address groups, preserving stacked targets."""
    anchors = parse_address_anchors(text, syntax=syntax)
    if not anchors:
        return text, []
    starts: dict[int, int] = {}
    for anchor in anchors:
        starts[anchor.definition_line] = min(
            starts.get(anchor.definition_line, anchor.line), anchor.line
        )
    boundaries = sorted(starts.values())
    lines = split_source_lines(text, keepends=True)
    return "".join(lines[: boundaries[0] - 1]), [
        "".join(lines[start - 1 : end - 1])
        for start, end in zip(boundaries, [*boundaries[1:], len(lines) + 1], strict=True)
    ]


def address_pairs(block: str, *, syntax: Any = None) -> list[tuple[str, int]]:
    """Return the target/address pairs of declaration-bound address anchors."""
    return [(a.module, a.va) for a in parse_address_anchors(block, syntax=syntax)]


__all__ = [
    "DATA_KINDS",
    "FUNCTION_KINDS",
    "MIN_VALID_VA",
    "SKIPPED_RECORDS_ENV",
    "SYMBOL_KINDS",
    "BindingConflictError",
    "ConflictCollector",
    "SourceBinding",
    "SourceRefusal",
    "address_pairs",
    "binding_conflicts",
    "clear_metadata_indexes",
    "derive_c_symbol",
    "file_backed_by_metadata",
    "find_source_binding_by_symbol",
    "function_rows_for_file",
    "grow_function_extent",
    "has_skip_annotation",
    "iter_source_bindings",
    "kind_for_module",
    "library_basename_key",
    "library_bindings_for_file",
    "library_inventory_bindings",
    "library_rows_by_basename",
    "min_valid_va_for",
    "module_for_va",
    "note_skipped_records",
    "read_function_fields",
    "read_source_bindings",
    "recorded_binding_conflicts",
    "remove_binding_field",
    "replay_binding_conflicts",
    "report_skipped_records",
    "resolve_symbol",
    "reuse_source_bindings",
    "set_binding_field",
    "set_function_extents",
    "source_bindings",
    "span_contains_factory",
    "split_address_sections",
    "strict_bindings",
    "strict_bindings_active",
]
