"""rename_ops.py - Plan and apply project-wide C renames.

Reusable rename engine shared by the ``rebrew source rename`` CLI and library
callers (BinSync import). A rename is planned in full before anything is
written: every source edit (file, line, column), every metadata row change,
and an optional file move. :func:`apply_rename_plan` then writes the sources
(restoring them all if one write fails), moves the file, and updates the
function and data stores through their locked writers.

Three kinds of name are renamed:

- ordinary symbols (functions and globals), with the module rules below;
- types (struct/union/enum tags and typedef names);
- members of one struct or union.

Module rules for ordinary symbols: one ``.c`` definition is one symbol, so
every metadata row in any module bound to that definition (same file, same C
name) is renamed with it. A row-level rename that would carry rows of other
modules along refuses unless the caller acknowledges them (``all_modules``).
Independent definitions of the same name keep their name and references
unless ``all_modules`` renames them too. A row-selected function with multiple
definitions in one file needs distinguishable target conditions.
A reference that cannot be attributed to one definition (a common header, a
file compiled into both) refuses the rename before any write.
"""

from __future__ import annotations

import contextlib
import contextvars
import logging
import re
import threading
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any
lazy import hashlib
lazy import json
lazy from collections.abc import Generator, Sequence

from rebrew.errors import RebrewError

# WORD_BYTES is read while building ``_IDENT_TOKEN_RE`` below (module body).
from rebrew.source.c_rename import WORD_BYTES
lazy from rebrew.c_syntax.conditionals import compile_condition, inactive_spans
lazy from rebrew.config import ProjectConfig
lazy from rebrew.function_providers import (
    bind_compiled_row,
    compiled_source_binder_context,
)
lazy from rebrew.function_providers import (
    bind_compiled_source as bind_compiled_source,
)
lazy from rebrew.metadata.bindings import (
    FUNCTION_KINDS,
    SourceBinding,
    read_source_bindings,
    source_bindings,
)
lazy from rebrew.metadata.storage import input_digest, metadata_store_paths
lazy from rebrew.source.c_rename import (
    ORDINARY_ROLES,
    ROLE_CODE,
    ROLE_COMMENT,
    ROLE_IDENT,
    ROLE_MACRO,
    ROLE_MACRO_NAME,
    ROLE_TAG,
    ROLE_TYPENAME,
    Occurrence,
    ParsedSource,
    TypeIndex,
    c_name_from_symbol,
    declares_ordinary,
    definitions,
    file_scope_type,
    function_reference_occurrences,
    member_sites,
    name_regex,
    non_external_function_declarations,
    occurrences,
    redecorated_symbol,
    rewrite,
)
lazy from rebrew.source.discovery import fold_suffix, is_folded_suffix, iter_sources_and_headers
lazy from rebrew.utils import (
    atomic_write_text,
    fold_ident,
    is_safe_c_ident,
    preset_module_key,
    read_source_text,
    rel_display_path,
    resolved_path,
    sha256_file,
)

logger = logging.getLogger(__name__)

#: Linker response-file options whose symbol operand a rename rewrites.
_LINKER_OPTION_RE = re.compile(
    r'(?<!\S)/(INCLUDE|ALTERNATENAME|EXPORT):("[^"\r\n]*"|[^\s"]+)', re.IGNORECASE
)

_DECORATED_SYMBOL_RE = re.compile(r"[$?A-Za-z_][$?A-Za-z0-9_@]*")

#: Tokenize with the same word boundaries as :func:`name_regex`. Digits are
#: word bytes (:data:`WORD_BYTES`) but cannot start a token, so a lookbehind is
#: required: without it ``123foo`` would index as ``foo`` and
#: :meth:`_Project.containing` would disagree with ``name_regex``.
_IDENT_TOKEN_RE = re.compile(
    rb"(?<![" + WORD_BYTES + rb"])[A-Za-z_$\x80-\xff][" + WORD_BYTES + rb"]*"
)
#: Names :meth:`_Project.containing` searches each file for before it builds its
#: token index, which costs as much as a few hundred such searches.
_DIRECT_NAME_SCANS = 64

#: C89 keywords: valid identifier shapes that are not names.
C_KEYWORDS = frozenset(
    {
        "auto",
        "break",
        "case",
        "char",
        "const",
        "continue",
        "default",
        "do",
        "double",
        "else",
        "enum",
        "extern",
        "float",
        "for",
        "goto",
        "if",
        "int",
        "long",
        "register",
        "return",
        "short",
        "signed",
        "sizeof",
        "static",
        "struct",
        "switch",
        "typedef",
        "union",
        "unsigned",
        "void",
        "volatile",
        "while",
    }
)

#: Rename kinds a plan carries.
KIND_FUNCTION = "function"
KIND_DATA = "data"
KIND_TYPE = "type"
KIND_FIELD = "field"

#: Collision report: at most this many sites are named.
_COLLISION_SITE_LIMIT = 5

_HEADER_SUFFIX = ".h"


def rename_source_name(old_name: str, old_sym: str) -> str:
    """C name a rename searches for.

    A leading ``_`` is cdecl or stdcall decoration. ``hook@@12`` and
    ``@keeps@4`` have none, so an empty stored name still names the function.
    """
    if old_sym and (old_sym.startswith("_") or not old_name):
        return c_name_from_symbol(old_sym)
    return c_name_from_symbol(old_name) if old_name else old_name


def is_valid_new_name(name: str) -> bool:
    """A C89 identifier that is not a keyword."""
    return is_safe_c_ident(name) and name not in C_KEYWORDS


class RenameError(RebrewError, RuntimeError):
    """A rename was refused or could not be completed.

    Raised before any write when a source cannot be read, a reference cannot
    be attributed to one definition, the new name collides, or rows of other
    modules would follow without acknowledgement; and after a failed write,
    once the sources already written are restored. ``files`` carries the
    offending paths so the caller can name them.
    """

    STRUCTURED_FIELDS = (*RebrewError.STRUCTURED_FIELDS, "files")

    def __init__(self, message: str, *, files: Sequence[Path]) -> None:
        super().__init__(message)
        self.files = list(files)


# ---------------------------------------------------------------------------
# Plan model
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class SourceEdit:
    """One rewritten occurrence."""

    line: int
    column: int
    role: str


@dataclass(slots=True)
class FileChange:
    """A source file and the text it gets."""

    path: Path
    old_text: str
    new_text: str
    encoding: str
    edits: list[SourceEdit]


@dataclass(slots=True)
class RowChange:
    """A metadata row and the fields it gets (``store`` is ``function`` or ``data``)."""

    store: str
    module: str
    va: int
    old: dict[str, Any]
    new: dict[str, Any]


@dataclass(slots=True)
class RenamePlan:
    """Everything one rename writes, computed before any write."""

    kind: str
    old_name: str
    new_name: str
    files: list[FileChange] = field(default_factory=list)
    rows: list[RowChange] = field(default_factory=list)
    move: tuple[Path, Path] | None = None
    notes: list[str] = field(default_factory=list)
    reference_owners: dict[Path, Selection] = field(default_factory=dict)
    preserved_references: set[Path] = field(default_factory=set)
    pending_owners: dict[Path, Selection] = field(default_factory=dict)
    input_hashes: dict[str, str] = field(default_factory=dict)
    conditional_function: bool = False

    @property
    def input_digest(self) -> str:
        """Guard the reviewed operation, ownership decisions and exact inputs."""
        payload = {
            "kind": self.kind,
            "old_name": self.old_name,
            "new_name": self.new_name,
            "move": [str(p) for p in self.move] if self.move else None,
            "owners": {str(p): [s.store, s.module, s.va] for p, s in self.reference_owners.items()},
            "preserved_references": sorted(map(str, self.preserved_references)),
            "pending_owners": {
                str(p): [s.store, s.module, s.va] for p, s in self.pending_owners.items()
            },
            "inputs": self.input_hashes,
            "edits": {
                str(c.path): hashlib.sha256(c.new_text.encode(c.encoding)).hexdigest()
                for c in self.files
            },
            "rows": [[r.store, r.module, r.va, r.old, r.new] for r in self.rows],
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def as_dict(self, root: Path | None) -> dict[str, Any]:
        """JSON-ready change list; paths relative to *root* when given."""

        def show(path: Path) -> str:
            return rel_display_path(path, root) if root is not None else str(path)

        return {
            "kind": self.kind,
            "old_name": self.old_name,
            "new_name": self.new_name,
            "files": [
                {
                    "file": show(change.path),
                    "edits": [
                        {"line": e.line, "column": e.column, "role": e.role} for e in change.edits
                    ],
                }
                for change in self.files
            ],
            "rows": [
                {
                    "store": row.store,
                    "module": row.module,
                    "va": f"0x{row.va:08x}",
                    "old": row.old,
                    "new": row.new,
                }
                for row in self.rows
            ],
            "move": [show(self.move[0]), show(self.move[1])] if self.move else None,
            "notes": list(self.notes),
            **(
                {
                    "input_digest": self.input_digest,
                    "input_hashes": self.input_hashes,
                    "reference_owners": [
                        {"file": show(p), "owner": f"{s.module}.0x{s.va:08x}"}
                        for p, s in sorted(self.reference_owners.items())
                    ],
                    "preserved_references": [show(p) for p in sorted(self.preserved_references)],
                    "pending_owners": [
                        {"file": show(p), "identity": f"{s.module}.0x{s.va:08x}"}
                        for p, s in sorted(self.pending_owners.items())
                    ],
                }
                if self.input_hashes
                else {}
            ),
        }


# ---------------------------------------------------------------------------
# Project sources
# ---------------------------------------------------------------------------


#: Set by :func:`reuse_bound_sources`: bound source paths by project paths, then row file and LIBRARY.
_REUSED_BOUND: contextvars.ContextVar[
    dict[tuple[str, str, str], dict[tuple[str, bool], Path | None]] | None
] = contextvars.ContextVar("rebrew_reused_bound_sources", default=None)

#: Guards the shared ``_REUSED_BOUND`` dict: ``copy_context().run`` workers
#: inherit the same dict object, so concurrent ``_Project`` construction
#: check-then-stores into it without this lock.
_REUSED_BOUND_LOCK = threading.Lock()

#: Sentinel for "no bound source stored" distinct from a stored ``None``.
_MISSING: Any = object()


@contextlib.contextmanager
def reuse_bound_sources() -> Generator[None]:
    """Keep each row file's bound source path for every rename planned inside.

    The path follows from the row's ``file``, whether it is a LIBRARY row and the
    project paths, so a batch of renames binds each file once. Assumes no
    symlink in the tree is re-pointed while it is open.
    """
    token = _REUSED_BOUND.set({})
    try:
        yield
    finally:
        _REUSED_BOUND.reset(token)


class _Project:
    """Every source and header of one rename, read and parsed at most once."""

    def __init__(self, cfg: ProjectConfig, first: Sequence[Path] = ()) -> None:
        from rebrew.metadata.functions import load_metadata

        self.cfg = cfg
        self._metadata_dir = Path(getattr(cfg, "metadata_dir", None) or cfg.reversed_dir)
        self._function_rows: dict[tuple[str, int], dict[str, Any]] | None = None
        library_sources: list[Path] = []
        if getattr(cfg, "root", None) is not None:
            # Include every target's providers so an independent vendor twin still collides.
            metadata_dir = self._metadata_dir
            # The bound path depends only on the row's file and whether it is a
            # LIBRARY row; rows share files, so resolve each pair once.
            reused = _REUSED_BOUND.get()
            if reused is None:
                bound: dict[tuple[str, bool], Path | None] = {}
                shared_bound = False
            else:
                # Hold the lock only to fetch/create the per-project dict;
                # the resolve loop below re-checks under the same lock.
                with _REUSED_BOUND_LOCK:
                    bound = reused.setdefault(
                        (str(cfg.root), str(metadata_dir), str(cfg.reversed_dir)), {}
                    )
                shared_bound = True
            self._function_rows = load_metadata(metadata_dir, deepcopy=False, slim=True)
            root, base, reversed_dir, real_parents, base_facts = compiled_source_binder_context(
                cfg, metadata_dir=metadata_dir
            )

            def _bound(module: str, va: int, row: dict[str, Any]) -> Path | None:
                entry = bind_compiled_row(
                    cfg,
                    SourceBinding(module=module, va=va, kind=str(row["kind"])),
                    row,
                    root=root,
                    metadata_base=base,
                    reversed_dir=reversed_dir,
                    real_parents=real_parents,
                    base_facts=base_facts,
                )
                return resolved_path(reversed_dir / entry.filepath) if entry.filepath else None

            for (module, va), row in self._function_rows.items():
                if row.get("kind") in {"FUNCTION", "LIBRARY"}:
                    identity = (str(row.get("file", "")), row["kind"] == "LIBRARY")
                    if shared_bound:
                        # Resolve outside the lock, then publish only if a
                        # peer has not already stored this identity.
                        with _REUSED_BOUND_LOCK:
                            hit = bound.get(identity, _MISSING)
                        if hit is _MISSING:
                            resolved_bound = _bound(module, va, row)
                            with _REUSED_BOUND_LOCK:
                                source = bound.setdefault(identity, resolved_bound)
                        else:
                            source = hit
                    elif identity not in bound:
                        source = bound[identity] = _bound(module, va, row)
                    else:
                        source = bound[identity]
                    if source is not None:
                        library_sources.append(source)
        seen: set[Path] = set()
        self.paths: list[Path] = []
        for path in [*first, *iter_sources_and_headers(cfg.reversed_dir, cfg)]:
            key = resolved_path(path)
            if key not in seen:
                seen.add(key)
                self.paths.append(path)
        for path in library_sources:  # already resolved
            if path not in seen:
                seen.add(path)
                self.paths.append(path)
        self.texts: dict[Path, tuple[str, str, bytes]] = {}
        missing: list[Path] = []
        unreadable: list[Path] = []
        for path in self.paths:
            try:
                text, encoding = read_source_text(path)
            except FileNotFoundError:
                missing.append(path)
                continue
            except OSError, UnicodeDecodeError:
                unreadable.append(path)
                continue
            self.texts[path] = (text, encoding, text.encode("utf-8", errors="surrogateescape"))
        if missing:
            listed = ", ".join(str(p) for p in missing)
            raise RenameError(
                f"cannot plan the rename: these sources do not exist: {listed}. Restore them, "
                "or bind the row to the file that now holds the definition, and re-run.",
                files=missing,
            )
        if unreadable:
            listed = ", ".join(str(p) for p in unreadable)
            raise RenameError(
                f"cannot plan the rename: these sources could not be read, so a "
                f"reference to the old name may be left behind: {listed}. Fix the "
                f"permissions (or encoding) and re-run.",
                files=unreadable,
            )
        self._parsed: dict[Path, ParsedSource] = {}
        self._annotations: dict[Path, list[SourceBinding]] = {}
        self._data_rows: dict[tuple[str, int], dict[str, Any]] | None = None
        self._data_index: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None
        self._data_modules_by_file: dict[str, set[str]] | None = None
        self._function_modules_by_file: dict[str, set[str]] | None = None
        self._resolved_metadata_dir: Path | None = None
        self._resolved_paths: dict[Path, Path] = {}
        self._binding_root: Path | None = None
        self._binding_root_loaded = False
        self._modules: dict[Path, frozenset[str] | None] = {}
        self._paths_by_stored: dict[str, Path] | None = None
        self._stored_files: dict[Path, str] = {}
        # Token → sources that mention it, built once a plan asks about
        # more than _DIRECT_NAME_SCANS names.
        self._token_paths: dict[bytes, list[Path]] | None = None
        self._containing_cache: dict[str, list[Path]] = {}
        # Guards every lazy cache above: one _Project shared across pool
        # workers (coverage report copies context into threads) otherwise
        # races check-then-store on _parsed/_annotations/_token_paths and
        # the row/index builders. modules() re-enters via annotations().
        self._lock = threading.RLock()

    @property
    def metadata_dir(self) -> Path:
        return self._metadata_dir

    def containing(self, name: str) -> list[Path]:
        with self._lock:
            # Copy: callers on pool workers share this _Project, and a
            # returned live list lets one worker's append/pop corrupt the
            # cached answer every other worker iterates (and texts[path]
            # then KeyErrors on the poisoned path).
            return list(self._containing_locked(name))

    def _containing_locked(self, name: str) -> list[Path]:
        cached = self._containing_cache.get(name)
        if cached is not None:
            return cached
        encoded = name.encode("utf-8", errors="surrogateescape")
        # Past the first names, ordinary C names use the token index; unusual
        # spellings keep the whole-word regex, which gives the same answer.
        if len(self._containing_cache) >= _DIRECT_NAME_SCANS and _IDENT_TOKEN_RE.fullmatch(encoded):
            if self._token_paths is None:
                index: dict[bytes, list[Path]] = {}
                for path in self.paths:
                    seen: set[bytes] = set()
                    for match in _IDENT_TOKEN_RE.finditer(self.texts[path][2]):
                        token = match.group()
                        if token in seen:
                            continue
                        seen.add(token)
                        index.setdefault(token, []).append(path)
                self._token_paths = index
            result = list(self._token_paths.get(encoded, ()))
        else:
            pattern = name_regex(name)
            result = [
                p
                for p in self.paths
                if encoded in (raw := self.texts[p][2]) and pattern.search(raw)
            ]
        self._containing_cache[name] = result
        return result

    def parsed(self, path: Path) -> ParsedSource:
        with self._lock:
            if path not in self._parsed:
                self._parsed[path] = ParsedSource.parse(self.texts[path][0])
            return self._parsed[path]

    def annotations(self, path: Path) -> list[SourceBinding]:
        with self._lock:
            # Copy for the same reason as containing(): the cached list
            # must not escape to pool workers that could mutate it.
            return list(self._annotations_locked(path))

    def _resolved_meta_dir_locked(self) -> Path:
        if self._resolved_metadata_dir is None:
            from rebrew.metadata.functions import resolve_metadata_dir

            self._resolved_metadata_dir = resolve_metadata_dir(self._metadata_dir)
        return self._resolved_metadata_dir

    def _resolved_path_locked(self, path: Path) -> Path:
        hit = self._resolved_paths.get(path)
        if hit is None:
            hit = resolved_path(path)
            self._resolved_paths[path] = hit
        return hit

    def _binding_root_locked(self) -> Path | None:
        if not self._binding_root_loaded:
            root = getattr(self.cfg, "root", None)
            if root is None:
                from rebrew.workspace.config import walk_up_to_root

                root = walk_up_to_root(self._resolved_meta_dir_locked())
            self._binding_root = root
            self._binding_root_loaded = True
        return self._binding_root

    def _annotations_locked(self, path: Path) -> list[SourceBinding]:
        if path not in self._annotations:
            from rebrew.metadata.data import data_file_index, data_rows_for_path

            # Both file indexes key on snapshot identity. Use the locked
            # originals without making discarded whole-store copies per file.
            data_rows = self._data_rows_locked()
            function_rows = self._function_rows_locked()
            if self._data_index is None:
                self._data_index = data_file_index(
                    self._metadata_dir, data_entries=data_rows, copy=False
                )
            preloaded_data = (
                data_rows_for_path(self._metadata_dir, path, index=self._data_index)
                if self._data_index
                else []
            )
            self._annotations[path] = _rename_annotations(
                self.cfg,
                path,
                text=self.texts[path][0] if path in self.texts else None,
                function_entries=function_rows,
                data_entries=data_rows,
                preloaded_data_rows=preloaded_data,
                project_root=self._binding_root_locked(),
                resolved_metadata_dir=self._resolved_meta_dir_locked(),
                resolved_filepath=self._resolved_path_locked(path),
            )
        return self._annotations[path]

    def _data_rows_locked(self) -> dict[tuple[str, int], dict[str, Any]]:
        if self._data_rows is None:
            from rebrew.metadata.data import load_data_metadata

            self._data_rows = load_data_metadata(self._metadata_dir, deepcopy=False)
        return self._data_rows

    def _function_rows_locked(self) -> dict[tuple[str, int], dict[str, Any]]:
        if self._function_rows is None:
            from rebrew.metadata.functions import load_metadata

            self._function_rows = load_metadata(self._metadata_dir, deepcopy=False, slim=True)
        return self._function_rows

    def data_rows(self) -> dict[tuple[str, int], dict[str, Any]]:
        # Workers may change their own mapping. Planned reads share row contents.
        with self._lock:
            return dict(self._data_rows_locked())

    def function_rows(self) -> dict[tuple[str, int], dict[str, Any]]:
        """Function rows loaded once per project (planned reads never mutate)."""
        with self._lock:
            return dict(self._function_rows_locked())

    def stored_file(self, path: Path) -> str:
        # Memoized: identity_file resolves and relativizes per call, and
        # plan loops ask for the same paths once per row.
        with self._lock:
            hit = self._stored_files.get(path)
            if hit is None:
                from rebrew.metadata.functions import identity_file

                hit = identity_file(path, self._metadata_dir)
                self._stored_files[path] = hit
            return hit

    def path_for_stored(self, stored: str) -> Path | None:
        """The project path a row's ``file`` names, when it is one of ours."""
        if not stored:
            return None
        with self._lock:
            if self._paths_by_stored is None:
                self._paths_by_stored = {}
                for path in self.paths:
                    self._paths_by_stored.setdefault(
                        self.stored_file(path).replace("\\", "/"), path
                    )
            return self._paths_by_stored.get(stored.replace("\\", "/"))

    def modules(self, path: Path) -> frozenset[str] | None:
        """Modules whose rows bind *path*; ``None`` for a header or a row-less file."""
        with self._lock:
            return self._modules_locked(path)

    @staticmethod
    def _index_modules_by_file(
        rows: dict[tuple[str, int], dict[str, Any]],
    ) -> dict[str, set[str]]:
        if not rows:
            return {}
        import unicodedata

        by_file: dict[str, set[str]] = {}
        by_file_get = by_file.get
        mod_key_cache: dict[str, str] = {}
        mod_key_get = mod_key_cache.get
        isascii = str.isascii
        normalize = unicodedata.normalize
        last_mod = ""
        last_mk = ""
        for (module, _va), row in rows.items():
            raw_file = row.get("file")
            if not raw_file:
                continue
            if module == last_mod:
                mk = last_mk
            else:
                mk = mod_key_get(module) or ""
                if not mk:
                    mk = preset_module_key(module)
                    mod_key_cache[module] = mk
                last_mod = module
                last_mk = mk
            if type(raw_file) is str:
                bucket = by_file_get(raw_file)
                if bucket is not None:
                    bucket.add(mk)
                    continue
                stored = raw_file
            else:
                stored = str(raw_file)
            norm = stored.replace("\\", "/") if "\\" in stored else stored
            if not isascii(norm):
                norm = normalize("NFC", norm)
            bucket = by_file_get(norm)
            if bucket is None:
                by_file[norm] = {mk}
            else:
                bucket.add(mk)
        return by_file

    def _modules_locked(self, path: Path) -> frozenset[str] | None:
        if path in self._modules:
            return self._modules[path]
        import unicodedata

        if fold_suffix(path.suffix) == _HEADER_SUFFIX:
            self._modules[path] = None
            return None
        if self._data_modules_by_file is None:
            self._data_modules_by_file = self._index_modules_by_file(self._data_rows_locked())
        rel = self.stored_file(path).replace("\\", "/")
        if not rel.isascii():
            rel = unicodedata.normalize("NFC", rel)
        raw = self.texts[path][2] if path in self.texts else None
        if raw is not None and b"/*" not in raw and b"//" not in raw:
            # No C comments means no ADDRESS anchors or forbidden metadata comments,
            # so module membership comes solely from metadata file fields.
            if self._function_modules_by_file is None:
                self._function_modules_by_file = self._index_modules_by_file(
                    self._function_rows_locked()
                )
            func_mods = self._function_modules_by_file.get(rel)
            data_mods = self._data_modules_by_file.get(rel)
            if func_mods and data_mods:
                result: frozenset[str] | None = frozenset(func_mods | data_mods)
            elif func_mods:
                result = frozenset(func_mods)
            elif data_mods:
                result = frozenset(data_mods)
            else:
                result = None
            self._modules[path] = result
            return result
        mods = {preset_module_key(e.module) for e in self.annotations(path) if e.module}
        data_mods = self._data_modules_by_file.get(rel)
        if data_mods:
            mods.update(data_mods)
        result = frozenset(mods) or None
        self._modules[path] = result
        return result


def _rename_annotations(
    cfg: ProjectConfig,
    path: Path,
    *,
    text: str | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    preloaded_data_rows: list[tuple[str, int, dict[str, Any]]] | None = None,
    project_root: Path | None = None,
    resolved_metadata_dir: Path | None = None,
    resolved_filepath: Path | None = None,
) -> list[SourceBinding]:
    """Read the managed identities bound to each source across all targets."""
    metadata_dir = getattr(cfg, "metadata_dir", path.parent)
    if text is None:
        text, _ = read_source_text(path)
    # No target filter: one parse returns the rows of every module bound to
    # the file. Rename only inspects identity fields, never prototypes or evidence.
    parsed = source_bindings(
        text,
        path,
        None,
        None,
        metadata_dir,
        project_root=project_root if project_root is not None else getattr(cfg, "root", None),
        with_prototypes=False,
        include_evidence=False,
        function_entries=function_entries,
        data_entries=data_entries,
        preloaded_data_rows=preloaded_data_rows,
        resolved_metadata_dir=resolved_metadata_dir,
        resolved_filepath=resolved_filepath,
    )
    return list({(e.module, e.va, e.kind): e for e in parsed}.values())


def _append_role_change(
    plan: RenamePlan,
    project: _Project,
    path: Path,
    old_name: str,
    new_name: str,
    roles: set[str] | frozenset[str],
) -> None:
    spans = [
        (o.start, o.end, o.line, o.column, o.role)
        for o in occurrences(project.parsed(path), old_name)
        if o.role in roles
    ]
    change = _file_change(project, path, spans, new_name)
    if change is not None:
        plan.files.append(change)


def _file_change(
    project: _Project, path: Path, spans: list[tuple[int, int, int, int, str]], new: str
) -> FileChange | None:
    if not spans:
        return None
    src = project.parsed(path)
    text, encoding, _data = project.texts[path]
    return FileChange(
        path=path,
        old_text=text,
        new_text=rewrite(src, [(s, e) for s, e, _l, _c, _r in spans], new),
        encoding=encoding,
        edits=[SourceEdit(line, col, role) for _s, _e, line, col, role in spans],
    )


def _sites(paths: list[tuple[Path, int]], root: Path | None) -> str:

    shown = [
        f"{rel_display_path(p, root) if root else p}:{line}"
        for p, line in paths[:_COLLISION_SITE_LIMIT]
    ]
    if len(paths) > _COLLISION_SITE_LIMIT:
        shown.append(f"and {len(paths) - _COLLISION_SITE_LIMIT} more")
    return ", ".join(shown)


def _root(cfg: ProjectConfig) -> Path | None:
    root = getattr(cfg, "root", None)
    return Path(root) if root else None


def _ordinary_collisions(
    project: _Project, new_name: str, modules: frozenset[str] | None = None
) -> list[tuple[Path, int]]:
    """Sites where *new_name* already names something in the ordinary namespace.

    *modules* limits the check to files that can link with the selected
    definition. A file bound only to other targets is not a duplicate. An
    unscoped file, or a selected definition with no module, keeps the global
    check.
    """
    roles = ORDINARY_ROLES | {ROLE_MACRO_NAME}
    sites: list[tuple[Path, int]] = []
    for path in project.containing(new_name):
        if modules is not None:
            found = project.modules(path)
            if found is not None and not found & modules:
                continue
        sites.extend(
            (path, occ.line)
            for occ in occurrences(project.parsed(path), new_name)
            if occ.role in roles
        )
    return sites


def _row_name_collisions(
    project: _Project,
    new_name: str,
    modules: set[str] | None = None,
    renamed: set[tuple[str, str, int]] | None = None,
) -> list[str]:
    """``MODULE.0xVA`` of every function or data row already named *new_name*.

    With *modules*, only rows of those modules count: each module links its
    own image, so a row of another module with that name is not a duplicate.
    A shared source definition is caught by the source-level check instead.
    Rows in the current plan are the same identities, even when their names
    already agree with the destination and their restored C source does not.
    """

    renamed = renamed or set()
    taken: list[str] = []
    for (module, va), row in project.function_rows().items():
        if modules is not None and module not in modules:
            continue
        if (KIND_FUNCTION, module, va) in renamed:
            continue
        if row.get("name") == new_name:
            taken.append(f"{module}.0x{va:08x}")
            continue
        sym = row.get("symbol")
        if sym and c_name_from_symbol(sym if type(sym) is str else str(sym)) == new_name:
            taken.append(f"{module}.0x{va:08x}")
    for (module, va), row in project.data_rows().items():
        if modules is not None and module not in modules:
            continue
        if (KIND_DATA, module, va) in renamed:
            continue
        if row.get("name") == new_name:
            taken.append(f"{module}.0x{va:08x}")
    return taken


# ---------------------------------------------------------------------------
# Ordinary symbols: functions and globals
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Selection:
    """The row a rename starts from (absent for a source-level rename)."""

    store: str
    module: str
    va: int


def _linker_reference_changes(
    cfg: ProjectConfig,
    symbols: dict[str, dict[str, str]],
    ambiguous_symbols: set[tuple[str, str]] | None = None,
) -> list[FileChange]:
    """Plan exact MSVC symbol references in each affected target's layout response files."""
    from rebrew.config import load_config

    root = _root(cfg)
    if root is None or not symbols or not (root / "layout").is_dir():
        return []
    names = getattr(cfg, "all_targets", [])
    targets = [load_config(root, target=name) for name in names] if names else [cfg]
    pattern = _LINKER_OPTION_RE
    root_resolved = resolved_path(root)
    # Fold module keys once: each target used to re-walk every symbol map.
    by_module: dict[str, dict[str, str]] = {}
    for module, module_names in symbols.items():
        bucket = by_module.setdefault(preset_module_key(module), {})
        bucket.update(module_names)
    changes = []
    for target in targets:
        target_key = preset_module_key(target.module)
        mapping = by_module.get(target_key)
        if not mapping:
            continue
        directory = root / "layout" / (target.target_name or target.target_binary.name)
        for path in sorted(directory.rglob("*.rsp", case_sensitive=False)):
            if not resolved_path(path).is_relative_to(root_resolved):
                raise RenameError("linker response file escapes the project", files=[path])
            try:
                text, encoding = read_source_text(path)
            except (OSError, UnicodeDecodeError) as exc:
                raise RenameError("cannot read linker response file", files=[path]) from exc
            edits: list[SourceEdit] = []
            # ``re.sub`` feeds matches in order; advance on every match,
            # unchanged ones included, so the cursor never passes a later edit.
            line_state = [0, 1]

            def replace(
                match: re.Match[str],
                *,
                mapping: dict[str, str] = mapping,
                text: str = text,
                edits: list[SourceEdit] = edits,
                target_module_name: str = target_key,
                path: Path = path,
                line_state: list[int] = line_state,
            ) -> str:
                """Change internal symbols while preserving export names and other options."""
                offset = match.start(2)
                line_state[1] += text.count("\n", line_state[0], offset)
                line_state[0] = offset
                option, value = match.groups()
                quote = '"' if value.startswith('"') else ""
                body = value[1:-1] if quote else value
                binding, separator, qualifiers = body.partition(",")
                referred = (
                    binding.split("=")
                    if option.upper() == "ALTERNATENAME"
                    else [binding.rsplit("=", 1)[-1]]
                )
                if any(
                    (target_module_name, name) in (ambiguous_symbols or set()) for name in referred
                ):
                    raise RenameError(
                        "ambiguous linker reference to independent same-target definitions; review linker ownership",
                        files=[path],
                    )
                if option.upper() == "INCLUDE":
                    updated = mapping.get(binding, binding)
                elif option.upper() == "ALTERNATENAME":
                    updated = "=".join(mapping.get(part, part) for part in binding.split("="))
                elif "=" in binding:
                    public, internal = binding.split("=", 1)
                    updated = public + "=" + mapping.get(internal, internal)
                elif binding in mapping:
                    updated = binding + "=" + mapping[binding]
                else:
                    updated = binding
                if updated == binding:
                    return match.group()
                edits.append(
                    SourceEdit(
                        line_state[1],
                        offset - text.rfind("\n", 0, offset),
                        "linker",
                    )
                )
                return "/" + option + ":" + quote + updated + separator + qualifiers + quote

            updated = pattern.sub(replace, text)
            if edits:
                changes.append(FileChange(path, text, updated, encoding, edits))
    return changes


def plan_function_reference_binding(
    cfg: ProjectConfig, old_name: str, selected: Selection, *, comments: bool = False
) -> RenamePlan:
    """Bind an unbound source name to an external definition or library identity.

    The explicit destination identity asserts that the placeholder's references
    mean this function. Its definition, identity and verification are unchanged.
    """
    from rebrew.metadata.binding_history import historical_source_files
    from rebrew.metadata.bindings import library_bindings_for_file
    from rebrew.metadata.functions import get_entry
    from rebrew.metadata.source_provenance import load_source_files

    if selected.store != KIND_FUNCTION or not is_valid_new_name(old_name):
        raise ValueError("function reference binding requires an unbound C function name")
    context_inputs = _rename_context_inputs(cfg)
    project = _Project(cfg)
    root = getattr(cfg, "root", None) or project.metadata_dir
    retired = set().union(
        *(
            historical_source_files(entry, project.metadata_dir, root)
            for entry in project.function_rows().values()
        )
    )
    retained = {str(e.get("file") or "") for e in project.data_rows().values()}
    retained.update(e.file for e in load_source_files(project.metadata_dir))
    inactive = {
        path
        for path in project.paths
        if fold_suffix(path.suffix) != _HEADER_SUFFIX
        and resolved_path(path) in retired
        and not project.annotations(path)
        and project.stored_file(path) not in retained
    }
    row = get_entry(project.metadata_dir, selected.va, selected.module)
    new_name = rename_source_name(str(row.get("name") or ""), str(row.get("symbol") or ""))
    destination = project.path_for_stored(str(row.get("file") or ""))
    if destination is None or not is_valid_new_name(new_name):
        raise RenameError("binding destination has no project function definition", files=[])
    defs = {
        p: definitions(project.parsed(p), new_name)
        for p in project.containing(new_name)
        if p not in inactive
    }
    found_defs = [
        (p, d.kind, d.static)
        for p, found in defs.items()
        for d in found
        if not d.definitely_inactive
    ]
    library_identity = (
        row.get("kind") == "LIBRARY"
        and fold_suffix(destination.suffix) == ".h"
        and destination.is_file()
        and any(
            e.module == selected.module and e.va == selected.va and e.symbol == row.get("symbol")
            for e in library_bindings_for_file(destination, metadata_dir=project.metadata_dir)
        )
    )
    if not (library_identity and not found_defs) and found_defs != [
        (destination, "function", False)
    ]:
        raise RenameError(
            "binding destination must have one external function definition", files=list(defs)
        )
    if old_name == new_name or _row_name_collisions(project, old_name):
        raise RenameError("binding source must be an unbound placeholder", files=[])
    hits = [p for p in project.containing(old_name) if p not in inactive]
    if any(
        rename_source_name(e.name, e.symbol) == old_name
        for path in hits
        for e in [
            *project.annotations(path),
            *library_bindings_for_file(path, metadata_dir=project.metadata_dir),
        ]
    ):
        raise RenameError("binding source already has a function identity", files=hits)
    for name, paths in ((old_name, hits), (new_name, list(dict.fromkeys([destination, *hits])))):
        invalid = [
            p
            for p in paths
            if non_external_function_declarations(project.parsed(p), name)
            or any(o.role == ROLE_MACRO_NAME for o in occurrences(project.parsed(p), name))
            or (name == old_name and definitions(project.parsed(p), name))
        ]
        if invalid:
            raise RenameError(
                f"cannot bind {name}: it declares a definition, variable, type, static or macro",
                files=invalid,
            )
    plan = RenamePlan(kind=KIND_FUNCTION, old_name=old_name, new_name=new_name)
    roles = ORDINARY_ROLES | ({ROLE_COMMENT} if comments else set())
    for path in hits:
        _append_role_change(plan, project, path, old_name, new_name, roles)
    symbol = str(row.get("symbol") or "_" + new_name)
    plan.files.extend(
        _linker_reference_changes(
            cfg, {selected.module: {redecorated_symbol(symbol, old_name): symbol}}
        )
    )
    if not plan.files:
        raise RenameError(f"no function references to {old_name} were found", files=[])
    plan.notes.append(
        f"References bound to {selected.module}.0x{selected.va:08x}; identity unchanged"
    )
    plan.input_hashes = _rename_source_inputs(project, plan) | context_inputs
    check_rename_inputs(cfg, plan)
    return plan


def plan_rebound_references(
    cfg: ProjectConfig, selected: Selection, replacement: dict[str, str]
) -> RenamePlan:
    """Plan target-owned references while the selected old definition still exists."""
    from rebrew.metadata.functions import get_entry

    project = _Project(cfg)
    row = get_entry(project.metadata_dir, selected.va, selected.module)
    old_name = rename_source_name(str(row.get("name") or ""), str(row.get("symbol") or ""))
    new_name = replacement["name"]
    plan = RenamePlan(kind=KIND_FUNCTION, old_name=old_name, new_name=new_name)
    old_symbol = str(row.get("symbol") or "_" + old_name)
    linker_changes = (
        _linker_reference_changes(cfg, {selected.module: {old_symbol: replacement["symbol"]}})
        if old_name and old_symbol != replacement["symbol"]
        else []
    )
    if not old_name or old_name == new_name:
        plan.files.extend(linker_changes)
        plan.input_hashes = _rename_source_inputs(project, plan) | _rename_context_inputs(cfg)
        check_rename_inputs(cfg, plan)
        return plan
    previous = project.path_for_stored(str(row.get("file") or ""))
    if previous is None:
        raise RenameError("retargeting requires the previous source definition", files=[])
    old_defs = definitions(project.parsed(previous), old_name)
    if len(old_defs) != 1 or old_defs[0].static or old_defs[0].kind != "function":
        raise RenameError("retargeting requires one previous external function", files=[previous])
    module = preset_module_key(selected.module)
    hits = project.containing(old_name)
    others = {p for p in hits if p != previous and definitions(project.parsed(p), old_name)}
    references = _attributed_references(
        project,
        hits,
        {previous},
        others,
        set(),
        old_name=old_name,
        chosen_modules=frozenset({module}),
        other_modules=frozenset(
            preset_module_key(mod)
            for (mod, address), entry in project.function_rows().items()
            if (mod, address) != (selected.module, selected.va)
            and entry.get("file")
            and entry.get("name") == old_name
        ),
    )
    references.add(previous)
    for path in sorted(references):
        parsed = project.parsed(path)
        refs = function_reference_occurrences(parsed, old_name)
        if path == previous:
            from rebrew.c_syntax.parser import find_function_name_in_node

            bodies = [
                node
                for node in parsed.tree.root_node.named_children
                if node.type == "function_definition"
                and find_function_name_in_node(node.child_by_field_name("declarator"), parsed.data)
                == old_name
            ]
            refs = [
                o for o in refs if not any(n.start_byte <= o.start < n.end_byte for n in bodies)
            ]
        if not refs:
            continue
        mods = project.modules(path)
        if mods is not None and module not in mods:
            continue
        if mods is not None and mods != frozenset({module}):
            raise RenameError("retargeting would change references in another target", files=[path])
        if any(
            non_external_function_declarations(parsed, name)
            or any(o.role == ROLE_MACRO_NAME for o in occurrences(parsed, name))
            for name in (old_name, new_name)
        ):
            raise RenameError(
                "retargeting conflicts with a local declaration or macro", files=[path]
            )
        change = _file_change(
            project, path, [(o.start, o.end, o.line, o.column, o.role) for o in refs], new_name
        )
        if change is not None:
            plan.files.append(change)
    plan.files.extend(linker_changes)
    plan.input_hashes = _rename_source_inputs(project, plan) | _rename_context_inputs(cfg)
    check_rename_inputs(cfg, plan)
    return plan


def _target_inactive_spans(
    project: _Project, path: Path, targets: dict[str, ProjectConfig]
) -> dict[str, list[tuple[int, int]]]:
    from rebrew.metadata.functions import find_library_override

    override = find_library_override(path.parent, _root(project.cfg))
    common_flags = [override.cflags] if override and override.cflags else []
    flags = {module: list(common_flags) for module in targets}
    for binding in project.annotations(path):
        module = preset_module_key(binding.module)
        if module in flags and binding.cflags:
            flags[module].append(binding.cflags)
    raw = project.parsed(path).data
    return {
        module: inactive_spans(raw, *compile_condition(target, flags[module]))
        for module, target in targets.items()
    }


@dataclass(frozen=True, slots=True)
class _ConditionalFunctionScope:
    """The targets that can compile one of several same-file definitions."""

    targets: dict[str, ProjectConfig]
    owners: frozenset[str]

    def references(
        self, project: _Project, path: Path, refs: list[Occurrence], definition_file: Path
    ) -> list[Occurrence]:
        # An unbound alternative may still compile. Definition ownership and
        # headers therefore need all target projections, even with sparse rows.
        modules = project.modules(path) if path != definition_file else None
        if modules is not None and not modules <= self.targets.keys():
            raise RenameError(
                "cannot determine targets for conditional function references", files=[path]
            )
        targets = {
            module: target
            for module, target in self.targets.items()
            if modules is None or module in modules
        }
        spans = _target_inactive_spans(project, path, targets)
        selected = []
        for ref in refs:
            active = {
                module
                for module, inactive in spans.items()
                if not any(start <= ref.start < end for start, end in inactive)
            }
            if active & self.owners:
                if active - self.owners:
                    raise RenameError(
                        "ambiguous reference to conditional function definitions; "
                        f"cannot select an owner for line {ref.line}",
                        files=[path],
                    )
                selected.append(ref)
        return selected


def _conditional_function_scope(
    project: _Project, path: Path, selected: Selection, definition_lines: list[int]
) -> _ConditionalFunctionScope:
    from rebrew.config import load_config, target_module
    from rebrew.config.address_comments import address_comments_for_file
    from rebrew.metadata.anchors import parse_address_anchors

    cfg = project.cfg
    root = _root(cfg)
    names = getattr(cfg, "all_targets", [])
    configs = (
        [load_config(root, target=name) for name in names] if root is not None and names else [cfg]
    )
    targets = {preset_module_key(target_module(target)): target for target in configs}
    starts = [0]
    for line in project.parsed(path).data.split(b"\n")[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    spans = _target_inactive_spans(project, path, targets)
    visible = {
        module: [
            line
            for line in definition_lines
            if not any(start <= starts[line - 1] < end for start, end in inactive)
        ]
        for module, inactive in spans.items()
    }
    chosen = visible.get(preset_module_key(selected.module), [])
    if (
        len(targets) != len(configs)
        or len(chosen) != 1
        or any(len(lines) > 1 for lines in visible.values())
    ):
        raise RenameError(
            "cannot distinguish conditional function definitions by target", files=[path]
        )
    anchors = parse_address_anchors(
        project.parsed(path).text, syntax=address_comments_for_file(path)
    )
    if any(
        anchor.definition_line in definition_lines
        and visible.get(preset_module_key(anchor.module), []) != [anchor.definition_line]
        for anchor in anchors
    ):
        raise RenameError(
            "conditional function address anchors disagree with target definitions", files=[path]
        )
    return _ConditionalFunctionScope(
        targets, frozenset(module for module, lines in visible.items() if lines == chosen)
    )


def plan_symbol_rename(
    cfg: ProjectConfig,
    old_name: str,
    new_name: str,
    *,
    store: str,
    selected: Selection | None = None,
    definition_file: Path | None = None,
    all_modules: bool = False,
    comments: bool = False,
    require_ack: bool = True,
    allow_counterpart_name: bool = False,
    rename_file: bool = False,
    new_filename: str | None = None,
    dry_run: bool = False,
    reference_owners: dict[Path, Selection] | None = None,
    preserved_references: set[Path] | None = None,
    pending_owners: dict[Path, Selection] | None = None,
    guarded: bool = False,
    extra_data_rows: list[Selection] | None = None,
    scaffold_paths: list[Path] | None = None,
) -> RenamePlan:
    """Plan renaming the function or global *old_name* to *new_name*.

    *definition_file* is the selected row's source; without it the unique
    definition in the project is renamed. *require_ack* refuses rows of
    modules other than *selected*'s unless *all_modules* is set.
    """
    if not old_name:
        raise ValueError("cannot rename: the old name is empty (no name or symbol)")
    if not is_valid_new_name(new_name):
        raise ValueError(f"target name {new_name!r} is not a valid C identifier")
    if (reference_owners or preserved_references or pending_owners) and (
        store != KIND_FUNCTION or selected is None or definition_file is None or all_modules
    ):
        raise ValueError("reference ownership requires one selected function definition")
    context_inputs = (
        _rename_context_inputs(cfg, include_inventories=bool(pending_owners))
        if reference_owners or preserved_references or pending_owners or guarded
        else {}
    )
    if definition_file is not None and not dry_run and old_name != new_name:
        read_source_text(definition_file)  # a missing definition is reported as itself

    project = _Project(cfg, [definition_file] if definition_file is not None else [])
    kind = KIND_DATA if store == KIND_DATA else KIND_FUNCTION
    plan = RenamePlan(kind=kind, old_name=old_name, new_name=new_name)

    if old_name == new_name and store == KIND_FUNCTION and new_filename is None:
        for path in sorted(project.containing(new_name), key=str):
            if definitions(project.parsed(path), new_name):
                # project.texts already holds this file's text (read in
                # _Project.__init__); a second read_source_text re-read it.
                text, enc, _data = project.texts[path]
                plan.files.append(FileChange(path, text, text, enc, []))
        if plan.files:
            return plan

    candidates = project.containing(old_name)
    defs: dict[Path, Any] = {}
    cached_refs: dict[Path, Any] = {}
    if store == KIND_FUNCTION:
        hits = []
        for path in candidates:
            parsed = project.parsed(path)
            found_defs = definitions(parsed, old_name)
            found_refs = function_reference_occurrences(parsed, old_name)
            if found_defs or found_refs:
                hits.append(path)
                defs[path] = found_defs
                cached_refs[path] = found_refs
    else:
        hits = candidates
        defs = {p: definitions(project.parsed(p), old_name) for p in hits}
    external = {p for p, found in defs.items() if any(not d.static for d in found)}
    statics = {p for p, found in defs.items() if found and all(d.static for d in found)}
    if (
        reference_owners or preserved_references or pending_owners
    ) and definition_file not in external:
        raise RenameError(
            "reference ownership requires an external function definition",
            files=[definition_file] if definition_file else [],
        )

    if definition_file is not None and definition_file in statics:
        chosen: set[Path] = {definition_file}
        rename_set = {definition_file}
    else:
        if all_modules:
            chosen = set(external)
        elif definition_file is not None and definition_file in external:
            chosen = {definition_file}
        elif len(external) <= 1:
            chosen = set(external)
        else:
            raise RenameError(
                f"cannot rename {old_name}: {len(external)} files define it; select one "
                "definition by its row (MODULE.0xVA) or pass --all-modules to rename all; "
                "no files were changed",
                files=sorted(external),
            )
        rename_set = set(chosen) | (
            {definition_file} if definition_file is not None and definition_file in hits else set()
        )
        owner_files: dict[Path, Path] = {}
        # Built once, outside the per-reference loops.
        hit_set = set(hits)
        definition_files = external | statics
        preserved_owner_refs = {resolved_path(p) for p in reference_owners or {}}
        for reference in preserved_references or set():
            reference = resolved_path(reference)
            if reference not in hit_set or reference in definition_files:
                raise RenameError(
                    "preserved reference must select a reference file, not a definition",
                    files=[reference],
                )
            if reference in preserved_owner_refs:
                raise RenameError(
                    "reference cannot be both preserved and assigned an owner", files=[reference]
                )
            plan.preserved_references.add(reference)
        for reference, owner in (reference_owners or {}).items():
            from rebrew.metadata.functions import get_entry

            reference = resolved_path(reference)
            if reference in plan.reference_owners:
                raise ValueError(f"duplicate reference-owner selection: {reference}")
            if reference not in hit_set or reference in definition_files:
                raise RenameError(
                    "reference owner must select a reference file, not a definition",
                    files=[reference],
                )
            owner_row = get_entry(project.metadata_dir, owner.va, owner.module)
            owner_file = project.path_for_stored(str(owner_row.get("file") or ""))
            if (
                owner.store != KIND_FUNCTION
                or owner_file not in external
                or rename_source_name(
                    str(owner_row.get("name") or ""), str(owner_row.get("symbol") or "")
                )
                != old_name
            ):
                raise RenameError(
                    "reference owner is not a definition of the selected name", files=[reference]
                )
            assert owner_file is not None
            owner_files[reference] = owner_file
            plan.reference_owners[reference] = owner
        for reference, pending in (pending_owners or {}).items():
            reference = resolved_path(reference)
            if reference not in owner_files or owner_files[reference] not in chosen:
                raise RenameError(
                    "pending owner requires a selected reference owner", files=[reference]
                )
            if reference in plan.pending_owners or reference in plan.preserved_references:
                raise RenameError("duplicate or preserved pending owner", files=[reference])
            _validate_pending_owner(cfg, project, reference, owner_files[reference], pending)
            plan.pending_owners[reference] = pending
        rename_set |= _attributed_references(
            project,
            hits,
            chosen,
            external - chosen,
            statics | plan.preserved_references,
            owner_files,
            old_name,
            plan.pending_owners,
        )

    conditional = None
    if (
        store == KIND_FUNCTION
        and selected is not None
        and definition_file in chosen
        and not all_modules
    ):
        assert definition_file is not None
        definition_lines = [
            entry.line
            for entry in defs[definition_file]
            if entry.kind == "function" and not entry.definitely_inactive
        ]
        if len(definition_lines) > 1:
            if external - chosen or new_filename:
                raise RenameError(
                    "conditional function rename requires one defining file and preserves its path",
                    files=[definition_file],
                )
            from rebrew.metadata.source_provenance import load_source_provenance

            plan.conditional_function = True
            context_inputs = (
                context_inputs or _rename_context_inputs(cfg)
            ) | _conditional_library_inputs(cfg)
            if any(
                evidence.file == project.stored_file(definition_file)
                and evidence.symbol == old_name
                for evidence in load_source_provenance(project.metadata_dir)
            ):
                raise RenameError(
                    "conditional function rename requires separately reviewed assembly provenance",
                    files=[definition_file],
                )
            conditional = _conditional_function_scope(
                project, definition_file, selected, definition_lines
            )

    for path in sorted(rename_set, key=str):
        parsed = project.parsed(path)
        if store == KIND_FUNCTION:
            cached = cached_refs.get(path)
            refs = (
                list(cached)
                if cached is not None
                else function_reference_occurrences(parsed, old_name)
            )
            if comments:
                refs.extend(
                    occurrence
                    for occurrence in occurrences(parsed, old_name)
                    if occurrence.role == ROLE_COMMENT
                )
            if conditional is not None:
                assert definition_file is not None
                refs = conditional.references(project, path, refs, definition_file)
            spans = [(o.start, o.end, o.line, o.column, o.role) for o in refs]
        else:
            roles = ORDINARY_ROLES | ({ROLE_COMMENT} if comments else set())
            spans = [
                (o.start, o.end, o.line, o.column, o.role)
                for o in occurrences(parsed, old_name)
                if o.role in roles
            ]
        change = _file_change(project, path, spans, new_name)
        if change is not None:
            plan.files.append(change)

    _plan_symbol_rows(
        project,
        plan,
        chosen,
        rename_set,
        selected,
        store,
        owner_modules=conditional.owners if conditional is not None else None,
    )
    _check_acknowledged(plan, selected, all_modules=all_modules, require_ack=require_ack)
    if extra_data_rows and store != KIND_DATA:
        raise ValueError("additional data identities require a data rename")
    additional_rows = []
    # Selected (store, module, va) once: each extra data row used to scan
    # plan.rows linearly, and a rename can already carry hundreds of rows.
    selected_row_keys = {(r.store, r.module, r.va) for r in plan.rows}
    # Index data rows once by folded (module, va): each extra selection used
    # to rescan the whole data store (N+1 over potentially large metadata).
    data_by_key: dict[tuple[str, int], list[tuple[tuple[str, int], dict[str, Any]]]] | None = None
    if extra_data_rows:
        mod_key_cache: dict[str, str] = {}
        indexed: dict[tuple[str, int], list[tuple[tuple[str, int], dict[str, Any]]]] = {}
        for key, row in project.data_rows().items():
            mk = mod_key_cache.get(key[0])
            if mk is None:
                mk = mod_key_cache[key[0]] = preset_module_key(key[0])
            indexed.setdefault((mk, key[1]), []).append((key, row))
        data_by_key = indexed
    empty_matches: list[tuple[tuple[str, int], dict[str, Any]]] = []
    removed_prefixes: list[str] = []
    for selection in extra_data_rows or []:
        selection_key = preset_module_key(selection.module)
        matches = (
            data_by_key.get((selection_key, selection.va), empty_matches)
            if data_by_key is not None
            else empty_matches
        )
        if (
            selection.store != KIND_DATA
            or len(matches) != 1
            or matches[0][1].get("name") != old_name
        ):
            raise RenameError(
                f"data row {selection.module}.0x{selection.va:08x} does not uniquely name {old_name}",
                files=[],
            )
        key, row = matches[0]
        additional_rows.append((key, row))
        row_key = (KIND_DATA, *key)
        if row_key in selected_row_keys:
            raise RenameError(
                f"data row {selection.module}.0x{selection.va:08x} is already selected", files=[]
            )
        selected_row_keys.add(row_key)
        plan.rows.append(RowChange(KIND_DATA, *key, *_data_row_names(row, old_name, new_name)))
        removed_prefixes.append(f"left data row {key[0]}.0x{key[1]:08x} ")
    if removed_prefixes:
        prefix_tuple = tuple(removed_prefixes)
        plan.notes = [note for note in plan.notes if not note.startswith(prefix_tuple)]

    collision_modules: frozenset[str] | None = None
    if store == KIND_FUNCTION and chosen:
        visible: set[str] = set()
        for path in chosen:
            found = project.modules(path)
            if found is None:
                visible.clear()
                break
            visible |= found
        else:
            collision_modules = frozenset(visible)
    collisions = _ordinary_collisions(project, new_name, collision_modules)
    if collisions and not plan.files and store == KIND_FUNCTION:
        # Retry of a landed rename: the new name sits in the selected
        # identity's definition file and no old token remains. Without that
        # identity nothing ties ``new_name`` to ``old_name`` (a typo looks the
        # same), so refuse.
        new_defs = {
            p for p in project.containing(new_name) if definitions(project.parsed(p), new_name)
        }
        if definition_file is not None and definition_file in new_defs:
            if old_name == new_name:
                return plan
            landed = RenamePlan(kind=kind, old_name=old_name, new_name=new_name)
            for path in sorted(new_defs, key=str):
                # Same cached text as above; no second filesystem read.
                text, enc, _data = project.texts[path]
                landed.files.append(FileChange(path, text, text, enc, []))
            return landed
    if collisions and allow_counterpart_name and conditional is None:
        # One file carries each target's body behind its define, and shared
        # headers declare the name for every caller; --shared-definition
        # acknowledges that. Only a row of the selected definition's module can
        # still duplicate the symbol (_row_name_collisions enforces it).
        collisions = []
    if collisions:
        raise RenameError(
            f"cannot rename {old_name} to {new_name}: {new_name} is already used at "
            f"{_sites(collisions, _root(cfg))}; renaming would create a duplicate symbol; "
            "no files were changed",
            files=sorted({p for p, _line in collisions}),
        )
    renamed_modules = {row.module for row in plan.rows} | (
        {selected.module} if selected is not None else set()
    )
    taken = _row_name_collisions(
        project,
        new_name,
        renamed_modules or None,
        {(row.store, row.module, row.va) for row in plan.rows},
    )
    if taken:
        raise RenameError(
            f"cannot rename {old_name} to {new_name}: rows already use {new_name} "
            f"({', '.join(taken[:_COLLISION_SITE_LIMIT])}); renaming would create a "
            "duplicate symbol; no files were changed",
            files=[],
        )

    if (
        rename_file
        and store == KIND_FUNCTION
        and definition_file is not None
        and conditional is None
    ):
        _plan_file_move(project, plan, definition_file, old_name, new_name, new_filename)
    symbols: dict[str, dict[str, str]] = {}
    for row_change in plan.rows:
        if "name" not in row_change.new:
            continue
        old = str(
            row_change.old.get("symbol") or row_change.old.get("link_symbol") or "_" + old_name
        )
        new = str(
            row_change.new.get("symbol")
            or row_change.new.get("link_symbol")
            or redecorated_symbol(old, new_name)
        )
        symbols.setdefault(row_change.module, {})[old] = new
    ambiguous_symbols: set[tuple[str, str]] = set()
    if reference_owners or preserved_references or pending_owners:
        for other in external - chosen:
            for ann in project.annotations(other):
                native = ann.symbol or "_" + ann.name
                if rename_source_name(ann.name, ann.symbol) == old_name:
                    ambiguous_symbols.add((preset_module_key(ann.module), native))
    plan.files.extend(_linker_reference_changes(cfg, symbols, ambiguous_symbols))
    if scaffold_paths:
        if store != KIND_DATA or not guarded:
            raise ValueError("scaffold selection requires a guarded data rename")
        root = _root(cfg)
        paths = [resolved_path(p) for p in scaffold_paths]
        root_resolved = resolved_path(root) if root is not None else None
        if (
            root_resolved is None
            or len(paths) != len(set(paths))
            or any(not p.is_relative_to(root_resolved) or not p.is_file() for p in paths)
        ):
            raise ValueError("scaffolds must be distinct files inside the project")
        project_paths = {resolved_path(q) for q in project.paths}
        if any(p in project_paths for p in paths):
            raise ValueError("scaffold is already in the ordinary source scan")
        scaffolds = _Project(cfg, paths)
        for path in paths:
            parsed = scaffolds.parsed(path)
            scaffold_definitions = definitions(parsed, old_name)
            if not scaffold_definitions or any(
                definition.kind != "variable" for definition in scaffold_definitions
            ):
                raise RenameError(
                    f"scaffold {path} does not exclusively define data {old_name}", files=[path]
                )
            if any(
                o.role in ORDINARY_ROLES | {ROLE_MACRO_NAME} for o in occurrences(parsed, new_name)
            ):
                raise RenameError(f"scaffold {path} already uses {new_name}", files=[path])
            roles = ORDINARY_ROLES | ({ROLE_COMMENT} if comments else set())
            spans = [
                (o.start, o.end, o.line, o.column, o.role)
                for o in occurrences(parsed, old_name)
                if o.role in roles
            ]
            change = _file_change(scaffolds, path, spans, new_name)
            if change is not None:
                plan.files.append(change)
        plan.notes.append(
            "Selected scaffolds are comparison inputs, not storage ownership evidence."
        )
    if additional_rows:
        from rebrew.metadata.functions import stored_file_matches

        # Stored spellings once per change, not once per row.
        change_files = [(change, project.stored_file(change.path)) for change in plan.files]
        for (module, va), row in additional_rows:
            stored = str(row.get("file") or "")
            if not stored:
                continue
            backing_changes = [
                change for change, rel in change_files if stored_file_matches(stored, rel)
            ]
            if len(backing_changes) != 1:
                raise RenameError(
                    f"data row {module}.0x{va:08x} has a backing source not selected for rename",
                    files=[],
                )
            backing_definitions = definitions(
                ParsedSource.parse(backing_changes[0].old_text), old_name
            )
            if not backing_definitions or any(
                definition.kind != "variable" for definition in backing_definitions
            ):
                raise RenameError(
                    f"data row {module}.0x{va:08x} backing source does not define data {old_name}",
                    files=[backing_changes[0].path],
                )
    if reference_owners or preserved_references or pending_owners or guarded or conditional:
        if reference_owners:
            plan.notes.append(
                "Explicit reference ownership is a reviewed source claim, not native call proof; reverify every affected target."
            )
        if plan.preserved_references:
            plan.notes.append(
                "Preserved references remain unchanged; verify their linked providers after renaming."
            )
        if plan.pending_owners:
            plan.notes.append(
                "Pending owners are prospective, not native or provider proof; rebind and verify each pending identity before linking."
            )
        plan.input_hashes = _rename_source_inputs(project, plan) | context_inputs
        check_rename_inputs(cfg, plan)
    return plan


def _attributed_references(
    project: _Project,
    hits: list[Path],
    chosen: set[Path],
    others: set[Path],
    statics: set[Path],
    owners: dict[Path, Path] | None = None,
    old_name: str | None = None,
    pending: dict[Path, Selection] | None = None,
    *,
    chosen_modules: frozenset[str] | None = None,
    other_modules: frozenset[str] | None = None,
) -> set[Path]:
    """Reference files that belong to the chosen definitions.

    Raises :class:`RenameError` for a file that cannot be attributed: a header
    or row-less file while another definition exists, or a file whose modules
    link both the chosen and an independent definition.
    """

    def union(paths: set[Path]) -> frozenset[str] | None:
        """Modules building *paths*; None when one may be built into every module."""
        mods: set[str] = set()
        for path in paths:
            found = project.modules(path)
            if found is None:
                return None
            mods |= found
        return frozenset(mods)

    chosen_mods = (
        chosen_modules if chosen_modules is not None else union(chosen) if chosen else None
    )
    other_mods = (
        other_modules if other_modules is not None else union(others) if others else frozenset()
    )

    def meets(mods: frozenset[str], group: frozenset[str] | None) -> bool:
        return group is None or bool(mods & group)

    selected: set[Path] = set()
    ambiguous: list[Path] = []
    for path in hits:
        if path in chosen or path in others or path in statics:
            continue
        if not others and not other_mods:
            selected.add(path)
            continue
        mods = project.modules(path)
        if path in (owners or {}):
            owner = (owners or {})[path]
            owner_mods = frozenset(
                preset_module_key(a.module)
                for a in project.annotations(owner)
                if a.kind in {"FUNCTION", "STUB", "LIBRARY"}
                and rename_source_name(a.name, a.symbol) == old_name
            )
            pending_owner = (pending or {}).get(path)
            pending_mods = (
                frozenset([preset_module_key(pending_owner.module)])
                if pending_owner
                else frozenset()
            )
            if mods is not None and not mods <= owner_mods | pending_mods:
                raise RenameError("reference owner is unavailable in a caller target", files=[path])
            if owner in chosen:
                selected.add(path)
            continue
        if mods is None:
            ambiguous.append(path)
            continue
        ours, theirs = meets(mods, chosen_mods), meets(mods, other_mods)
        if ours and not theirs:
            selected.add(path)
        elif theirs and not ours:
            continue
        else:
            ambiguous.append(path)
    if ambiguous:
        raise RenameError(
            "cannot rename: ambiguous references to independent target symbols "
            "(a common header or a file built into targets that link different "
            "definitions); separate or annotate their ownership, or pass "
            "--all-modules to rename every definition; no files were changed",
            files=sorted(ambiguous),
        )
    return selected


def _validate_pending_owner(
    cfg: ProjectConfig, project: _Project, path: Path, owner: Path, pending: Selection
) -> None:
    from rebrew.catalog.loaders import cached_function_list
    from rebrew.config import load_config, target_module
    from rebrew.metadata.functions import get_entry

    module = preset_module_key(pending.module)
    mods = project.modules(path)
    owner_mods = {preset_module_key(a.module) for a in project.annotations(owner)}
    targets = [load_config(_root(cfg), target=name) for name in getattr(cfg, "all_targets", [])]
    matches = [t for t in targets if preset_module_key(target_module(t) or "") == module]
    row = get_entry(project.metadata_dir, pending.va, pending.module)
    history = row.get("binding_history", []) if row else []
    if (
        pending.store != KIND_FUNCTION
        or mods is None
        or module not in mods
        or module in owner_mods
        or len(matches) != 1
        or not row
        or row.get("file")
        or not history
        or history[-1].get("action") != "retire"
    ):
        raise RenameError(
            "pending owner must be a retired unbound identity in a caller target", files=[path]
        )
    target = matches[0]
    # Cached inventory list: uniqueness still needs a count, but avoid
    # re-parsing the JSON structure on every pending-owner validation.
    funcs = cached_function_list(target)
    if sum(1 for f in funcs if type(va := f.get("va")) is int and va == pending.va) != 1:
        raise RenameError("pending owner must be unique in the target inventory", files=[path])


def _conditional_library_inputs(cfg: ProjectConfig) -> dict[str, str]:
    """Pin nested compiler overrides used by conditional projections."""
    from rebrew.metadata.storage import project_metadata_stores

    directory = Path(getattr(cfg, "metadata_dir", None) or cfg.reversed_dir)
    return {
        str(resolved_path(store.path)): input_digest(store.path)
        for store in project_metadata_stores(directory, recursive=True)
        if store.path.name == "rebrew-libraries.toml"
    }


def _rename_context_inputs(
    cfg: ProjectConfig, *, include_inventories: bool = False
) -> dict[str, str]:
    from rebrew.config import inventory_path_for, load_config

    metadata = Path(getattr(cfg, "metadata_dir", None) or cfg.reversed_dir)
    paths = set(metadata_store_paths(metadata))
    root = _root(cfg)
    if root is not None and (root / "rebrew-project.toml").exists():
        paths.add(root / "rebrew-project.toml")
    if root is not None:
        paths.update((root / "layout").rglob("*.rsp", case_sensitive=False))
    targets = [load_config(root, target=name) for name in getattr(cfg, "all_targets", [])] or [cfg]
    for target in targets:
        binary = getattr(target, "target_binary", None)
        if binary is not None:
            paths.add(Path(binary))
        if include_inventories:
            paths.add(inventory_path_for(target.reversed_dir, target))
    return {str(resolved_path(p)): input_digest(p) for p in sorted(paths)}


def _rename_source_inputs(project: _Project, plan: RenamePlan) -> dict[str, str]:
    inputs = {
        str(resolved_path(p)): hashlib.sha256(
            raw if encoding in ("utf-8", "utf8", "ascii") else text.encode(encoding)
        ).hexdigest()
        for p, (text, encoding, raw) in project.texts.items()
    }
    inputs.update(
        {
            str(resolved_path(c.path)): hashlib.sha256(c.old_text.encode(c.encoding)).hexdigest()
            for c in plan.files
        }
    )
    # Discovery order is not stable across processes; the plan publishes these keys in order.
    return dict(sorted(inputs.items()))


def check_rename_inputs(cfg: ProjectConfig, plan: RenamePlan) -> None:
    """Reject changed source discovery, contents or target context before publication."""
    try:
        project = _Project(cfg, [c.path for c in plan.files])
        current = _rename_source_inputs(project, plan) | _rename_context_inputs(
            cfg, include_inventories=bool(plan.pending_owners)
        )
        if plan.conditional_function:
            current.update(_conditional_library_inputs(cfg))
        # FileChange.old_text belongs to the old plan; compare those paths to disk too.
        current.update({str(resolved_path(c.path)): sha256_file(c.path) for c in plan.files})
    except (OSError, ValueError, RenameError) as exc:
        raise RenameError(f"rename inputs changed; review a new preview ({exc})", files=[]) from exc
    if current != plan.input_hashes:
        raise RenameError("rename inputs changed; review a new preview", files=[])


def _plan_symbol_rows(
    project: _Project,
    plan: RenamePlan,
    chosen: set[Path],
    rename_set: set[Path],
    selected: Selection | None,
    store: str,
    *,
    owner_modules: frozenset[str] | None = None,
) -> None:
    """Function and data rows bound to the renamed symbol, plus left-alone notes."""

    old, new = plan.old_name, plan.new_name
    function_rows = project.function_rows()
    bound: set[tuple[str, int]] = set()
    for path in sorted(chosen, key=str):
        sole_old_def: bool | None = None
        for entry in project.annotations(path):
            if entry.kind not in FUNCTION_KINDS or (
                owner_modules is not None and preset_module_key(entry.module) not in owner_modules
            ):
                continue
            if entry.name != old and c_name_from_symbol(entry.symbol or "") != old:
                # A metadata rename can precede the C edit. The sole definition
                # in its owning file identifies the row without a comment hint.
                canonical_is_new = (
                    entry.name == new or c_name_from_symbol(entry.symbol or "") == new
                )
                if not canonical_is_new:
                    continue
                if sole_old_def is None:
                    from rebrew.c_syntax.parser import find_c_function_definitions

                    source_defs = definitions(project.parsed(path), old)
                    names = find_c_function_definitions(project.texts[path][0])
                    sole_old_def = bool(source_defs and len(names) == 1 and names[0][0] == old)
                if not sole_old_def:
                    continue
            bound.add((entry.module, entry.va))
            stored = function_rows.get((entry.module, entry.va), {})
            if not stored.get("file"):
                continue  # a row without a file has no source to rewrite
            symbol = str(stored.get("symbol") or entry.symbol or "")
            new_fields = {"name": new}
            old_fields = {"name": str(stored.get("name") or entry.name or "")}
            if symbol:
                new_fields["symbol"] = redecorated_symbol(symbol, new)
                old_fields["symbol"] = symbol
            plan.rows.append(RowChange("function", entry.module, entry.va, old_fields, new_fields))
    for (module, va), row in function_rows.items():
        if (module, va) in bound:
            continue
        if row.get("name") == old:
            plan.notes.append(
                f"left {module}.0x{va:08x} ({row.get('file') or 'no file'}): "
                "bound to another definition"
            )
            continue
        sym = row.get("symbol")
        if sym and c_name_from_symbol(sym if type(sym) is str else str(sym)) == old:
            plan.notes.append(
                f"left {module}.0x{va:08x} ({row.get('file') or 'no file'}): "
                "bound to another definition"
            )
    written = rename_set | {c.path for c in plan.files}
    for (module, va), row in sorted(project.data_rows().items()):
        if row.get("name") != old:
            continue
        row_path = project.path_for_stored(str(row.get("file") or ""))
        is_selected = selected is not None and (selected.store, selected.module, selected.va) == (
            KIND_DATA,
            module,
            va,
        )
        if is_selected or (
            row_path is not None
            and row_path in written
            and (owner_modules is None or preset_module_key(module) in owner_modules)
        ):
            plan.rows.append(RowChange("data", module, va, *_data_row_names(row, old, new)))
        else:
            plan.notes.append(
                f"left data row {module}.0x{va:08x} ({row.get('file') or 'no file'}): "
                "its file is not rewritten"
            )
    if (
        selected is not None
        and store == KIND_DATA
        and not any((r.module, r.va) == (selected.module, selected.va) for r in plan.rows)
    ):
        row = project.data_rows().get((selected.module, selected.va), {})
        plan.rows.append(
            RowChange("data", selected.module, selected.va, *_data_row_names(row, old, new))
        )


def _data_row_names(
    row: dict[str, Any], old: str, new: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Old and new name fields of a data row: ``name`` plus a ``link_symbol`` spelling *old*.

    ``link_symbol`` is the native symbol the linker emits for the definition
    being renamed, so it follows the C name with its decoration kept.
    """
    old_fields: dict[str, Any] = {"name": old}
    new_fields: dict[str, Any] = {"name": new}
    link = str(row.get("link_symbol") or "")
    if link and c_name_from_symbol(link) == old:
        old_fields["link_symbol"] = link
        new_fields["link_symbol"] = redecorated_symbol(link, new)
    return old_fields, new_fields


def is_decorated_symbol(name: str) -> bool:
    """An MSVC linker identifier rather than a C source identifier."""
    return _DECORATED_SYMBOL_RE.fullmatch(name) is not None and not is_valid_new_name(name)


def plan_header_row_rename(
    cfg: ProjectConfig, module: str, va: int, new_name: str
) -> RenamePlan | None:
    """Rename a metadata-only library identity; inventory comments are never state."""
    from rebrew.metadata.functions import load_metadata

    rows = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    stored = rows.get((module, va))
    if not stored or stored.get("kind") != "LIBRARY":
        return None
    if stored.get("file") and not is_folded_suffix(Path(str(stored["file"])), ".h"):
        return None
    if not (is_valid_new_name(new_name) or is_decorated_symbol(new_name)):
        raise ValueError(f"invalid C or linker identifier {new_name!r}")
    old_symbol = str(stored.get("symbol") or "")
    symbol = new_name if is_decorated_symbol(new_name) else redecorated_symbol(old_symbol, new_name)
    collisions = [
        f"{m}.0x{v:08x}"
        for (m, v), row in rows.items()
        if m == module and v != va and (row.get("name") == new_name or row.get("symbol") == symbol)
    ]
    if collisions:
        raise RenameError(
            f"cannot create duplicate symbol {new_name}: {', '.join(collisions)}", files=[]
        )
    plan = RenamePlan(kind=KIND_FUNCTION, old_name=str(stored.get("name") or ""), new_name=new_name)
    plan.rows.append(
        RowChange(
            "function",
            module,
            va,
            {"name": str(stored.get("name") or ""), "symbol": old_symbol},
            {"name": new_name, "symbol": symbol},
        )
    )
    return plan


def _check_acknowledged(
    plan: RenamePlan, selected: Selection | None, *, all_modules: bool, require_ack: bool
) -> None:

    if selected is None or all_modules or not require_ack:
        return
    mine = preset_module_key(selected.module)
    others = [r for r in plan.rows if preset_module_key(r.module) != mine]
    if others:
        listed = ", ".join(f"{r.module}.0x{r.va:08x}" for r in others)
        raise RenameError(
            f"cannot rename {plan.old_name} for {selected.module} alone: its definition is "
            f"shared with rows of other modules ({listed}); pass --all-modules to rename "
            "them with it, or bind those rows to their own definition first; no files "
            "were changed",
            files=sorted({c.path for c in plan.files}),
        )


def _plan_file_move(
    project: _Project,
    plan: RenamePlan,
    filepath: Path,
    old_name: str,
    new_name: str,
    new_filename: str | None,
) -> None:
    """Rename the definition's file when its stem is the old name (or on request)."""
    from rebrew.metadata.bindings import function_rows_for_file
    from rebrew.metadata.functions import identity_file, stored_file_matches

    cfg = project.cfg
    metadata_dir = project.metadata_dir
    try:
        multi = len(read_source_bindings(filepath, metadata_dir=metadata_dir)) > 1
    except Exception as exc:  # a preview must fail where the write would
        raise ValueError(f"cannot rename {filepath}: annotation parse failed: {exc}") from exc
    if multi and not new_filename:
        return
    if new_filename:
        if fold_ident(Path(new_filename).suffix) != fold_ident(filepath.suffix):
            new_filename += filepath.suffix
        if "/" in new_filename or "\\" in new_filename:
            candidate = resolved_path(Path(cfg.reversed_dir) / new_filename)
            try:
                candidate.relative_to(resolved_path(Path(cfg.reversed_dir)))
            except ValueError as exc:
                raise ValueError(f"new filename escapes reversed_dir: {new_filename!r}") from exc
            target = candidate
        else:
            target = filepath.with_name(new_filename)
    elif fold_ident(filepath.stem) == fold_ident(old_name):
        target = filepath.with_name(f"{new_name}{filepath.suffix}")
    else:
        return
    if target == filepath:
        return
    if target.exists():
        raise FileExistsError(
            f"Cannot rename {filepath.name} → {target.name}: target already exists "
            "(different VA). Use --file to pick a different filename."
        )
    plan.move = (filepath, target)
    project_root = getattr(cfg, "root", None) or metadata_dir
    new_file = identity_file(target, metadata_dir)

    function_rows = project.function_rows()
    by_key = {(r.store, r.module, r.va): r for r in plan.rows}
    for module, va, stored in function_rows_for_file(
        filepath, metadata_dir, function_rows, project_root=project_root
    ):
        row = by_key.get(("function", module, va))
        if row is None:
            row = RowChange("function", module, va, {}, {})
            plan.rows.append(row)
            by_key["function", module, va] = row
        row.old["file"] = str(stored["file"])
        row.new["file"] = (
            identity_file(target, project_root) if stored.get("kind") == "LIBRARY" else new_file
        )
    old_file = project.stored_file(filepath)
    for (module, va), data_row in project.data_rows().items():
        if not stored_file_matches(str(data_row.get("file") or ""), old_file):
            continue
        row = by_key.get(("data", module, va))
        if row is None:
            row = RowChange("data", module, va, {}, {})
            plan.rows.append(row)
        row.old["file"] = str(data_row.get("file"))
        row.new["file"] = new_file


# ---------------------------------------------------------------------------
# Types and members
# ---------------------------------------------------------------------------

_TYPE_KEYWORD_RE = re.compile(rb"\b(?:struct|union|enum|typedef)\b")


def _type_index(project: _Project) -> TypeIndex:
    """Records and typedefs of every project source that can define one."""
    index = TypeIndex()
    keyword = _TYPE_KEYWORD_RE
    for path in project.paths:
        if keyword.search(project.texts[path][2]):
            index.add_source(str(path), project.parsed(path))
    return index


@lru_cache(maxsize=256)
def _word_re(old: str) -> re.Pattern[str]:
    """Whole-word pattern for *old*; cached because a rename rewrites many rows."""
    return re.compile(r"(?<![\w$])" + re.escape(old) + r"(?![\w$])")


def _replace_word(text: str, old: str, new: str) -> str:
    return _word_re(old).sub(new, text)


def plan_type_rename(
    cfg: ProjectConfig, old_name: str, new_name: str, *, comments: bool = False
) -> RenamePlan:
    """Plan renaming the struct/union/enum tag or typedef *old_name*."""
    if not is_valid_new_name(new_name):
        raise ValueError(f"target name {new_name!r} is not a valid C identifier")
    project = _Project(cfg)
    index = _type_index(project)
    if old_name not in index.type_names:
        raise RenameError(
            f"cannot rename type {old_name}: no struct, union, enum or typedef has that name",
            files=[],
        )
    plan = RenamePlan(kind=KIND_TYPE, old_name=old_name, new_name=new_name)
    clashes = [
        (path, line)
        for path in project.containing(new_name)
        for line in [
            o.line
            for o in occurrences(project.parsed(path), new_name)
            if o.role in ORDINARY_ROLES | {ROLE_TAG, ROLE_MACRO_NAME}
        ]
    ]
    if new_name in index.type_names or clashes:
        raise RenameError(
            f"cannot rename type {old_name} to {new_name}: {new_name} is already used"
            + (f" at {_sites(clashes, _root(cfg))}" if clashes else " as a type")
            + "; no files were changed",
            files=sorted({p for p, _line in clashes}),
        )
    hits = project.containing(old_name)
    ordinary_decls = [
        (path, line) for path in hits for line in declares_ordinary(project.parsed(path), old_name)
    ]
    typedef = old_name in index.typedef_names
    if typedef and ordinary_decls:
        raise RenameError(
            f"cannot rename type {old_name}: the typedef name is also declared as a function, "
            f"variable or parameter at {_sites(ordinary_decls, _root(cfg))}; rename that "
            "first; no files were changed",
            files=sorted({p for p, _line in ordinary_decls}),
        )
    roles = {ROLE_TAG, ROLE_TYPENAME}
    if not ordinary_decls:
        roles |= {ROLE_IDENT, ROLE_MACRO, ROLE_CODE}
    else:
        plan.notes.append(
            f"left ordinary uses of {old_name}: a function or variable also has that name"
        )
    if comments:
        roles.add(ROLE_COMMENT)
    for path in hits:
        _append_role_change(plan, project, path, old_name, new_name, roles)

    word_re = name_regex(old_name)
    for (module, va), row in sorted(project.data_rows().items()):
        type_text = str(row.get("type") or "")
        if type_text and old_name in type_text and word_re.search(type_text.encode("utf-8")):
            plan.rows.append(
                RowChange(
                    "data",
                    module,
                    va,
                    {"type": type_text},
                    {"type": _replace_word(type_text, old_name, new_name)},
                )
            )
    for (module, va), row in sorted(project.function_rows().items()):
        local_vars = row.get("locals")
        if not isinstance(local_vars, dict) or not any(
            isinstance(v, dict) and isinstance(v.get("type"), str) and old_name in v["type"]
            for v in local_vars.values()
        ):
            continue
        # Probe on the stored rows first: a substring hit that is not a
        # whole word (``OfficeSlotX``) clones the whole locals tree only
        # to discard it.  Clone only a row a rename actually changes.
        if not any(
            isinstance(v, dict)
            and isinstance(v.get("type"), str)
            and _replace_word(v["type"], old_name, new_name) != v["type"]
            for v in local_vars.values()
        ):
            continue
        from rebrew.utils import clone_plain

        updated = clone_plain(local_vars)
        for value in updated.values():
            if isinstance(value, dict) and isinstance(value.get("type"), str):
                value["type"] = _replace_word(value["type"], old_name, new_name)
        plan.rows.append(
            RowChange("function", module, va, {"locals": dict(local_vars)}, {"locals": updated})
        )
    if index.keys_named(old_name):
        plan.notes.append(
            f"BinSync: rebrew sync push exports struct.{new_name}; a state dir keeps its "
            f"struct.{old_name} artifact until it is removed there"
        )
    return plan


def plan_field_rename(
    cfg: ProjectConfig, record: str, old_name: str, new_name: str, *, comments: bool = False
) -> RenamePlan:
    """Plan renaming member *old_name* of struct/union *record*."""
    if not is_valid_new_name(new_name):
        raise ValueError(f"target name {new_name!r} is not a valid C identifier")
    project = _Project(cfg)
    index = _type_index(project)
    targets = index.keys_named(record)
    if not targets:
        raise RenameError(
            f"cannot rename {record}.{old_name}: no struct or union {record}", files=[]
        )
    if not any(old_name in index.members[key] for key in targets):
        raise RenameError(
            f"cannot rename {record}.{old_name}: {record} has no member {old_name}", files=[]
        )
    if any(new_name in index.members[key] for key in targets):
        raise RenameError(
            f"cannot rename {record}.{old_name} to {new_name}: {record} already has a member "
            f"{new_name}",
            files=[],
        )
    macro_clash = [
        (path, o.line)
        for path in project.containing(new_name)
        for o in occurrences(project.parsed(path), new_name)
        if o.role == ROLE_MACRO_NAME
    ]
    if macro_clash:
        raise RenameError(
            f"cannot rename {record}.{old_name} to {new_name}: a macro named {new_name} is "
            f"defined at {_sites(macro_clash, _root(cfg))}",
            files=sorted({p for p, _l in macro_clash}),
        )
    unique = not any(
        old_name in members for key, members in index.members.items() if key not in targets
    )
    lookups: dict[str, str | None] = {}

    def lookup(name: str) -> str | None:
        """Record a file-scope name's declarations agree on, each resolved in its file."""
        if name not in lookups:
            keys = {
                index.resolve(token, str(path))
                for path in project.containing(name)
                for token in file_scope_type(project.parsed(path), str(path), name)
            }
            lookups[name] = next(iter(keys)) if len(keys) == 1 else None
        return lookups[name]

    plan = RenamePlan(kind=KIND_FIELD, old_name=f"{record}.{old_name}", new_name=new_name)
    unresolved: list[tuple[Path, int]] = []
    for path in project.containing(old_name):
        src = project.parsed(path)
        sites = member_sites(src, str(path), old_name, targets, index, lookup, unique=unique)
        unresolved += [(path, s.occurrence.line) for s in sites if s.verdict == "unresolved"]
        spans = [
            (o.start, o.end, o.line, o.column, o.role)
            for o in (s.occurrence for s in sites if s.verdict == "rename")
        ]
        if comments:
            spans += [
                (o.start, o.end, o.line, o.column, o.role)
                for o in occurrences(src, old_name)
                if o.role == ROLE_COMMENT
            ]
        change = _file_change(project, path, spans, new_name)
        if change is not None:
            plan.files.append(change)
    if unresolved:
        raise RenameError(
            f"cannot rename {record}.{old_name}: other records also have a member {old_name} "
            f"and these accesses could not be resolved to a type: "
            f"{_sites(unresolved, _root(cfg))}; add a cast or a typed local there; no files "
            "were changed",
            files=sorted({p for p, _l in unresolved}),
        )
    plan.notes.append(
        f"BinSync: rebrew sync push exports the renamed member of struct.{record} from the source"
    )
    return plan


# ---------------------------------------------------------------------------
# Apply
# ---------------------------------------------------------------------------


def _apply_coordinated_rename(cfg: ProjectConfig, plan: RenamePlan, metadata_dir: Path) -> int:
    """Publish a move and its owner rows in one exception-safe transaction."""
    from rebrew.c_syntax.type_metadata import load_types
    from rebrew.metadata.coordinated import (
        coordinated_inputs,
        coordinated_transaction,
        path_identity_digest,
    )
    from rebrew.metadata.data import set_data_fields_batch
    from rebrew.metadata.functions import identity_file, record_function_rows
    from rebrew.metadata.source_provenance import rename_source_provenance
    from rebrew.metadata.storage import managed_metadata_filenames, metadata_store

    supported_backends = (
        {"toml", "sqlite"} if plan.rows or plan.move else {"toml", "sqlite", "pgsql"}
    )
    if metadata_store(metadata_dir / "rebrew-functions.toml").name not in supported_backends:
        raise RenameError("coordinated rename requires one supported metadata backend", files=[])

    changes = {c.path.absolute(): c for c in plan.files}
    if len(changes) != len(plan.files):
        raise RenameError("rename contains duplicate source paths", files=[])
    move = tuple(path.absolute() for path in plan.move) if plan.move else None
    paths = set(changes)
    if move:
        paths.update(move)
        if move[0] == move[1] or move[1].exists() or move[1].is_symlink():
            raise RenameError("rename destination already exists or is unchanged", files=[move[1]])
        move_identity = identity_file(move[0], metadata_dir)
        if any(row["file"] == move_identity for row in load_types(metadata_dir)):
            raise RenameError(
                "type-bound source move requires reviewed type rehoming", files=[move[0]]
            )
    originals = {path: path.read_bytes() for path in paths if path.is_file()}
    for path, change in changes.items():
        if originals.get(path) != change.old_text.encode(change.encoding):
            raise RenameError("rename input changed; review a new preview", files=[path])
    if move and move[0] not in originals:
        raise RenameError("rename source does not exist", files=[move[0]])
    watched = sorted(
        Path(name)
        for name in plan.input_hashes
        if Path(name).absolute() not in paths
        and Path(name).name not in managed_metadata_filenames()
    )

    def _current_sources() -> set[Path]:
        return {resolved_path(p) for p in iter_sources_and_headers(cfg.reversed_dir, cfg)}

    def _current_response_files() -> set[Path]:
        return (
            {resolved_path(p) for p in (root / "layout").rglob("*.rsp", case_sensitive=False)}
            if root is not None
            else set()
        )

    discovered = _current_sources() if plan.input_hashes else set()
    root = _root(cfg)
    # One rglob snapshot instead of three walks; validate() and
    # validate_after() compare against it and re-scan only when it would be
    # stale, so a concurrent create/delete is still seen.
    response_files = _current_response_files() if plan.input_hashes else set()
    expected = coordinated_inputs(metadata_dir, sorted(paths), watched=watched)
    config_path = (
        metadata_store(metadata_dir / "rebrew-functions.toml").root / "rebrew-project.toml"
    )
    if any(
        expected.get(str(resolved_path(path))) != hashlib.sha256(raw).hexdigest()
        for path, raw in originals.items()
    ):
        raise RenameError("rename input changed; review a new preview", files=[])
    edits = {c.path: (c.old_text, c.new_text) for c in plan.files}
    if move and all(move[0] != p.absolute() for p in edits):
        text, _ = read_source_text(move[0])
        edits[move[0]] = (text, text)
    function_rows = [
        {
            "module": r.module,
            "va": r.va,
            "identity": {k: v for k, v in r.new.items() if k in ("name", "symbol", "file")},
            "fields": {k: v for k, v in r.new.items() if k not in ("name", "symbol", "file")},
        }
        for r in plan.rows
        if r.store == "function"
    ]
    data_rows = [
        {"module": r.module, "va": r.va, "fields": dict(r.new), "updated_by": "rename"}
        for r in plan.rows
        if r.store == "data"
    ]

    def validate() -> None:
        if metadata_store(metadata_dir / "rebrew-functions.toml").name not in supported_backends:
            raise ValueError("coordinated rename requires one supported metadata backend")
        if move and any(row["file"] == move_identity for row in load_types(metadata_dir)):
            raise ValueError("type-bound source move requires reviewed type rehoming")
        if plan.input_hashes:
            check_rename_inputs(cfg, plan)
            if _current_sources() != discovered:
                raise ValueError("rename source discovery changed; review a new preview")
            if root is not None and _current_response_files() != response_files:
                raise ValueError("rename linker response discovery changed; review a new preview")

    def validate_after() -> None:
        config_digest = sha256_file(config_path) if config_path.is_file() else None
        if config_digest != expected.get(str(config_path)) or path_identity_digest(
            config_path
        ) != expected.get("path-identity:" + str(config_path.absolute())):
            raise ValueError("rename project config changed during publication")
        if plan.conditional_function and _conditional_library_inputs(cfg) != {
            path: digest
            for path, digest in plan.input_hashes.items()
            if Path(path).name == "rebrew-libraries.toml"
        }:
            raise ValueError("rename compiler overrides changed during publication")
        for path in watched:
            if input_digest(path) != plan.input_hashes[str(path)] or path_identity_digest(
                path
            ) != expected.get("path-identity:" + str(path.absolute())):
                raise ValueError(f"rename input changed during publication: {path}")
        if plan.input_hashes:
            after = set(discovered)
            if move:
                move_src = resolved_path(move[0])
                if move_src in after:
                    after.remove(move_src)
                    after.add(resolved_path(move[1]))
            if _current_sources() != after:
                raise ValueError("rename source discovery changed during publication")
            if root is not None and _current_response_files() != response_files:
                raise ValueError("rename linker response discovery changed during publication")

    try:
        with coordinated_transaction(
            metadata_dir,
            sorted(paths),
            expected_inputs=expected,
            watched=watched,
            validate=validate,
            validate_after=validate_after,
            allow_unconfigured=True,
            extra_suffixes=frozenset({".rsp"}),
        ) as staged:
            for path, change in changes.items():
                destination = move[1] if move and path == move[0] else path
                staged.publish(
                    destination,
                    change.new_text.encode(change.encoding),
                    mode=staged[path].stat().st_mode & 0o777,
                )
            if move and move[0] not in changes:
                staged.publish(
                    move[1], originals[move[0]], mode=staged[move[0]].stat().st_mode & 0o777
                )
            validate_after()
            rename_source_provenance(
                metadata_dir,
                edits,
                symbol_rename=(plan.old_name, plan.new_name)
                if plan.kind == KIND_FUNCTION
                else None,
                move=plan.move,
            )
            if function_rows:
                record_function_rows(
                    metadata_dir, function_rows, overwrite_name=True, updated_by="rename"
                )
            if data_rows:
                set_data_fields_batch(metadata_dir, data_rows)
    except (OSError, ValueError) as exc:
        raise RenameError(f"rename transaction failed: {exc}", files=[]) from exc
    return len(changes)


def apply_rename_plan(cfg: ProjectConfig, plan: RenamePlan) -> int:
    """Apply a rename and return the number of source files rewritten.

    Guarded edits, moves and owner-row changes use coordinated exception rollback. Concurrent
    replacements may require manual reconciliation; crash recovery is not implied.

    Re-applying the plan that already landed (a retry whose reply was lost)
    is a no-op: every file already carries its new text, so no edit moves
    and the rename reports zero files instead of failing to find *old_name*.
    """
    if plan.files and (plan.move is None or (not plan.move[0].exists() and plan.move[1].exists())):
        source = plan.move[0] if plan.move else plan.files[0].path
        # newline="" keeps a CRLF file's CRs, as read_source_text planned them;
        # a universal-newline read never equals new_text for such a file.
        disk = source.read_text(encoding=plan.files[0].encoding, newline="")
        if disk == plan.files[0].new_text and all(
            change.path.read_text(encoding=change.encoding, newline="") == change.new_text
            for change in plan.files
            if change.path != source
        ):
            return 0
    if plan.input_hashes:
        check_rename_inputs(cfg, plan)
    from rebrew.metadata.source_provenance import (
        SOURCE_PROVENANCE_FILENAME,
        rename_source_provenance,
    )

    metadata_dir = getattr(cfg, "metadata_dir", None) or cfg.reversed_dir
    provenance_edits = {c.path: (c.old_text, c.new_text) for c in plan.files}
    if plan.move and plan.move[0] not in provenance_edits:
        text, _ = read_source_text(plan.move[0])
        provenance_edits[plan.move[0]] = (text, text)
    symbol_rename = (plan.old_name, plan.new_name) if plan.kind == KIND_FUNCTION else None
    try:
        rename_source_provenance(
            metadata_dir,
            provenance_edits,
            symbol_rename=symbol_rename,
            move=plan.move,
            dry_run=True,
        )
    except (OSError, ValueError) as exc:
        raise RenameError(f"source provenance prevents rename: {exc}", files=[]) from exc

    if plan.rows or plan.move or (plan.input_hashes and plan.files):
        return _apply_coordinated_rename(cfg, plan, Path(metadata_dir))

    # Source-only renames (no owner rows / move / digest gate) still share
    # the project lock with skeleton/inline/split: without it a concurrent
    # writer can land between the plan's unlocked read and these publishes,
    # and the later atomic rename silently drops that edit.
    from rebrew.metadata.locking import file_transaction

    lock_root = getattr(cfg, "root", None)
    if lock_root is None:
        lock_root = metadata_dir
    written: list[FileChange] = []
    current: Path | None = None
    try:
        with file_transaction(Path(lock_root).resolve(), "rebrew-project.toml"):
            for change in plan.files:
                current = change.path
                try:
                    on_disk, _enc = read_source_text(change.path)
                except OSError as exc:
                    raise RenameError(
                        f"rename input unreadable: {change.path} ({exc})",
                        files=[change.path],
                    ) from exc
                if on_disk != change.old_text:
                    raise RenameError(
                        "rename input changed; review a new preview",
                        files=[change.path],
                    )
                atomic_write_text(change.path, change.new_text, encoding=change.encoding)
                written.append(change)
            current = Path(metadata_dir) / SOURCE_PROVENANCE_FILENAME
            rename_source_provenance(
                metadata_dir,
                provenance_edits,
                symbol_rename=symbol_rename,
            )
    except (RenameError, OSError, ValueError) as exc:
        for change in reversed(written):
            try:
                atomic_write_text(change.path, change.old_text, encoding=change.encoding)
            except OSError, UnicodeEncodeError:
                logger.exception("could not restore %s after a failed rename", change.path)
        if isinstance(exc, RenameError):
            raise
        raise RenameError(
            f"rename of {plan.old_name} to {plan.new_name} failed at {current} ({exc}); "
            "the sources already written were restored and no metadata was changed",
            files=[current] if current is not None else [],
        ) from exc

    return len(written)


def rename_function_everywhere(
    cfg: ProjectConfig,
    filepath: Path,
    old_name: str,
    old_sym: str,
    target_func: str,
    rename_file: bool = True,
    new_filename: str | None = None,
    dry_run: bool = False,
) -> int:
    """Rename the function defined in *filepath* everywhere; returns files changed.

    Library entry point (BinSync import): every row bound to the definition
    follows it, in every module, without acknowledgement. A dry run returns
    the count it would change and writes nothing.
    """
    actual_old_name = rename_source_name(old_name, old_sym)
    if not actual_old_name:
        raise ValueError(
            f"cannot rename {filepath}: old name is empty (missing function row or symbol)"
        )
    plan = plan_symbol_rename(
        cfg,
        actual_old_name,
        target_func,
        store=KIND_FUNCTION,
        definition_file=filepath,
        require_ack=False,
        rename_file=rename_file,
        new_filename=new_filename,
        dry_run=dry_run,
    )
    if dry_run:
        return len(plan.files)
    return apply_rename_plan(cfg, plan)
