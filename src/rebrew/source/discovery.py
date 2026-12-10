"""Source-tree discovery for reversed C/C++ sources.

Single home for locating the source files that make up a target: configured
extensions (:func:`source_exts`), glob patterns (:func:`source_glob`),
recursive enumeration incl. shared sources (:func:`iter_sources`), library
headers (:func:`iter_library_headers`).  Pure pathlib/config logic — no CLI or output
concerns, so library modules such as catalog and matcher can depend on it
without pulling in the presentation layer.
"""

from __future__ import annotations

import logging
lazy import os
lazy import unicodedata
lazy from collections.abc import Callable, Sequence
lazy from pathlib import Path
lazy from typing import cast

lazy from rebrew.config import ProjectConfig
lazy from rebrew.utils import is_library_header_name, path_is_relative_to, resolved_path

logger = logging.getLogger(__name__)


def fold_suffix(suffix: str) -> str:
    """``suffix`` for case-insensitive extension matching: NFC, then lower.

    A filename on a decomposing volume (macOS) carries its extension NFD
    while the configured ``source_ext`` in TOML is NFC, so a plain
    ``lower()`` comparison misses a file that exists -- the same spelling
    the rest of the tree folds with :func:`rebrew.utils.fold_ident`, minus
    casefold, whose sharp-s expansion an extension never needs. ASCII is
    already NFC, so the normalize pass is a no-op for ``.c``/``.h``.
    """
    return suffix.lower() if suffix.isascii() else unicodedata.normalize("NFC", suffix).lower()


def source_exts(cfg: ProjectConfig | None) -> list[str]:
    """Return the configured source extensions as a list, e.g. ``[".c", ".cpp"]``.

    ``cfg.source_ext`` may hold a single extension or a comma-separated
    list (``".c,.cpp"``); falls back to ``[".c"]`` when ``cfg`` is ``None`` or
    the value is empty.
    """
    raw = getattr(cfg, "source_ext", None) if cfg is not None else None
    if not raw:
        return [".c"]
    return [ext for ext in (part.strip() for part in raw.split(",")) if ext]


def source_glob(cfg: ProjectConfig | None) -> str:
    """Return glob pattern for source files based on the configured extension.

    Uses ``cfg.source_ext`` (e.g. ``".c"``, ``".cpp"``, ``".c,.cpp"``) to
    build a pattern like ``"*.c"``, ``"*.cpp"`` or ``"*.{c,cpp}"``.  Falls
    back to ``"*.c"`` if ``cfg`` is ``None`` or ``source_ext`` is empty.  The brace form is a
    display/validation convenience — :func:`iter_sources` expands multi-
    extension configs by filtering suffixes rather than relying on brace
    support in ``pathlib``.
    """
    exts = source_exts(cfg)
    if not exts:
        return "*.c"
    if len(exts) == 1:
        return f"*{exts[0]}"
    return f"*.{{{','.join(e.lstrip('.') for e in exts)}}}"


#: Directories the source walk must not descend into (see :func:`_files_matching`).
#: Matched case-insensitively: on a case-insensitive filesystem (Windows,
#: default macOS) ``BUILD``/``Build`` are the same excluded dir as ``build``.
EXCLUDE_DIRS = {
    ".git",
    ".hg",
    "__pycache__",
    ".venv",
    "venv",
    "build",
    "dist",
    ".tox",
    "node_modules",
}

_EXCLUDE_DIRS_FOLDED = frozenset(name.casefold() for name in EXCLUDE_DIRS)


def dir_is_excluded(name: str) -> bool:
    """Whether a directory *name* is in :data:`EXCLUDE_DIRS`, case-insensitively.

    One spelling for the walk and every consumer that re-derives the same
    exclusion from a ``Path.parts`` slice (the security-scan handler), so the
    two cannot drift on a case-insensitive filesystem.
    """
    return name.casefold() in _EXCLUDE_DIRS_FOLDED


def _str_basename(path_str: str) -> str:
    """Return the final path component of *path_str* without building a ``Path``."""
    sep = os.sep
    idx = path_str.rfind(sep)
    altsep = os.altsep
    if altsep:
        alt_idx = path_str.rfind(altsep)
        idx = max(idx, alt_idx)
    return path_str[idx + 1 :] if idx >= 0 else path_str


def _str_folded_suffix(path_str: str) -> str:
    """Return ``fold_suffix(Path(path_str).suffix)`` without constructing a ``Path``."""
    name = _str_basename(path_str)
    dot = name.rfind(".")
    if dot <= 0 or dot == len(name) - 1:
        return ""
    if name[0] == "." and not name[:dot].strip("."):
        return ""
    suffix = name[dot:]
    return suffix.lower() if suffix.isascii() else unicodedata.normalize("NFC", suffix).lower()


def _sort_posix_strs(paths: list[str]) -> list[str]:
    """Sort POSIX path strings in ``Path.parts`` order."""
    paths.sort(key=_component_order)
    return paths


def _sort_posix_paths(paths: list[str]) -> list[Path]:
    """Sort POSIX path strings in ``Path.parts`` order and wrap as ``Path``."""
    return [Path(s) for s in _sort_posix_strs(paths)]


def _scan_file_strs(directory: Path | str) -> list[str]:
    """Raw unsorted non-symlink file path strings under *directory*."""
    files: list[str] = []
    stack: list[str] = [os.fspath(Path(directory))]
    excluded = _EXCLUDE_DIRS_FOLDED
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name.casefold() not in excluded:
                                stack.append(entry.path)
                            continue
                        if entry.is_symlink():
                            # Symlinked files are out of scope; a symlinked
                            # directory is not entered but is named so consumers, which
                            # read the result as complete, do not mistake a
                            # linked module for an absent one.
                            if entry.is_dir():
                                logger.warning("skipping symlinked source directory %s", entry.path)
                            continue
                    except OSError as exc:
                        logger.warning(
                            "skipping unreadable source directory %s: %s",
                            exc.filename or entry.path,
                            exc,
                        )
                        continue
                    files.append(entry.path)
        except OSError as exc:
            logger.warning("skipping unreadable source directory %s: %s", exc.filename, exc)
    return files


def sort_path_strs(paths: list[str]) -> list[str]:
    """*paths* sorted in place in ``Path`` order (``a/b`` before ``a-b.c``); returns *paths*.

    Generated source lists are link order, so every caller sorts this way.
    """
    if os.name == "posix":
        return _sort_posix_strs(paths)
    paths[:] = [os.fspath(p) for p in sorted(Path(s) for s in paths)]
    return paths


def _component_order(path: str) -> str:
    """POSIX sort key for *path* in ``Path.parts`` order, without building a ``Path``.

    ``Path.parts`` re-parses the path on each access in CPython 3.15 (~3.7x the
    sort step on a 10k-file tree). Mapping "/" to NUL (below any filename byte;
    ``os.scandir`` names never contain NUL) makes string order match
    tuple-of-parts order ("a/b" before "a-b.c").
    """
    return path.replace("/", "\x00")


def scan_file_strs(directory: Path | str) -> list[str]:
    """Every non-symlink file path string under *directory*, sorted in ``Path`` order."""
    return sort_path_strs(_scan_file_strs(directory))


def scan_files(directory: Path | str) -> list[Path]:
    """Every non-symlink file under *directory*, sorted, skipping :data:`EXCLUDE_DIRS`.

    The one traversal behind :func:`files_with_ext` and
    :func:`_library_headers_under`.  Call it directly when a single command
    needs both halves of the same tree, then hand the result to the
    ``scanned=`` keyword of :func:`iter_sources` /
    :func:`iter_library_headers`: two filters over one walk instead of two
    walks.

    A directory the walk cannot enter is logged and skipped rather than
    silently dropped: every consumer (``verify``, ``test``, ``rename``,
    orphan pruning) treats the result as the complete inventory, so a
    permission-denied or stale-mount subtree would otherwise look like an
    absent one.

    ``os.scandir`` rather than ``os.walk`` + ``Path.is_symlink()``: the walk
    runs on every source-touching command and a project's tree holds one
    ``lstat`` per file under that shape, all re-reading directory entries the
    kernel had just returned.  A ``DirEntry`` already carries the symlink
    flag from the same ``getdents`` batch, so the per-file syscall is gone
    and one directory costs one read instead of one per entry.
    """
    files = _scan_file_strs(directory)
    if os.name == "posix":
        return _sort_posix_paths(files)
    return sorted(Path(s) for s in files)


def _files_matching(
    directory: Path | str,
    predicate: Callable[[Path], bool],
    *,
    scanned: Sequence[Path] | None = None,
) -> list[Path]:
    """Sorted non-symlink files under *directory* matching *predicate*, skipping :data:`EXCLUDE_DIRS`.

    *scanned* is a :func:`scan_files` result for the same *directory*; pass
    it to filter an existing traversal instead of repeating it.
    """
    files = list(scanned) if scanned is not None else scan_files(directory)
    return [p for p in files if predicate(p)]


def _library_headers_under(
    directory: Path | str, *, scanned: Sequence[Path] | None = None
) -> list[Path]:
    """``library_*.h`` files under *directory*, skipping :data:`EXCLUDE_DIRS`.

    The exclusion set matches :func:`files_with_ext` — without it the header
    scan descended into ``build/``, ``.venv/``, and a copied dependency tree,
    counting their headers as the project's own library headers.
    """
    if scanned is not None:
        return [p for p in scanned if is_library_header_name(_str_basename(os.fspath(p)))]
    matched = [s for s in _scan_file_strs(directory) if is_library_header_name(_str_basename(s))]
    if os.name == "posix":
        return _sort_posix_paths(matched)
    return sorted(Path(s) for s in matched)


def _resolve_dir_and_cfg(
    directory: Path | str | ProjectConfig,
    cfg: ProjectConfig | None,
) -> tuple[Path, ProjectConfig | None]:
    if isinstance(directory, ProjectConfig) or hasattr(directory, "reversed_dir"):
        if cfg is None:
            cfg = cast("ProjectConfig", directory)
        target_dir = getattr(directory, "reversed_dir", "")
    else:
        target_dir = directory
    return Path(target_dir), cfg


def source_roots(cfg: ProjectConfig | None) -> tuple[Path, ...]:
    """The trees a metadata ``file`` may name, in resolution order.

    A shared-tree source is recorded relative to ``reversed_dir`` with a
    ``../`` prefix (see :func:`rebrew.utils.rel_display_path`), so
    ``reversed_dir`` alone is not the containment boundary.  ``shared_dir``
    is included when configured, and the project ``root`` is the outermost
    bound.
    """
    if cfg is None:
        return ()
    roots: list[Path] = [
        Path(value)
        for value in (getattr(cfg, "reversed_dir", None), getattr(cfg, "shared_dir", None))
        if value
    ]
    root = getattr(cfg, "root", None)
    if root:
        roots.append(Path(root))
    return tuple(roots)


def contained_path(roots: Path | str | Sequence[Path | str], relative: str | Path) -> Path | None:
    """Resolve metadata-relative *relative* under *roots*, or ``None`` if it escapes.

    An annotation's ``file`` field is a path, not a label: it arrives from
    ``rebrew-functions.toml`` (or BinSync state) and is joined onto
    ``reversed_dir`` by several commands.  A value that is absolute, or that
    climbs out with ``..`` past every source root, would read or write a path
    of the tree author's choosing with the analyst's privileges, so every
    join goes through here.

    *roots* accepts one root or a sequence of them, tried in order: the value
    is joined onto the first (the display base, normally ``reversed_dir``) and
    accepted when the result lands inside any of them.  Returns the resolved
    path, or ``None`` when *relative* is empty, absolute, resolves outside
    every root, or *roots* names no root at all.
    """
    candidate = Path(relative)
    if not candidate.parts or candidate.is_absolute():
        return None
    base = (Path(roots),) if isinstance(roots, (str, Path)) else tuple(Path(r) for r in roots)
    if not base:
        return None
    try:
        resolved = resolved_path(resolved_path(base[0]) / candidate)
        return next(
            (resolved for root in base if path_is_relative_to(resolved, resolved_path(root))),
            None,
        )
    except OSError, ValueError:
        return None


def _should_include_shared(
    dir_path: Path, cfg: ProjectConfig | None, *, shared_scanned: Sequence[str | Path] | None = None
) -> Path | None:
    if cfg is None:
        return None
    shared = getattr(cfg, "shared_dir", None)
    reversed_dir = getattr(cfg, "reversed_dir", None)
    if shared is None or reversed_dir is None:
        return None
    # Resolve each path once: this runs on every iter_sources/headers scan,
    # and resolve() is an lstat walk per component. ``resolved_path`` memoizes
    # on lstat identity, so repeated scans of one cfg pay one lstat per path.
    here = resolved_path(dir_path)
    if here != resolved_path(Path(reversed_dir)):
        return None
    shared_path = Path(shared)
    if shared_scanned is None and not shared_path.is_dir():
        return None
    return shared_path if resolved_path(shared_path) != here else None


def _merge_sorted_paths(first: list[Path], second: list[Path]) -> list[Path]:
    """Deduplicate and sort two path lists without ``Path.__lt__`` overhead on POSIX."""
    if not second:
        return first
    if not first:
        return second
    if os.name == "posix":
        by_str: dict[str, Path] = {os.fspath(p): p for p in first}
        for p in second:
            key = os.fspath(p)
            if key not in by_str:
                by_str[key] = p
        return [by_str[k] for k in sorted(by_str, key=_component_order)]
    return sorted(set(first) | set(second))


def iter_library_headers(
    directory: Path | str | ProjectConfig,
    cfg: ProjectConfig | None = None,
    *,
    scanned: Sequence[Path] | None = None,
    shared_scanned: Sequence[Path] | None = None,
) -> list[Path]:
    """Return all library_*.h files under *directory*, recursively.

    *directory* may be a :class:`pathlib.Path`, string path, or a
    :class:`ProjectConfig` instance (which defaults *directory* to
    ``cfg.reversed_dir``).

    With *cfg*, the project's shared root (``cfg.shared_dir``) joins the scan
    when *directory* IS the target's ``reversed_dir`` — the same rule
    :func:`iter_sources` applies to sources, and what
    :func:`rebrew.catalog.scan_reversed_dir` already did for headers.  Without
    it, shared ``library_*.h`` headers are invisible to coverage (`status`,
    `todo`), `library crt-match`, the call graph, and ``rebrew export context``.

    *scanned* is a :func:`scan_files` result for the same directory.
    """
    dir_path, cfg = _resolve_dir_and_cfg(directory, cfg)
    files = _library_headers_under(dir_path, scanned=scanned)
    shared = _should_include_shared(dir_path, cfg, shared_scanned=shared_scanned)
    if shared is not None:
        files = _merge_sorted_paths(files, _library_headers_under(shared, scanned=shared_scanned))
    return files


def files_with_ext(
    directory: Path | str, wanted: set[str], *, scanned: Sequence[Path] | None = None
) -> list[Path]:
    """Sorted files under *directory* whose folded suffix is in *wanted*.

    Shared by the target's own scan and the shared-sources scan so both halves
    apply the same extension set and the same exclusion rules. Both sides go
    through :func:`fold_suffix`, so an NFD filename suffix matches an NFC
    configured extension (and vice versa) instead of vanishing from the
    inventory.

    *scanned* is a :func:`scan_files` result for the same directory.
    """
    folded = {fold_suffix(ext) for ext in wanted}
    if len(folded) == 1:
        (ext,) = folded
        if ext.isascii() and len(ext) >= 2 and ext[0] == ".":
            ext_upper = ext.upper()
            ext_len = len(ext)
            sep = os.sep
            altsep = os.altsep or sep

            exts = (ext, ext_upper)
            bad_prev = (sep, altsep, ".")
            single_char_ext = ext_len == 2

            def _match_single(s: str) -> bool:
                if s.endswith(exts):
                    if len(s) > ext_len and s[-(ext_len + 1)] not in bad_prev:
                        return True
                    return _str_folded_suffix(s) == ext
                if single_char_ext and s.isascii():
                    return False
                return _str_folded_suffix(s) == ext

            if scanned is not None:
                os_fspath = os.fspath
                if single_char_ext:
                    return [
                        p
                        for p in scanned
                        if (
                            ((len(s) > 2 and s[-3] not in bad_prev) or _str_folded_suffix(s) == ext)
                            if (s := os_fspath(p)).endswith(exts)
                            else (not s.isascii() and _str_folded_suffix(s) == ext)
                        )
                    ]
                return [p for p in scanned if _match_single(os_fspath(p))]
            matched = [s for s in _scan_file_strs(directory) if _match_single(s)]
            if os.name == "posix":
                return _sort_posix_paths(matched)
            return sorted(Path(s) for s in matched)

    if scanned is not None:
        return [p for p in scanned if _str_folded_suffix(os.fspath(p)) in folded]
    matched = [s for s in _scan_file_strs(directory) if _str_folded_suffix(s) in folded]
    if os.name == "posix":
        return _sort_posix_paths(matched)
    return sorted(Path(s) for s in matched)


def _merge_sorted_strs(first: list[str], second: list[str]) -> list[str]:
    """Deduplicate and sort two path-string lists in ``Path`` order."""
    if not second:
        return first
    if not first:
        return second
    merged = list(dict.fromkeys((*first, *second)))
    if os.name == "posix":
        return _sort_posix_strs(merged)
    return [os.fspath(p) for p in sorted(Path(s) for s in merged)]


def _library_header_strs_under(
    directory: Path | str, *, scanned: Sequence[str | Path] | None = None
) -> list[str]:
    """String-path equivalent of :func:`_library_headers_under`."""
    if scanned is not None:
        if not scanned:
            return []
        if type(scanned[0]) is str:
            str_scanned = cast("Sequence[str]", scanned)
            return [s for s in str_scanned if is_library_header_name(_str_basename(s))]
        os_fspath = os.fspath
        return [s for p in scanned if is_library_header_name(_str_basename(s := os_fspath(p)))]
    matched = [s for s in _scan_file_strs(directory) if is_library_header_name(_str_basename(s))]
    if os.name == "posix":
        return _sort_posix_strs(matched)
    return [os.fspath(p) for p in sorted(Path(s) for s in matched)]


def iter_library_header_strs(
    directory: Path | str | ProjectConfig,
    cfg: ProjectConfig | None = None,
    *,
    scanned: Sequence[str | Path] | None = None,
    shared_scanned: Sequence[str | Path] | None = None,
) -> list[str]:
    """String-path equivalent of :func:`iter_library_headers`, avoiding ``Path`` churn."""
    dir_path, cfg = _resolve_dir_and_cfg(directory, cfg)
    files = _library_header_strs_under(dir_path, scanned=scanned)
    shared = _should_include_shared(dir_path, cfg, shared_scanned=shared_scanned)
    if shared is not None:
        files = _merge_sorted_strs(
            files, _library_header_strs_under(shared, scanned=shared_scanned)
        )
    return files


def files_with_ext_strs(
    directory: Path | str, wanted: set[str], *, scanned: Sequence[str | Path] | None = None
) -> list[str]:
    """String-path equivalent of :func:`files_with_ext`, avoiding ``Path`` churn."""
    folded = {fold_suffix(ext) for ext in wanted}
    if len(folded) == 1:
        (ext,) = folded
        if ext.isascii() and len(ext) >= 2 and ext[0] == ".":
            ext_upper = ext.upper()
            ext_len = len(ext)
            sep = os.sep
            altsep = os.altsep or sep

            exts = (ext, ext_upper)
            bad_prev = (sep, altsep, ".")
            single_char_ext = ext_len == 2

            def _match_single(s: str) -> bool:
                if s.endswith(exts):
                    if len(s) > ext_len and s[-(ext_len + 1)] not in bad_prev:
                        return True
                    return _str_folded_suffix(s) == ext
                if single_char_ext and s.isascii():
                    return False
                return _str_folded_suffix(s) == ext

            if scanned is not None:
                if not scanned:
                    return []
                if type(scanned[0]) is str:
                    str_scanned = cast("Sequence[str]", scanned)
                    if single_char_ext:
                        return [
                            s
                            for s in str_scanned
                            if (
                                (
                                    (len(s) > 2 and s[-3] not in bad_prev)
                                    or _str_folded_suffix(s) == ext
                                )
                                if s.endswith(exts)
                                else (not s.isascii() and _str_folded_suffix(s) == ext)
                            )
                        ]
                    return [s for s in str_scanned if _match_single(s)]
                os_fspath = os.fspath
                if single_char_ext:
                    return [
                        s
                        for p in scanned
                        if (
                            ((len(s) > 2 and s[-3] not in bad_prev) or _str_folded_suffix(s) == ext)
                            if (s := os_fspath(p)).endswith(exts)
                            else (not s.isascii() and _str_folded_suffix(s) == ext)
                        )
                    ]
                return [s for p in scanned if _match_single(s := os_fspath(p))]
            matched = [s for s in _scan_file_strs(directory) if _match_single(s)]
            if os.name == "posix":
                return _sort_posix_strs(matched)
            return [os.fspath(p) for p in sorted(Path(s) for s in matched)]

    if scanned is not None:
        if not scanned:
            return []
        if type(scanned[0]) is str:
            str_scanned = cast("Sequence[str]", scanned)
            return [s for s in str_scanned if _str_folded_suffix(s) in folded]
        os_fspath = os.fspath
        return [s for p in scanned if _str_folded_suffix(s := os_fspath(p)) in folded]
    matched = [s for s in _scan_file_strs(directory) if _str_folded_suffix(s) in folded]
    if os.name == "posix":
        return _sort_posix_strs(matched)
    return [os.fspath(p) for p in sorted(Path(s) for s in matched)]


def iter_source_strs(
    directory: Path | str | ProjectConfig,
    cfg: ProjectConfig | None = None,
    *,
    scanned: Sequence[str | Path] | None = None,
    shared_scanned: Sequence[str | Path] | None = None,
) -> list[str]:
    """String-path equivalent of :func:`iter_sources`, avoiding ``Path`` churn."""
    dir_path, cfg = _resolve_dir_and_cfg(directory, cfg)
    exts = source_exts(cfg) or [".c"]
    wanted = {fold_suffix(ext) for ext in exts}
    base = files_with_ext_strs(dir_path, wanted, scanned=scanned)

    shared = _should_include_shared(dir_path, cfg, shared_scanned=shared_scanned)
    if shared is not None:
        shared_files = files_with_ext_strs(shared, wanted, scanned=shared_scanned)
        return _merge_sorted_strs(base, shared_files)
    return base


def iter_sources(
    directory: Path | str | ProjectConfig,
    cfg: ProjectConfig | None = None,
    *,
    scanned: Sequence[Path] | None = None,
    shared_scanned: Sequence[Path] | None = None,
) -> list[Path]:
    """Return all source files under *directory*, recursively, sorted by path.

    *directory* may be a :class:`pathlib.Path`, string path, or a
    :class:`ProjectConfig` instance (which defaults *directory* to
    ``cfg.reversed_dir``).

    Uses :func:`source_exts` to determine the file extensions and an
    ``os.scandir`` walk to descend into nested subdirectories, skipping
    :data:`EXCLUDE_DIRS` (``.git``, ``.venv``, ``build``, …) at every
    level.  Extension matching is case-insensitive (``FOO.C`` counts as
    ``.c``), uniformly for single- and
    multi-extension configs (e.g. ``source_ext = ".c,.cpp"``).  This is the
    single entry point for discovering reversed source files — using it
    everywhere ensures consistent support for both flat and nested directory
    layouts.

    With *cfg*, a scan of the target's ``reversed_dir`` also includes the
    configured ``shared_dir``. Metadata binds shared definitions to each target.
    Optional ADDRESS anchors can record those bindings beside the definition.

    *scanned* is a :func:`scan_files` result for the same directory.
    """
    dir_path, cfg = _resolve_dir_and_cfg(directory, cfg)
    exts = source_exts(cfg) or [".c"]
    wanted = {fold_suffix(ext) for ext in exts}
    base = files_with_ext(dir_path, wanted, scanned=scanned)

    shared = _should_include_shared(dir_path, cfg, shared_scanned=shared_scanned)
    if shared is not None:
        shared_files = files_with_ext(shared, wanted, scanned=shared_scanned)
        return _merge_sorted_paths(base, shared_files)
    return base


def iter_headers(
    directory: Path | str | ProjectConfig,
    cfg: ProjectConfig | None = None,
    *,
    scanned: Sequence[Path] | None = None,
    shared_scanned: Sequence[Path] | None = None,
) -> list[Path]:
    """Project ``*.h`` files under *directory*, including the shared root.

    Headers are not translation units, so :func:`iter_sources` stays on the
    configured source extension and a ``.h`` is never compiled or counted as
    a function file. Data declarations live here too: the data scan and
    rename walk this list beside the sources.

    *scanned* is a :func:`scan_files` result for the same directory.
    """
    dir_path, cfg = _resolve_dir_and_cfg(directory, cfg)
    files = files_with_ext(dir_path, {".h"}, scanned=scanned)
    shared = _should_include_shared(dir_path, cfg, shared_scanned=shared_scanned)
    if shared is not None:
        files = _merge_sorted_paths(files, files_with_ext(shared, {".h"}, scanned=shared_scanned))
    return files


def iter_sources_and_headers(
    directory: Path | str | ProjectConfig,
    cfg: ProjectConfig | None = None,
    *,
    scanned: Sequence[Path] | None = None,
    shared_scanned: Sequence[Path] | None = None,
) -> list[Path]:
    """Sources first, then headers that are not already in that list.

    Sources come first so a ``.c`` definition is recorded before a header
    redeclaration of the same name. A header the source-extension list
    already includes is not yielded twice. One directory walk feeds both
    halves, including the shared root when it is a different tree.

    *scanned* is a :func:`scan_files` result for the same directory; pass it
    when a command needs this list beside another view of the tree.
    """
    dir_path, cfg = _resolve_dir_and_cfg(directory, cfg)
    extensions = {fold_suffix(ext) for ext in (source_exts(cfg) or [".c"])}
    wanted = extensions | {".h"}

    def _suffixes(paths: Sequence[Path]) -> list[tuple[Path, str]]:
        # One suffix parse per file serves both filtering and partitioning.
        return [(path, suffix) for path in paths if (suffix := fold_suffix(path.suffix)) in wanted]

    paired = _suffixes(scanned if scanned is not None else scan_files(dir_path))
    shared = _should_include_shared(dir_path, cfg, shared_scanned=shared_scanned)
    if shared is not None:
        paired.extend(
            _suffixes(shared_scanned if shared_scanned is not None else scan_files(shared))
        )
        if os.name == "posix":
            by_str: dict[str, tuple[Path, str]] = {}
            for item in paired:
                key = os.fspath(item[0])
                if key not in by_str:
                    by_str[key] = item
            paired = [by_str[k] for k in sorted(by_str, key=_component_order)]
        else:
            paired = sorted(set(paired))
    sources = []
    headers = []
    for path, suffix in paired:
        if suffix in extensions:
            sources.append(path)
        elif suffix == ".h":
            headers.append(path)
    return sources + headers


__all__ = [
    "EXCLUDE_DIRS",
    "contained_path",
    "dir_is_excluded",
    "files_with_ext",
    "files_with_ext_strs",
    "fold_suffix",
    "iter_headers",
    "iter_library_header_strs",
    "iter_library_headers",
    "iter_source_strs",
    "iter_sources",
    "iter_sources_and_headers",
    "scan_file_strs",
    "scan_files",
    "sort_path_strs",
    "source_exts",
    "source_glob",
    "source_roots",
]
