"""Address-comment formatting dialects and cached project comment layout."""

from __future__ import annotations

import threading
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any
lazy import os
lazy import re
lazy from collections.abc import Generator
lazy from os import stat_result
lazy from pathlib import Path
lazy from stat import S_ISREG

from rebrew.config.constants import (
    ADDRESS_COMMENT_TEMPLATES,
    DEFAULT_ADDRESS_COMMENT_REGEX,
)
lazy from rebrew.config.env import parse_env_bool
lazy from rebrew.config.schema import (
    as_table,
    normalized_targets,
    required_path,
    target_module_value,
)
lazy from rebrew.errors import (
    ConfigError,
    WorkerAddressCommentPatternError,
)
lazy from rebrew.utils import (
    clone_plain,
    is_racy_stat,
    load_tomllib,
    path_is_relative_to,
    preset_module_key,
    resolved_path,
    sha256_file,
)

ADDRESS_COMMENT_BODY_MAX_CHARS = 4096
WORKER_ADDRESS_COMMENTS_ENV = "REBREW_WORKER_ADDRESS_COMMENTS"
_WORKER_ADDRESS_COMMENTS: ContextVar[bool] = ContextVar("worker_address_comments", default=False)


@contextmanager
def worker_address_comments() -> Generator[None]:
    """Use only the built-in address-comment pattern in the calling worker."""
    token = _WORKER_ADDRESS_COMMENTS.set(True)
    try:
        yield
    finally:
        _WORKER_ADDRESS_COMMENTS.reset(token)


def check_address_comment_pattern(regex: object, *, worker: bool = False) -> None:
    """Refuse custom expressions before a worker compiles or matches them."""
    if regex != DEFAULT_ADDRESS_COMMENT_REGEX and (
        worker
        or _WORKER_ADDRESS_COMMENTS.get()
        or (
            os.environ.get(WORKER_ADDRESS_COMMENTS_ENV) is not None
            and parse_env_bool(
                WORKER_ADDRESS_COMMENTS_ENV,
                os.environ.get(WORKER_ADDRESS_COMMENTS_ENV, ""),
                default=False,
            )
        )
    ):
        raise WorkerAddressCommentPatternError(
            "address_comments.regex must use the built-in pattern in a shared worker"
        )


def check_project_address_comment_patterns(raw: dict[str, Any]) -> None:
    """Check every pattern declared by an untrusted project before selecting a target."""
    targets = raw.get("targets")
    for entry in (raw.get("project"), *(targets.values() if isinstance(targets, dict) else ())):
        comments = entry.get("address_comments") if isinstance(entry, dict) else None
        if isinstance(comments, dict) and "regex" in comments:
            check_address_comment_pattern(comments["regex"], worker=True)


@dataclass(frozen=True)
class AddressCommentFormat:
    """Comment dialect, body regex and rendering template for source addresses."""

    style: str = "c89"
    regex: str = DEFAULT_ADDRESS_COMMENT_REGEX
    template: str = ""

    def __post_init__(self) -> None:
        # Built-in default: import-time validation would re-run on every
        # ``import rebrew.config``; its dialect/regex pair is compile-time
        # known-good and pinned by ``tests/test_config.py``.
        if (
            self.style == "c89"
            and self.regex == DEFAULT_ADDRESS_COMMENT_REGEX
            and not self.template
        ):
            return
        from string import Template

        if self.style not in ADDRESS_COMMENT_TEMPLATES:
            raise ConfigError("address_comments.style must be c89, cpp or delphi")
        check_address_comment_pattern(self.regex)
        try:
            pattern = re.compile(self.regex)
        except re.error as exc:
            raise ConfigError(f"invalid address_comments.regex: {exc}") from exc
        if not {"module", "va"} <= pattern.groupindex.keys():
            raise ConfigError("address_comments.regex needs named module and va groups")
        template = self.render_template
        parsed = Template(template)
        if not parsed.is_valid() or set(parsed.get_identifiers()) != {"module", "va"}:
            raise ConfigError("address_comments.template needs $module and $va only")
        if "\n" in template or "\r" in template:
            raise ConfigError("address_comments.template must be one line")
        pairs = (("{", "}"), ("(*", "*)")) if self.style == "delphi" else (("/*", "*/"), ("//", ""))
        for opening, closing in pairs:
            if template.startswith(opening) and (not closing or template.endswith(closing)):
                body = template[len(opening) : -len(closing) if closing else None]
                if closing and closing in body:
                    break
                sample = Template(body).substitute(module="TARGET", va="0x00001000").strip()
                match = (
                    pattern.fullmatch(sample)
                    if len(sample) <= ADDRESS_COMMENT_BODY_MAX_CHARS
                    else None
                )
                if match and match["module"] == "TARGET" and match["va"] == "0x00001000":
                    return
        raise ConfigError("address_comments.template must round-trip through its dialect and regex")

    @property
    def render_template(self) -> str:
        """The explicit template or the dialect's built-in default."""
        return self.template or ADDRESS_COMMENT_TEMPLATES[self.style]


DEFAULT_ADDRESS_COMMENTS = AddressCommentFormat()


@dataclass(frozen=True)
class AddressCommentTarget:
    """One target's comment dialect and the resolved root its sources live under."""

    module_key: str
    source_root: Path
    comments: AddressCommentFormat


@dataclass(frozen=True)
class AddressCommentLayout:
    """Comment dialects and resolved source roots for one project document."""

    project_comments: AddressCommentFormat
    shared_root: Path | None
    targets: tuple[AddressCommentTarget, ...]


#: Resolved source roots and comment dialects per parsed document, sparing the
#: per-file walk a ``Path.resolve`` per target root. One slot per path, capped.
PROJECT_LAYOUT: dict[Path, tuple[tuple[int, int, int, int, str | None], AddressCommentLayout]] = {}
PROJECT_CACHE_MAX = 8
#: Guards both project caches: concurrent readers (verify -j, GA pools) must
#: not interleave the hit path's pop-and-reinsert with eviction (``KeyError``).
_PROJECT_CACHE_LOCK = threading.Lock()


def parse_address_comment_format(project: Any, target: Any = None) -> AddressCommentFormat:
    """Resolve project defaults and per-target overrides without reading a binary."""
    values: dict[str, str] = {}
    for table in (project, target):
        if table is None:
            continue
        if not isinstance(table, dict) or set(table) - {"style", "regex", "template"}:
            raise ConfigError("address_comments accepts only style, regex and template")
        if any(not isinstance(v, str) or not v for v in table.values()):
            raise ConfigError("address_comments values must be non-empty strings")
        values.update(table)
    return AddressCommentFormat(**values) if values else DEFAULT_ADDRESS_COMMENTS


#: Parsed ``rebrew-project.toml`` per path, keyed on its stat so an edit is re-read.
#: Source discovery asks once per file (10,900 on guild-rebrew). One entry per
#: path, capped.
PROJECT_TOML: dict[Path, tuple[tuple[int, int, int, int, str | None], dict[str, Any]]] = {}


def remember_project_cache(cache: dict[Path, Any], path: Path, value: Any) -> None:
    """Store *value* for *path*, dropping the oldest path past the cap.

    *value* is ``(stamp, payload)``. Replacing *path* moves it to the end so a
    live project is not evicted. Touch-and-evict is one critical section.

    A peer entry whose stamp differs is left alone: a slow load that passed its
    live-stat check before a rewrite can finish after a peer published the
    fresher parse, and overwriting that peer would pin the memo on the stale
    generation (same publish guard as :func:`rebrew.utils._load_tomllib_cached`
    / walk-up).
    """
    with _PROJECT_CACHE_LOCK:
        peer = cache.get(path)
        if peer is not None and peer[0] != value[0]:
            return
        cache.pop(path, None)
        cache[path] = value
        while len(cache) > PROJECT_CACHE_MAX:
            del cache[next(iter(cache))]


def clear_project_caches() -> None:
    """Drop every retained project-toml and layout entry.

    Callers that need an empty cache (tests, forced refresh) must go through
    this helper: an unlocked ``PROJECT_TOML.clear()`` / ``PROJECT_LAYOUT.clear()``
    races the hit path's pop-and-reinsert under :data:`_PROJECT_CACHE_LOCK`
    (``KeyError``, or a torn dict under free-threading).
    """
    with _PROJECT_CACHE_LOCK:
        PROJECT_TOML.clear()
        PROJECT_LAYOUT.clear()


def _touch_project_cache[S, T](cache: dict[Path, tuple[S, T]], path: Path, stamp: S) -> T | None:
    """Value for *path* when its stamp still matches, moved to the tail."""
    with _PROJECT_CACHE_LOCK:
        hit = cache.get(path)
        if hit is None:
            return None
        if hit[0] != stamp:
            # Drop only the stale entry we rejected; leave a peer that already
            # matches *stamp* alone (same shape as the TOML / walk-up memos).
            del cache[path]
            return None
        cache[path] = cache.pop(path)
        return hit[1]


def project_toml(path: Path) -> dict[str, Any]:
    """Parsed project config; each caller gets an owned copy.

    The process cache retains one parse per path (see :data:`PROJECT_TOML`).
    Returning that object shared would let one caller mutate nested tables
    another ``verify -j`` / GA worker is reading; :func:`load_tomllib` already
    clones for the same reason.
    """
    st = path.stat()
    # ctime too: a same-length rewrite can keep mtime, size and inode. Inside
    # the racily-clean window the stamp adds a content hash
    # (``metadata_fingerprint`` rule).
    stamp: tuple[int, int, int, int, str | None] = (
        st.st_mtime_ns,
        st.st_size,
        st.st_ino,
        st.st_ctime_ns,
        _content_hash(path) if is_racy_stat(st.st_mtime_ns) else None,
    )
    raw = _touch_project_cache(PROJECT_TOML, path, stamp)
    if raw is not None:
        isolated: dict[str, Any] = clone_plain(raw)
        return isolated
    raw = load_tomllib(path)
    # Retain a private copy: ``load_tomllib`` already returns an owned parse on
    # a TOML-cache miss, and we must not let a caller mutate the memo entry.
    retained: dict[str, Any] = clone_plain(raw)
    # Publish only while the stamp still matches disk: a rewrite during the
    # load would otherwise pair the old stamp with new bytes and clobber a
    # peer's fresher memo entry (same guard as the COFF / TOML caches).
    try:
        st_now = path.stat()
    except OSError:
        return raw
    live: tuple[int, int, int, int, str | None] = (
        st_now.st_mtime_ns,
        st_now.st_size,
        st_now.st_ino,
        st_now.st_ctime_ns,
        _content_hash(path) if is_racy_stat(st_now.st_mtime_ns) else None,
    )
    if live == stamp:
        remember_project_cache(PROJECT_TOML, path, (stamp, retained))
    return raw


def _content_hash(path: Path) -> str | None:
    """Content digest for a racily-clean stamp, or ``None`` when unreadable."""
    try:
        return sha256_file(path)
    except OSError:
        return None


def address_comment_layout(root: Path, raw: dict[str, Any]) -> AddressCommentLayout:
    """Resolve source roots once per parsed document, not once per source file."""
    project = as_table(raw.get("project", {}), "project")
    targets = normalized_targets(as_table(raw.get("targets", {}), "targets"))
    # Read shared_dir and module as load_config does.
    shared = project.get("shared_dir", "src/shared")
    shared_root = (
        required_path(root, shared, "src/shared", "shared_dir").resolve()
        if shared is not None and str(shared).strip()
        else None
    )
    rows = []
    for name, target in targets.items():
        target_module_name = target_module_value(
            target.get("module"), name, f"[targets.{name}].module"
        )
        rows.append(
            AddressCommentTarget(
                module_key=preset_module_key(target_module_name),
                source_root=required_path(
                    root, target.get("reversed_dir"), f"src/{name}", "reversed_dir"
                ).resolve(),
                comments=parse_address_comment_format(
                    project.get("address_comments"), target.get("address_comments")
                ),
            )
        )
    return AddressCommentLayout(
        project_comments=parse_address_comment_format(project.get("address_comments")),
        shared_root=shared_root,
        targets=tuple(rows),
    )


def _layout_at(root: Path, path: Path, st: stat_result) -> AddressCommentLayout:
    # Same stamp rule as ``project_toml``: content hash inside the window.
    stamp: tuple[int, int, int, int, str | None] = (
        st.st_mtime_ns,
        st.st_size,
        st.st_ino,
        st.st_ctime_ns,
        _content_hash(path) if is_racy_stat(st.st_mtime_ns) else None,
    )
    layout = _touch_project_cache(PROJECT_LAYOUT, path, stamp)
    if layout is not None:
        return layout
    layout = address_comment_layout(root, project_toml(path))
    # Same live-stamp guard as :func:`project_toml`: a rewrite during the
    # layout walk must not pin the old stamp over a peer's fresher entry.
    try:
        st_now = path.stat()
    except OSError:
        return layout
    live: tuple[int, int, int, int, str | None] = (
        st_now.st_mtime_ns,
        st_now.st_size,
        st_now.st_ino,
        st_now.st_ctime_ns,
        _content_hash(path) if is_racy_stat(st_now.st_mtime_ns) else None,
    )
    if live == stamp:
        remember_project_cache(PROJECT_LAYOUT, path, (stamp, layout))
    return layout


def address_comments_for_file(
    filepath: Path, *, module: str | None = None, project_root: Path | None = None
) -> AddressCommentFormat:
    """Resolve source-comment settings for a path without loading a binary or toolchain.

    An explicit *module* selects matching targets. Otherwise the file's source
    root, including the shared root, determines the applicable targets.
    Conflicting formats raise ``ConfigError``. Use the project format when no
    target matches and the built-in format when no project config is available.
    """
    from rebrew.workspace.config import walk_up_to_root

    root = project_root or walk_up_to_root(filepath.parent)
    if root is None:
        return DEFAULT_ADDRESS_COMMENTS
    path = root / "rebrew-project.toml"
    try:
        st = path.stat()
    except OSError:
        return DEFAULT_ADDRESS_COMMENTS
    if not S_ISREG(st.st_mode):
        return DEFAULT_ADDRESS_COMMENTS
    layout = _layout_at(root, path, st)
    if module:
        module_key = preset_module_key(module)
        selected = [target.comments for target in layout.targets if target.module_key == module_key]
    else:
        resolved = resolved_path(filepath)
        in_shared = layout.shared_root is not None and path_is_relative_to(
            resolved, layout.shared_root
        )
        selected = [
            target.comments
            for target in layout.targets
            if in_shared or path_is_relative_to(resolved, target.source_root)
        ]
    if len(selected) > 1 and len(set(selected)) > 1:
        raise ConfigError(f"{filepath}: shared source has incompatible address_comments settings")
    return selected[0] if selected else layout.project_comments
