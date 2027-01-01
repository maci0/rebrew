"""Validate source bindings, dedicated metadata, and C source conventions.

Identity, kind and state live in metadata; optional ADDRESS comments anchor the
next definition or variable declaration. Legacy inline state is rejected. Check
native function boundaries (W028), redundant compiler flags (W029), data extents
and ownership. Fixes update dedicated metadata through its locked writers.
"""

from __future__ import annotations

lazy import bisect
lazy import contextlib
lazy import hashlib
lazy import logging
lazy import os
lazy import threading
lazy import unicodedata
lazy from collections import Counter
lazy from pathlib import Path
lazy from typing import Any, override

lazy import msgspec
lazy from rich.text import Text

lazy from rebrew.cli import EXIT_MISMATCH, all_targets_run, console, error_exit, json_print
lazy from rebrew.cli import AllTargetsOption as AllTargetsOption
lazy from rebrew.cli import TargetOption as TargetOption
lazy from rebrew.cli import option_default as option_default
lazy from rebrew.config import ProjectConfig, load_config
lazy from rebrew.lint.cflags import RedundantFunctionCflags, RedundantPreset, drop_redundant_presets
lazy from rebrew.lint.cflags import check_redundant_cflags as check_redundant_cflags
lazy from rebrew.lint.cli import app as app
lazy from rebrew.lint.cli import main as main
lazy from rebrew.lint.metadata_rules import LintResult as LintResult
lazy from rebrew.lint.metadata_rules import MissingSection as MissingSection
lazy from rebrew.lint.metadata_rules import check_E001_kind as check_E001_kind
lazy from rebrew.lint.metadata_rules import check_E002_va as check_E002_va
lazy from rebrew.lint.metadata_rules import check_E013_duplicate_va as check_E013_duplicate_va
lazy from rebrew.lint.metadata_rules import (
    check_E015_kind_consistency as check_E015_kind_consistency,
)
lazy from rebrew.lint.metadata_rules import check_W005_blocker as check_W005_blocker
lazy from rebrew.lint.metadata_rules import check_W015_va_case as check_W015_va_case
lazy from rebrew.lint.metadata_rules import check_W018_cflags as check_W018_cflags
lazy from rebrew.lint.metadata_rules import (
    check_W031_metadata_store,
    check_W031_source_provenance,
    check_W031_type_metadata,
    check_W033_agent_scaffold,
    check_W034_identity_paths,
    check_W035_unknown_modules,
    check_W036_stray_metadata_store,
    check_W038_data_row_overlap,
    check_W039_answered_missing_size,
    store_cache_digest,
)
lazy from rebrew.lint.source_rules import (
    MSVC6_SP5_PROFILES,
    FoldedLinkFunctions,
    folded_link_functions,
    source_headers,
)
lazy from rebrew.lint.source_rules import build_function_index as build_function_index
lazy from rebrew.lint.source_rules import lint_file as lint_file_core
lazy from rebrew.lint.source_rules import retired_leftover as retired_leftover
lazy from rebrew.lint.source_rules import strip_c_comments_strings as strip_c_comments_strings
lazy from rebrew.metadata.bindings import SourceBinding as SourceBinding
lazy from rebrew.metadata.data import load_data_metadata
lazy from rebrew.metadata.functions import load_metadata
lazy from rebrew.source.discovery import fold_suffix, iter_source_strs, source_exts
lazy from rebrew.source.discovery import iter_sources as iter_sources
lazy from rebrew.utils import (
    TerminalTable,
    atomic_write_text,
    context_thread_pool,
    counted,
    error_text,
    is_racy_stat,
    resolved_path,
    sha256_file_or_none,
    try_parse_int,
    untrusted_ident,
)

log = logging.getLogger(__name__)

_FILE_LINT_CACHE_VERSION = 10
_FILE_LINT_CACHE_MIN_FILES = 64


def _stat_tuple(path: Path | str | None) -> list[Any] | None:
    """Return ``[size, mtime_ns, ctime_ns, ino]`` for *path*, or None if missing.

    Inside the racily-clean window a same-size rewrite can share that stat
    while its bytes differ, so a content-hash suffix joins the tuple (the
    ``project_toml`` / inventory rule): a fresh mint differs from its aged
    form, which is a cache miss, never a wrong hit.  An unreadable racy
    file carries a distinct marker rather than hashing like an aged one.
    """
    if path is None:
        return None
    stat_fn = os.stat
    try:
        st = stat_fn(path) if isinstance(path, str) else path.stat()
    except OSError:
        return None
    result: list[Any] = [st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino]
    if is_racy_stat(st.st_mtime_ns):
        p = Path(path) if isinstance(path, str) else path
        result.append(sha256_file_or_none(p, _st=st) or "unreadable")
    return result


def _file_lint_cache_path(metadata_dir: Path, target_name: str) -> Path:
    """Sidecar path for the per-file incremental lint cache."""
    slug = "".join(c if c.isalnum() or c in "._-" else "_" for c in target_name) or "default"
    return metadata_dir / ".rebrew" / "metadata-doc" / f"lint-files.{slug}.json"


def _store_token_json(path: Path) -> Any:
    """JSON-serializable ``[fingerprint, cache_digest]`` for a metadata store, or None."""
    from rebrew.metadata.storage import metadata_store

    store = metadata_store(path)
    if not store.exists():
        return None
    fp = store.fingerprint()
    fp_list = [list(part) if isinstance(part, tuple) else part for part in fp]
    return [fp_list, store_cache_digest(store)]


def _file_lint_env_hash(
    cfg: ProjectConfig,
    metadata_dir: Path,
    resolved_metadata_dir: Path,
    address_syntax_cache: dict[Path, Any],
    *,
    pedantic: bool,
    has_section_resolver: bool,
    folded_functions: FoldedLinkFunctions | None = None,
) -> str | None:
    """Hash every project/metadata/config input that can affect per-file and batch lint results."""
    from rebrew.metadata.data import DATA_METADATA_FILENAME
    from rebrew.metadata.functions import find_library_override
    from rebrew.metadata.source_provenance import SOURCE_PROVENANCE_FILENAME

    try:
        # ``resolved_metadata_dir`` already spells the directory resolved; a
        # fresh ``.resolve()`` per store re-walks every component for a name
        # the caller holds verbatim.
        fn_tok = _store_token_json(resolved_metadata_dir / "rebrew-functions.toml")
        data_tok = _store_token_json(resolved_metadata_dir / DATA_METADATA_FILENAME)
    except OSError:
        return None
    project_root = getattr(cfg, "root", None)
    profile = str(getattr(cfg, "compiler_profile", "") or "")
    library_inputs: list[tuple[str, str | None, str | None]] = []
    if profile in MSVC6_SP5_PROFILES:
        try:
            for directory in sorted(address_syntax_cache):
                override_config = find_library_override(directory, project_root)
                if override_config is not None:
                    library_inputs.append(
                        (str(directory), override_config.toolchain, override_config.cflags)
                    )
        except OSError:
            return None
    project_toml = (Path(project_root) / "rebrew-project.toml") if project_root else None
    func_list = getattr(cfg, "function_list", None)
    func_list_path = Path(func_list) if func_list else None
    payload = {
        "v": _FILE_LINT_CACHE_VERSION,
        "meta_dir": str(resolved_metadata_dir),
        "fn_tok": fn_tok,
        "data_tok": data_tok,
        "prov_st": _stat_tuple(metadata_dir / SOURCE_PROVENANCE_FILENAME),
        "proj_st": _stat_tuple(project_toml),
        "flist_st": _stat_tuple(func_list_path),
        "target": str(getattr(cfg, "target_name", "") or ""),
        "module": str(getattr(cfg, "module", "") or ""),
        "target_mods": sorted(str(m) for m in (getattr(cfg, "target_modules", None) or ())),
        "lib_mods": sorted(str(m) for m in (getattr(cfg, "library_modules", None) or ())),
        "all_lib_mods": sorted(str(m) for m in (getattr(cfg, "all_library_modules", None) or ())),
        "pedantic": bool(pedantic),
        "brace": str(getattr(cfg, "lint_brace_style", "none") or "none"),
        "indent": str(getattr(cfg, "lint_indent_style", "none") or "none"),
        "naming": str(getattr(cfg, "lint_naming_convention", "none") or "none"),
        "compiler_profile": profile,
        "base_cflags": str(getattr(cfg, "base_cflags", "") or ""),
        "library_inputs": library_inputs,
        "cflags": str(getattr(cfg, "cflags", "") or ""),
        "presets": sorted(
            (str(k), str(v)) for k, v in (getattr(cfg, "cflags_presets", None) or {}).items()
        ),
        "arch": str(getattr(cfg, "arch", "") or ""),
        "fmt": str(getattr(cfg, "binary_format", "") or ""),
        "img_base": try_parse_int(getattr(cfg, "image_base", 0)) or 0,
        "text_va": try_parse_int(getattr(cfg, "text_va", 0)) or 0,
        "sec_res": bool(has_section_resolver),
        "folded_functions": sorted((folded_functions or {}).items()),
        "addr_syn": sorted((str(d), repr(s)) for d, s in address_syntax_cache.items()),
    }
    return hashlib.blake2b(msgspec.json.encode(payload), digest_size=16).hexdigest()


def _load_file_lint_cache(cache_path: Path, env_hash: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load ``(files, batch)`` caches when version and environment hash match."""
    try:
        raw = cache_path.read_bytes()
    except FileNotFoundError:
        return {}, {}
    except OSError as exc:
        # A missing cache is normal; an unreadable one (permissions, I/O)
        # silently discards the incremental speed-up on every run.
        log.warning("could not read lint cache %s: %s", cache_path, exc)
        return {}, {}
    try:
        payload = msgspec.json.decode(raw)
    except (msgspec.DecodeError, ValueError) as exc:
        # Corrupt cache self-heals next save, but a truncated/atomicity bug
        # should not be indistinguishable from an empty cache forever.
        log.warning("lint cache %s is corrupt, ignoring it: %s", cache_path, exc)
        return {}, {}
    if (
        not isinstance(payload, dict)
        or payload.get("version") != _FILE_LINT_CACHE_VERSION
        or payload.get("env") != env_hash
    ):
        return {}, {}
    files = payload.get("files")
    batch = payload.get("batch")
    return (files if isinstance(files, dict) else {}), (batch if isinstance(batch, dict) else {})


def _save_file_lint_cache(
    cache_path: Path, env_hash: str, files: dict[str, Any], batch: dict[str, Any]
) -> None:
    """Best-effort atomic write of the per-file + batch incremental lint cache."""
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        encoded = msgspec.json.encode(
            {"version": _FILE_LINT_CACHE_VERSION, "env": env_hash, "files": files, "batch": batch}
        )
        atomic_write_text(cache_path, encoded.decode("utf-8"), encoding="utf-8")
    except OSError as exc:
        # Best-effort by design (lint results stand without the cache), but
        # a persistent failure (read-only .rebrew/, full disk) must be visible
        # instead of re-linting from scratch silently every run.
        log.warning("could not write lint cache %s: %s", cache_path, exc)


def _serialize_lint_results(items: list[LintResult]) -> list[list[Any]]:
    return [
        [str(r.filepath), [[ln, code, msg] for ln, code, msg in r.warnings]]
        for r in items
        if r.warnings
    ]


def _deserialize_lint_results(raw: list[Any]) -> list[LintResult]:
    out: list[LintResult] = []
    for item in raw:
        res = LintResult(Path(item[0]))
        for ln, code, msg in item[1]:
            res.warning(ln, code, msg)
        out.append(res)
    return out


def _check_W033_agent_scaffold(cfg: ProjectConfig) -> list[LintResult]:
    from rebrew.init_skills import agent_skill_files

    return check_W033_agent_scaffold(cfg, skill_files_fn=agent_skill_files)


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
    preloaded_known_folded: frozenset[str] | None = None,
    preloaded_historical_sources: set[Path] | None = None,
    preloaded_source_files: frozenset[str] | None = None,
    preloaded_provenance: dict[str, list[Any]] | None = None,
    metadata_directory: Path | None = None,
    resolved_metadata_dir: Path | None = None,
    address_syntax_cache: dict[Path, Any] | None = None,
    function_index: tuple[set[int], list[tuple[int, int, str]]] | None = None,
    pedantic: bool = False,
    section_for_va: Any = None,
    section_hits: list[MissingSection] | None = None,
    provenance_hashes_cache: dict[str, dict[str, str]] | None = None,
) -> LintResult:
    """Lint a single C file."""
    return lint_file_core(
        filepath,
        cfg=cfg,
        seen_vas=seen_vas,
        seen_va_defines=seen_va_defines,
        seen_globals=seen_globals,
        preloaded_metadata=preloaded_metadata,
        preloaded_data_metadata=preloaded_data_metadata,
        preloaded_data_index=preloaded_data_index,
        preloaded_data_section_names=preloaded_data_section_names,
        preloaded_known_folded=preloaded_known_folded,
        preloaded_historical_sources=preloaded_historical_sources,
        preloaded_source_files=preloaded_source_files,
        preloaded_provenance=preloaded_provenance,
        metadata_directory=metadata_directory,
        resolved_metadata_dir=resolved_metadata_dir,
        address_syntax_cache=address_syntax_cache,
        function_index=function_index,
        pedantic=pedantic,
        section_for_va=section_for_va,
        section_hits=section_hits,
        provenance_hashes_cache=provenance_hashes_cache,
    )


def _print_summary(results: list[LintResult]) -> None:
    """Print a breakdown table by status and binding kind.

    Uses counters collected during the lint pass (LintResult.status_counts
    and kind_counts) instead of re-reading every file.
    """
    status_counts: Counter[str] = Counter()
    kind_counts: Counter[str] = Counter()
    for r in results:
        if r.status_counts:
            status_counts.update(r.status_counts)
        if r.kind_counts:
            kind_counts.update(r.kind_counts)

    console.print()
    table = TerminalTable(title="Summary")
    table.add_column("Category", style="bold")
    table.add_column("Value")
    table.add_column("Count", justify="right", width=8, no_wrap=True)

    for status, count in sorted(status_counts.items(), key=lambda x: -x[1]):
        table.add_row("STATUS", untrusted_ident(status), str(count))
    for kind, count in sorted(kind_counts.items(), key=lambda x: -x[1]):
        table.add_row("KIND", kind, str(count))

    console.print(table)


def run_lint(
    fix: bool = False,
    dry_run: bool = False,
    quiet: bool = False,
    pedantic: bool = False,
    files: list[Path] | None = None,
    summary: bool = False,
    warnings_as_errors: bool = False,
    json_output: bool = False,
    target: str | None = None,
    all_targets: bool = False,
) -> None:
    """Check C source bindings, metadata, and project conventions (Typer-free)."""
    if all_targets and all_targets_run(
        target=target,
        all_targets=all_targets,
        json_mode=json_output,
        run_one=lambda n: run_lint(
            fix=fix,
            dry_run=dry_run,
            quiet=quiet,
            pedantic=pedantic,
            files=files,
            summary=summary,
            warnings_as_errors=warnings_as_errors,
            json_output=json_output,
            target=n,
            all_targets=False,
        ),
    ):
        return
    # `load_config`, not `require_config`: naming files explicitly lints them
    # without a project (config-aware rules off).  Bare `rebrew lint` has no
    # such fallback (see the `reversed_dir` branch below).
    cfg = None
    no_config = False
    config_error = ""
    try:
        cfg = load_config(target=target)
    except FileNotFoundError:
        no_config = True
    except (KeyError, ValueError) as exc:
        config_error = str(exc)
        if files:
            console.print(
                f"[yellow]warning:[/yellow] config error ({error_text(untrusted_ident(config_error))}); config-aware rules disabled"
            )

    reversed_dir = cfg.reversed_dir if cfg else None

    exts = source_exts(cfg)
    folded_functions = folded_link_functions(cfg)
    c_file_strs: list[str]
    if files:
        # `source_ext` may hold several comma-separated extensions; comparing
        # the raw string against `f.suffix` matched nothing, so `rebrew lint
        # foo.cpp` with `source_ext = ".c,.cpp"` silently checked 0 files.
        # Both sides are folded (NFC + lower): `parse_source_ext` keeps the
        # configured spelling, and `iter_sources` matches suffixes
        # case-insensitively (source.discovery.fold_suffix, NFC included for
        # an NFD filename from a decomposing volume), so `rebrew lint FOO.C`
        # with `source_ext = ".C"` must find the same file as a bare run.
        lowered = {fold_suffix(ext) for ext in exts}
        c_file_strs = [str(f) for f in files if fold_suffix(f.suffix) in lowered]
        if len(c_file_strs) != len(files):
            # An explicit file the extension filter dropped checked nothing
            # and exited 0 ("Checked 0 files"), masking every issue in it —
            # the §4 refused-run case: fewer results than cases. Refuse
            # whole instead of passing a run that did no work.
            dropped = [str(f) for f in files if fold_suffix(f.suffix) not in lowered]
            error_exit(
                "no source files to check: "
                + ", ".join(dropped)
                + " do not match the configured source extensions ("
                + (", ".join(sorted(lowered)) or "none")
                + "); refusing an empty lint verdict",
                json_mode=json_output,
            )
    elif reversed_dir:
        c_file_strs = iter_source_strs(reversed_dir, cfg)
    elif no_config:
        # No project and no file list: the only thing left to guess is "every
        # C file under the cwd", which lints vendored trees (.venv, build/)
        # and reports their findings as the project's.  Exit 2 like every
        # other command that cannot find a project, naming both ways out.
        error_exit(
            "no rebrew-project.toml found and no files given. "
            "Run 'rebrew lint' from inside a project, or pass the files to "
            "check explicitly (rebrew lint path/to/file.c).",
            json_mode=json_output,
        )
    else:
        # The project failed to load: the same guess as above would lint
        # vendored trees as the project's.
        error_exit(
            f"rebrew-project.toml failed to load ({config_error}) and no files given. "
            "Fix the project file, or pass the files to check explicitly "
            "(rebrew lint path/to/file.c).",
            json_mode=json_output,
        )

    # Cross-file duplicate tracking: VAs (E013) and global names (W021).
    # seen_vas keys are (module, va) tuples; bare int would falsely flag
    # cross-module files that legitimately share a VA in different targets.
    seen_vas: dict[Any, str] = {}
    seen_va_defines: dict[Any, bool] = {}
    seen_globals: dict[str, tuple[str, int, bool]] = {}

    metadata_directory = cfg.metadata_dir if cfg is not None else None
    # Lazy metadata loaders: on warm incremental cache hits, neither the 13 MB
    # slim function store nor the data/provenance stores need to be decoded.
    _preloaded_metadata: dict[tuple[str, int], dict[str, Any]] | None = None
    _preloaded_data_metadata: dict[tuple[str, int], dict[str, Any]] | None = None
    _metadata_loaded = False
    _data_metadata_loaded = False
    provenance_records: list[Any] | None = None
    provenance_error: Exception | None = None
    _provenance_loaded = False

    def _get_metadata() -> dict[tuple[str, int], dict[str, Any]] | None:
        nonlocal _preloaded_metadata, _metadata_loaded
        if not _metadata_loaded:
            _metadata_loaded = True
            if cfg is not None:
                _preloaded_metadata = load_metadata(metadata_directory, deepcopy=False, slim=True)
        return _preloaded_metadata

    def _get_data_metadata() -> dict[tuple[str, int], dict[str, Any]] | None:
        nonlocal _preloaded_data_metadata, _data_metadata_loaded
        if not _data_metadata_loaded:
            _data_metadata_loaded = True
            if cfg is not None:
                _preloaded_data_metadata = load_data_metadata(metadata_directory, deepcopy=False)
        return _preloaded_data_metadata

    def _get_provenance() -> tuple[list[Any] | None, Exception | None]:
        nonlocal provenance_records, provenance_error, _provenance_loaded
        if not _provenance_loaded:
            _provenance_loaded = True
            if cfg is not None:
                from rebrew.metadata.source_provenance import load_source_provenance

                assert metadata_directory is not None
                try:
                    provenance_records = list(load_source_provenance(metadata_directory))
                except (OSError, ValueError) as exc:
                    provenance_error = exc
        return provenance_records, provenance_error

    # Section resolver for W016 autofix (DATA/GLOBAL bindings missing SECTION):
    # one binary parse per batch, mapping VA -> section name.  The load is
    # deferred to the first VA actually queried: a run without a SECTION-less
    # DATA/GLOBAL binding never pays LIEF's ~0.13 s import, and an unusable
    # binary just leaves the resolver returning "" (W016 stays warn-only).
    section_for_va: Any = None
    if cfg is not None and getattr(cfg, "target_binary", None):
        _bin_path = cfg.target_binary
        # One locked lazy load: concurrent callers must not see _loaded set
        # while _ranges/_starts are still empty (or torn between the pair).
        _section_lock = threading.Lock()
        _section_state: list[tuple[list[tuple[int, int, str]], list[int]] | None] = [None]

        def _load_sections() -> tuple[list[tuple[int, int, str]], list[int]]:
            with _section_lock:
                state = _section_state[0]
                if state is not None:
                    return state
                try:
                    from rebrew.formats.binary_loader import load_binary

                    _info = load_binary(_bin_path)
                    ranges = sorted(
                        ((s.va, s.va + s.size, s.name) for s in _info.sections.values()),
                        key=lambda t: t[0],
                    )
                except Exception as exc:
                    # W016 stays warn-only; record why every VA resolves to no section.
                    # WARNING, not DEBUG: this fires once per batch on the first
                    # SECTION-less binding, and at DEBUG an operator saw only
                    # "no section" warnings with no reason: the resolver being
                    # disabled by an unreadable binary was invisible.
                    log.warning(
                        "W016 section lookup disabled: %s cannot be read: %s", _bin_path, exc
                    )
                    ranges = []
                state = (ranges, [r[0] for r in ranges])
                _section_state[0] = state
                return state

        def section_for_va(va: int) -> str:
            _ranges, _starts = _load_sections()
            idx = bisect.bisect_right(_starts, va) - 1
            # A shorter section nested in a longer one must not hide the outer tail.
            while idx >= 0:
                start, end, name = _ranges[idx]
                if start <= va < end:
                    return name
                idx -= 1
            return ""

    section_hits: list[MissingSection] = []

    total = 0
    passed = 0
    error_count = 0
    warning_count = 0
    all_results: list[LintResult] = []

    resolved_metadata_dir = (
        resolved_path(metadata_directory) if metadata_directory is not None else None
    )
    address_syntax_cache: dict[Path, Any] = {}
    display_buf: list[str] = []
    raw_docs: dict[Path, tuple[Any, Exception | None]] = {}
    store_lint_cache: dict[Path, tuple[list[str], list[str]]] = {}
    provenance_hashes_cache: dict[str, dict[str, str]] = {}
    w031_store_results: list[LintResult] | None = None

    batch_lint_kwargs: dict[str, Any] | None = None
    clear_parse_caches_fn: Any = None

    def _batch_lint_kwargs_dict() -> dict[str, Any]:
        nonlocal batch_lint_kwargs, clear_parse_caches_fn
        if batch_lint_kwargs is not None:
            return batch_lint_kwargs
        from rebrew.c_syntax.parser import clear_parse_caches

        clear_parse_caches_fn = clear_parse_caches
        meta = _get_metadata()
        dmeta = _get_data_metadata()
        prov_recs, _ = _get_provenance()
        historical_sources: Any = None
        source_files: frozenset[str] | None = None
        provenance_by_file: dict[str, list[Any]] | None = None
        data_index: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None
        data_section_names: frozenset[str] | None = None
        known_folded: frozenset[str] | None = None
        if cfg is not None:
            from rebrew.lint.source_rules import data_section_names_for
            from rebrew.metadata.binding_history import historical_source_paths
            from rebrew.metadata.data import data_file_index
            from rebrew.metadata.source_provenance import load_source_files
            from rebrew.utils import preset_module_key

            assert metadata_directory is not None
            if dmeta is not None:
                data_index = data_file_index(metadata_directory, copy=False, data_entries=dmeta)
                data_section_names = data_section_names_for(dmeta)
            own_module = getattr(cfg, "module", None)
            target_modules = getattr(cfg, "target_modules", None) or (
                {own_module} if own_module else set()
            )
            known_folded = frozenset(
                preset_module_key(str(item)) for item in target_modules if item
            )

            class _LazyPathSet(set[Path]):
                __slots__ = ("_loaded", "_lock")

                def __init__(self) -> None:
                    super().__init__()
                    self._loaded = False
                    self._lock = threading.Lock()

                @override
                def __contains__(self, item: object) -> bool:
                    # Hold the lock for the membership read too: an unlocked
                    # outer ``_loaded`` check is a data race under free
                    # threading, and can observe a half-filled set after
                    # another thread publishes the flag.
                    with self._lock:
                        if not self._loaded:
                            self.update(
                                historical_source_paths(meta or {}, metadata_directory, cfg.root)
                            )
                            self._loaded = True
                        return super().__contains__(item)

            historical_sources = _LazyPathSet()
            source_files = frozenset(
                record.file for record in load_source_files(metadata_directory)
            )
            provenance_by_file = {}
            if prov_recs:
                for prov in prov_recs:
                    provenance_by_file.setdefault(prov.file, []).append(prov)
        function_index = build_function_index(cfg) if cfg else None
        rdir_str = str(resolved_metadata_dir) if resolved_metadata_dir is not None else None
        try:
            rdir_is_cwd = rdir_str is not None and rdir_str == str(Path.cwd().resolve())
        except OSError:
            rdir_is_cwd = False
        batch_lint_kwargs = {
            "cfg": cfg,
            "preloaded_metadata": meta,
            "preloaded_data_metadata": dmeta,
            "preloaded_data_index": data_index,
            "preloaded_data_section_names": data_section_names,
            "preloaded_known_folded": known_folded,
            "preloaded_historical_sources": historical_sources,
            "preloaded_source_files": source_files,
            "preloaded_provenance": provenance_by_file,
            "metadata_directory": metadata_directory,
            "resolved_metadata_dir": resolved_metadata_dir,
            "resolved_dir_str": rdir_str,
            "resolved_dir_is_cwd": rdir_is_cwd,
            "address_syntax_cache": address_syntax_cache,
            "function_index": function_index,
            "preloaded_folded_functions": folded_functions,
            "pedantic": pedantic,
            "section_for_va": section_for_va,
            "provenance_hashes_cache": provenance_hashes_cache,
        }
        return batch_lint_kwargs

    def _record_result(res: LintResult) -> None:
        nonlocal passed, error_count, warning_count
        if res.headers is not None:
            res.lines = []
        all_results.append(res)
        if res.passed:
            passed += 1
        if not json_output and (not res.passed or (not quiet and res.warnings)):
            display_buf.extend(res.display_lines(quiet))
        error_count += len(res.errors)
        warning_count += len(res.warnings)

    from rebrew.config import address_comments_for_file

    project_root = getattr(cfg, "root", None)
    seen_raw_parents: set[str] = set()
    sep = os.sep
    for cfile_str in c_file_strs:
        raw_parent = cfile_str.rpartition(sep)[0]
        if raw_parent in seen_raw_parents:
            continue
        seen_raw_parents.add(raw_parent)
        parent_dir = resolved_path(Path(raw_parent) if raw_parent else Path())
        if parent_dir not in address_syntax_cache:
            address_syntax_cache[parent_dir] = address_comments_for_file(
                Path(cfile_str), project_root=project_root
            )

    file_cache_path: Path | None = None
    file_cache_env: str | None = None
    cached_files: dict[str, Any] | None = None
    cached_batch: dict[str, Any] | None = None
    cache_dirty = False
    if (
        cfg is not None
        and metadata_directory is not None
        and resolved_metadata_dir is not None
        and not fix
        and len(c_file_strs) >= _FILE_LINT_CACHE_MIN_FILES
    ):
        file_cache_env = _file_lint_env_hash(
            cfg,
            metadata_directory,
            resolved_metadata_dir,
            address_syntax_cache,
            pedantic=pedantic,
            has_section_resolver=section_for_va is not None,
            folded_functions=folded_functions,
        )
        if file_cache_env is not None:
            file_cache_path = _file_lint_cache_path(
                metadata_directory, str(getattr(cfg, "target_name", "") or "")
            )
            cached_files, cached_batch = _load_file_lint_cache(file_cache_path, file_cache_env)

    # When cached W029 confirms zero redundant cflags and --summary is off,
    # clean cached files need no LintResult/Counter/Path object at all.
    _cached_w029_pre = cached_batch.get("w029") if cached_batch is not None else None
    _skip_clean_result_alloc = (
        not summary
        and isinstance(_cached_w029_pre, list)
        and len(_cached_w029_pre) == 2
        and not _cached_w029_pre[0]
        and not _cached_w029_pre[1]
    )

    w031_pool: Any = None
    w031_future: Any = None
    # Private copies for the helper, merged back after the join: handing the
    # live ``raw_docs``/``store_lint_cache`` dicts across would let a
    # free-threaded build race a main-thread reader of the same dicts
    # (``check_W034_identity_paths`` reads both below).
    w031_raw_docs: dict[Path, tuple[Any, Exception | None]] | None = None
    w031_store_lint_cache: dict[Path, tuple[list[str], list[str]]] | None = None
    # Overlap W031 with a full file walk. ``not cached_files`` is true for both
    # ``None`` (cache path closed) and ``{}`` (cold miss still scanning every
    # source); warm hits leave a non-empty dict and keep the helper off.
    if cfg is not None and len(c_file_strs) >= _FILE_LINT_CACHE_MIN_FILES and not cached_files:
        # Overlap Rust TOML deserialization (releases GIL) in W031 with the
        # sequential file loop without paying 8-thread Python GIL contention.
        w031_pool = context_thread_pool(1)
        w031_raw_docs = dict(raw_docs)
        w031_store_lint_cache = dict(store_lint_cache)
        w031_future = w031_pool.submit(
            check_W031_metadata_store,
            cfg,
            raw_docs=w031_raw_docs,
            store_lint_cache=w031_store_lint_cache,
        )
    misses = 0
    _cached_get = cached_files.get if cached_files is not None else None
    _seen_vas = seen_vas
    _seen_va_defines = seen_va_defines
    _seen_globals = seen_globals
    _os_stat = os.stat
    _is_racy = is_racy_stat
    try:
        for cfile_str in c_file_strs:
            total += 1
            st: list[Any] | None = None
            entry: Any = None
            stat_matched = False
            if _cached_get is not None:
                entry = _cached_get(cfile_str)
                try:
                    raw_st = _os_stat(cfile_str)
                except OSError:
                    raw_st = None
                if raw_st is not None:
                    mtime_ns = raw_st.st_mtime_ns
                    racy = _is_racy(mtime_ns)
                    if not racy:
                        if (
                            isinstance(entry, list)
                            and len(entry) == 10
                            and isinstance((est := entry[0]), list)
                            and len(est) == 4
                            and est[0] == raw_st.st_size
                            and est[1] == mtime_ns
                            and est[2] == raw_st.st_ctime_ns
                            and est[3] == raw_st.st_ino
                        ):
                            stat_matched = True
                        else:
                            st = [raw_st.st_size, mtime_ns, raw_st.st_ctime_ns, raw_st.st_ino]
                    else:
                        st = [
                            raw_st.st_size,
                            mtime_ns,
                            raw_st.st_ctime_ns,
                            raw_st.st_ino,
                            sha256_file_or_none(Path(cfile_str), _st=raw_st) or "unreadable",
                        ]
                        stat_matched = (
                            isinstance(entry, list) and len(entry) == 10 and entry[0] == st
                        )
            if stat_matched and entry is not None:
                vas = entry[6]
                globs = entry[7]
                shared_nondef = entry[9]
                collision = False
                if vas:
                    for item in vas:
                        if (item[0], item[1]) in _seen_vas:
                            collision = True
                            break
                if not collision and shared_nondef:
                    for item in shared_nondef:
                        if (item[0], item[1]) not in _seen_vas:
                            collision = True
                            break
                if not collision and globs:
                    for item in globs:
                        if item[0] in _seen_globals:
                            collision = True
                            break
                if not collision:
                    if vas or shared_nondef or globs:
                        fname = cfile_str.rpartition(sep)[2]
                        for item in vas:
                            key = (item[0], item[1])
                            _seen_vas[key] = fname
                            _seen_va_defines[key] = item[2]
                        for item in shared_nondef:
                            _seen_vas[item[0], item[1]] = fname
                        for item in globs:
                            _seen_globals[item[0]] = (fname, item[1], item[2])
                    if _skip_clean_result_alloc and not entry[1] and not entry[2]:
                        passed += 1
                        continue
                    res = LintResult(
                        filepath=Path(cfile_str),
                        errors=[(ln, code, msg) for ln, code, msg in entry[1]],
                        warnings=[(ln, code, msg) for ln, code, msg in entry[2]],
                        lines=[],
                        binding_line=entry[8],
                        kind_counts=Counter(entry[3]),
                        status_counts=Counter(entry[4]),
                        headers=[
                            ({"MODULE": m, "VA": v, "_LINE": ln}, {}) for m, v, ln in entry[5]
                        ],
                    )
                    _record_result(res)
                    continue
            cfile = Path(cfile_str)
            cfile_key = cfile_str
            prev_vas_len = len(seen_vas)
            prev_globs_len = len(seen_globals)
            prev_hits_len = len(section_hits)
            misses += 1
            result = lint_file_core(
                cfile,
                seen_vas=seen_vas,
                seen_va_defines=seen_va_defines,
                seen_globals=seen_globals,
                **_batch_lint_kwargs_dict(),
                section_hits=section_hits,
            )
            if (
                cached_files is not None
                and st is not None
                and not (len(st) > 4 or is_racy_stat(st[1]))
                and len(section_hits) == prev_hits_len
                and not any(code in ("E000", "E013") for _, code, _ in result.errors)
                and not any(code == "W021" for _, code, _ in result.warnings)
            ):
                delta_vas = len(seen_vas) - prev_vas_len
                new_vas: list[list[Any]] = []
                new_va_set: set[tuple[str, int]] = set()
                cacheable = True
                if delta_vas > 0:
                    it_v = reversed(seen_vas)
                    for _ in range(delta_vas):
                        vk = next(it_v)
                        if (
                            isinstance(vk, tuple)
                            and len(vk) == 2
                            and type(vk[0]) is str
                            and type(vk[1]) is int
                        ):
                            new_vas.append([vk[0], vk[1], bool(seen_va_defines.get(vk))])
                            new_va_set.add(vk)
                        else:
                            cacheable = False
                            break
                new_globs: list[list[Any]] = []
                if cacheable:
                    delta_globs = len(seen_globals) - prev_globs_len
                    if delta_globs > 0:
                        it_g = reversed(seen_globals)
                        for _ in range(delta_globs):
                            gk = next(it_g)
                            _fn, gva, ginit = seen_globals[gk]
                            new_globs.append([gk, gva, bool(ginit)])
                headers_compact: list[list[str]] = []
                shared_nondef_out: list[list[Any]] = []
                if cacheable and result.headers is not None:
                    from rebrew.lint.metadata_rules import block_defines
                    from rebrew.metadata.bindings import DATA_KINDS

                    for keys, _flags in result.headers:
                        m = keys.get("MODULE", "")
                        v = keys.get("VA", "")
                        if m and v:
                            ln_str = str(keys.get("_LINE", "1"))
                            headers_compact.append([m, v, ln_str])
                            try:
                                va_key = (m, int(v, 16))
                            except ValueError:
                                cacheable = False
                                break
                            if va_key not in new_va_set:
                                kind = keys.get("KIND", "")
                                if kind in DATA_KINDS and not block_defines(
                                    result.lines, int(ln_str)
                                ):
                                    shared_nondef_out.append([va_key[0], va_key[1]])
                                else:
                                    cacheable = False
                                    break
                if cacheable:
                    cached_files[cfile_key] = [
                        st,
                        [[ln, code, msg] for ln, code, msg in result.errors],
                        [[ln, code, msg] for ln, code, msg in result.warnings],
                        dict(result.kind_counts),
                        dict(result.status_counts),
                        headers_compact,
                        new_vas,
                        new_globs,
                        result.binding_line,
                        shared_nondef_out,
                    ]
                    cache_dirty = True
            if misses & 1023 == 0 and clear_parse_caches_fn is not None:
                # Each miss is linted once; clearing per-thread tree-sitter memos
                # every 1024 misses keeps every intra-file hit while capping C-heap RSS.
                # Cache hits do not increment `misses`, so this is not per-file.
                clear_parse_caches_fn()
            _record_result(result)
        if w031_future is not None:
            try:
                w031_store_results = w031_future.result()
            except Exception as exc:
                # The overlapped W031 ran on a helper thread. Re-raise with
                # context instead of a bare thread traceback, so lint fails
                # loud (never a clean pass over unchecked metadata) and the
                # operator can tell the store check crashed, not which line
                # of the file walk did.
                log.exception(
                    "overlapped W031 metadata store check failed; lint results are incomplete"
                )
                raise RuntimeError(f"W031 metadata store check failed: {exc}") from exc
            # The helper filled only its private copies; fold them back after
            # the join so W034 reads the same docs the inline path would.
            if w031_raw_docs is not None:
                raw_docs.update(w031_raw_docs)
            if w031_store_lint_cache is not None:
                store_lint_cache.update(w031_store_lint_cache)
    finally:
        if w031_pool is not None:
            w031_pool.shutdown(wait=True)

    if display_buf:
        # One Rich print for the whole batch: nothing else prints during the
        # loop, so the output bytes are identical: one markup+wrap pass
        # instead of ~400 per-file envelopes (the largest remaining lint
        # cost after the W029 batching).
        console.print("\n".join(display_buf), highlight=False)

    # W029: redundant cflags across metadata + presets: batch-level, since
    # no single .c file owns a preset and the redundancy is about the fallback
    # ladder.  Attribute per-function warnings back to the file that hosts the
    # VA when possible; presets and unattributed VAs land on a synthetic entry.
    preset_redundant: list[RedundantPreset] = []
    fn_redundant: list[RedundantFunctionCflags] = []
    if cfg is not None:
        cached_w029 = cached_batch.get("w029") if cached_batch is not None else None
        if isinstance(cached_w029, list) and len(cached_w029) == 2:
            preset_redundant = [
                RedundantPreset(module=item[0], cflags=item[1], inherited=item[2])
                for item in cached_w029[0]
            ]
            fn_redundant = [
                RedundantFunctionCflags(
                    module=item[0], va=item[1], cflags=item[2], inherited=item[3]
                )
                for item in cached_w029[1]
            ]
        else:
            preset_redundant, fn_redundant = check_redundant_cflags(cfg, _get_metadata())
            if cached_batch is not None:
                cached_batch["w029"] = [
                    [[h.module, h.cflags, h.inherited] for h in preset_redundant],
                    [[h.module, h.va, h.cflags, h.inherited] for h in fn_redundant],
                ]
                cache_dirty = True
        if preset_redundant or fn_redundant:
            # Build VA -> file index from this run, for per-function attribution.
            # LintResult.binding_line holds the LAST binding in the file, so
            # the header's own line travels with the index.
            va_to_result: dict[tuple[str, int], tuple[LintResult, int]] = {}
            for r in all_results:
                headers = r.headers if r.headers is not None else source_headers(r.lines)
                for keys, _flags in headers:
                    m = keys.get("MODULE", "")
                    v = keys.get("VA", "")
                    if not m or not v:
                        continue
                    with contextlib.suppress(ValueError):
                        va_to_result[m, int(v, 16)] = (r, int(keys.get("_LINE", "1")))
            # Presets: no single file; emit on a synthetic "config" result.
            if preset_redundant:
                syn = LintResult(Path("rebrew-project.toml"))
                for hit in preset_redundant:
                    syn.warning(1, "W029", f"redundant cflags preset: {hit.message()}")
                all_results.append(syn)
                if not json_output and not quiet:
                    syn.display(quiet=False)
                warning_count += len(syn.warnings)
            # Per-function redundancies: attribute per file when we can.
            unattributed: list[RedundantFunctionCflags] = []
            w029_inline: list[str] = []
            # Messages already emitted per dest: each hit used to rescan
            # dest.warnings for the same W029 text.
            w029_seen: dict[int, set[str]] = {}
            for fn_hit in fn_redundant:
                located = va_to_result.get((fn_hit.module, fn_hit.va))
                msg = fn_hit.message()
                if located is not None:
                    dest, line = located
                    key = id(dest)
                    seen = w029_seen.get(key)
                    if seen is None:
                        seen = {
                            m[len("redundant cflags: ") :]
                            if m.startswith("redundant cflags: ")
                            else m
                            for _, c, m in dest.warnings
                            if c == "W029"
                        }
                        w029_seen[key] = seen
                    if msg not in seen:
                        dest.warning(line, "W029", f"redundant cflags: {msg}")
                        seen.add(msg)
                        warning_count += 1
                        if not json_output and not quiet:
                            # Show the newly added warnings inline (the batch
                            # loop already printed these files), collected
                            # and emitted as ONE Rich print below: per-hit
                            # prints were 1600 console calls on a
                            # 400-file tree, ~27% of lint's runtime.
                            w029_inline.append(
                                f"  [bold]{untrusted_ident(dest.filepath.name)}[/bold]:{line}: "
                                f"[yellow]W029[/yellow]: redundant cflags: "
                                f"{untrusted_ident(msg)}"
                            )
                else:
                    unattributed.append(fn_hit)
            if w029_inline:
                console.print("\n".join(w029_inline), highlight=False)
            if unattributed:
                syn2 = LintResult(Path("rebrew-functions.toml"))
                for fn_hit in unattributed:
                    syn2.warning(1, "W029", f"redundant cflags: {fn_hit.message()}")
                all_results.append(syn2)
                if not json_output and not quiet:
                    syn2.display(quiet=False)
                warning_count += len(syn2.warnings)

    # W031, W033-W039: the same batch-level shape as W029: no .c file owns the
    # metadata store or the scaffold, so each finding lands on the artifact it
    # describes and the per-file loop stays untouched.
    if cfg is not None:
        if w031_store_results is None:
            cached_w031_store = cached_batch.get("w031_store") if cached_batch is not None else None
            if isinstance(cached_w031_store, list):
                w031_store_results = _deserialize_lint_results(cached_w031_store)
            else:
                w031_store_results = check_W031_metadata_store(
                    cfg, raw_docs=raw_docs, store_lint_cache=store_lint_cache
                )
        if cached_batch is not None and "w031_store" not in cached_batch:
            cached_batch["w031_store"] = _serialize_lint_results(w031_store_results)
            cache_dirty = True
        w031_prov_results: list[LintResult] | None = None
        if cached_batch is not None and metadata_directory is not None:
            cached_prov = cached_batch.get("w031_prov")
            if isinstance(cached_prov, list) and len(cached_prov) == 2:
                prov_ok = True
                for rel_file, expected_st in cached_prov[0]:
                    if _stat_tuple(metadata_directory / rel_file) != expected_st:
                        prov_ok = False
                        break
                if prov_ok:
                    w031_prov_results = _deserialize_lint_results(cached_prov[1])
        if w031_prov_results is None:
            prov_recs, prov_err = _get_provenance()
            w031_prov_results = check_W031_source_provenance(
                cfg,
                preloaded_records=prov_recs,
                preloaded_error=prov_err,
                provenance_hashes_cache=provenance_hashes_cache,
            )
            if cached_batch is not None and metadata_directory is not None and prov_err is None:
                seen_pf: set[str] = set()
                prov_stats: list[list[Any]] = []
                for rec in prov_recs or ():
                    if rec.file not in seen_pf:
                        seen_pf.add(rec.file)
                        prov_stats.append([rec.file, _stat_tuple(metadata_directory / rec.file)])
                cached_batch["w031_prov"] = [
                    prov_stats,
                    _serialize_lint_results(w031_prov_results),
                ]
                cache_dirty = True

        w034_results: list[LintResult]
        cached_w034 = cached_batch.get("w034") if cached_batch is not None else None
        if isinstance(cached_w034, list):
            w034_results = _deserialize_lint_results(cached_w034)
        else:
            w034_results = check_W034_identity_paths(
                cfg, raw_docs=raw_docs, store_lint_cache=store_lint_cache
            )
            if cached_batch is not None:
                cached_batch["w034"] = _serialize_lint_results(w034_results)
                cache_dirty = True

        w035_results: list[LintResult]
        cached_w035 = cached_batch.get("w035") if cached_batch is not None else None
        if isinstance(cached_w035, list):
            w035_results = _deserialize_lint_results(cached_w035)
        else:
            w035_results = check_W035_unknown_modules(cfg, preloaded_metadata=_get_metadata())
            if cached_batch is not None:
                cached_batch["w035"] = _serialize_lint_results(w035_results)
                cache_dirty = True

        w038_results: list[LintResult]
        cached_w038 = cached_batch.get("w038") if cached_batch is not None else None
        if isinstance(cached_w038, list):
            w038_results = _deserialize_lint_results(cached_w038)
        else:
            w038_results = check_W038_data_row_overlap(
                cfg, preloaded_data_metadata=_get_data_metadata()
            )
            if cached_batch is not None:
                cached_batch["w038"] = _serialize_lint_results(w038_results)
                cache_dirty = True

        w039_results: list[LintResult]
        cached_w039 = cached_batch.get("w039") if cached_batch is not None else None
        if isinstance(cached_w039, list):
            w039_results = _deserialize_lint_results(cached_w039)
        else:
            w039_results = check_W039_answered_missing_size(cfg, preloaded_metadata=_get_metadata())
            if cached_batch is not None:
                cached_batch["w039"] = _serialize_lint_results(w039_results)
                cache_dirty = True

        for artifact_result in (
            *w031_store_results,
            *w031_prov_results,
            *check_W031_type_metadata(cfg),
            *check_W036_stray_metadata_store(cfg),
            *w034_results,
            *w035_results,
            *w038_results,
            *w039_results,
            *_check_W033_agent_scaffold(cfg),
        ):
            all_results.append(artifact_result)
            warning_count += len(artifact_result.warnings)
            if not json_output and not quiet:
                artifact_result.display(quiet=False)

    if (
        cache_dirty
        and file_cache_path is not None
        and file_cache_env is not None
        and cached_files is not None
        and cached_batch is not None
    ):
        _save_file_lint_cache(file_cache_path, file_cache_env, cached_files, cached_batch)

    if total == 0 and not all_results:
        # Bare lint over an empty/mispointed reversed_dir checked nothing
        # (no source results and no artifact results) and exited 0, passing
        # a gate that did no work. Artifact-only runs still report above.
        error_exit(
            f"no source files to check under {reversed_dir}: refusing an empty lint verdict",
            json_mode=json_output,
        )

    if json_output:
        # --quiet keeps the counts but lists only failing files, without
        # their warnings (docs: "Suppress warnings, show errors only").
        files_out = [r.to_dict() for r in all_results if not r.passed or (r.warnings and not quiet)]
        if quiet:
            for entry in files_out:
                entry["warnings"] = []
        output = {
            "total": total,
            "passed": passed,
            "errors": error_count,
            "warnings": warning_count,
            "files": files_out,
        }
        import json
        import sys

        if "rebrew.cli" in sys.modules:
            json_print(output)
        else:
            try:
                text = json.dumps(
                    output,
                    indent=2 if sys.stdout.isatty() else None,
                    separators=None if sys.stdout.isatty() else (",", ":"),
                    allow_nan=False,
                )
            except TypeError, ValueError:
                json_print(output)
            else:
                sys.stdout.write(text + "\n")
                sys.stdout.flush()
    else:
        err_style = "red" if error_count > 0 else ""
        result_text = Text()
        result_text.append(f"\nChecked {counted(total, 'file')}: ")
        result_text.append(f"{passed:,} passed")
        result_text.append(", ")
        result_text.append(counted(error_count, "error"), style=err_style)
        result_text.append(", ")
        result_text.append(
            counted(warning_count, "warning"), style="yellow" if warning_count else ""
        )
        console.print(result_text)

        if summary:
            _print_summary(all_results)

    # Fixes write dedicated metadata through its locked writers.
    if fix and not cfg:
        console.print(
            "[yellow]warning:[/yellow] --fix needs a rebrew-project.toml; "
            "no config loaded, no metadata updated"
        )
    if fix and cfg:
        from rebrew.metadata.data import set_data_fields_batch
        from rebrew.metadata.functions import remove_fields_batch

        w029_fn_count = 0
        if fn_redundant:
            if dry_run:
                for fn_hit in fn_redundant:
                    console.print(
                        f"  would drop redundant cflags "
                        f"{untrusted_ident(fn_hit.module)} 0x{fn_hit.va:x} "
                        f"(inherited {untrusted_ident(fn_hit.inherited)})"
                    )
                w029_fn_count = len(fn_redundant)
            else:
                w029_fn_count = remove_fields_batch(
                    metadata_directory,
                    [
                        {"module": fn_hit.module, "va": fn_hit.va, "keys": ["cflags"]}
                        for fn_hit in fn_redundant
                    ],
                )
        w029_preset_count = 0
        if preset_redundant:
            if dry_run:
                for preset_hit in preset_redundant:
                    console.print(
                        f"  would drop redundant preset "
                        f"cflags_presets.{untrusted_ident(preset_hit.module)}"
                    )
            w029_preset_count = drop_redundant_presets(cfg, preset_redundant, dry_run=dry_run)
            if dry_run and w029_preset_count == 0:
                w029_preset_count = len(preset_redundant)

        section_count = 0
        if section_hits:
            if dry_run:
                for section_hit in section_hits:
                    console.print(
                        f"  would set section {untrusted_ident(section_hit.section)} "
                        f"for {untrusted_ident(section_hit.module)} "
                        f"0x{section_hit.va:x} (rebrew-data.toml)"
                    )
                section_count = len(section_hits)
            else:
                # One rebrew-data.toml rewrite for all hits, not one per symbol.
                section_updates: dict[tuple[str, int], dict[str, Any]] = {}
                for section_hit in section_hits:
                    hit_key = (section_hit.module, section_hit.va)
                    if hit_key in section_updates:
                        continue
                    # The batch already loaded this table. Reusing its row
                    # avoids a path resolve, store fingerprint and deepcopy per
                    # SECTION backfill.
                    existing = (_preloaded_data_metadata or {}).get(
                        (unicodedata.normalize("NFC", section_hit.module), section_hit.va), {}
                    )
                    if "section" in {k.lower() for k in existing}:
                        continue
                    section_updates[hit_key] = {
                        "module": section_hit.module,
                        "va": section_hit.va,
                        "fields": {"section": section_hit.section},
                        "updated_by": "lint",
                    }
                set_data_fields_batch(metadata_directory, list(section_updates.values()))
                section_count = len(section_updates)

        if not json_output:
            drop, backfill = (
                ("would drop", "would backfill") if dry_run else ("dropped", "backfilled")
            )
            parts: list[str] = []
            if w029_fn_count:
                parts.append(f"{drop} {w029_fn_count:,} redundant per-function cflags")
            if w029_preset_count:
                parts.append(f"{drop} {counted(w029_preset_count, 'redundant cflags preset')}")
            if section_count:
                parts.append(f"{backfill} {counted(section_count, 'missing SECTION')}")
            if parts:
                heading = "Dry run:" if dry_run else "[bold]Fixed:[/bold]"
                console.print(f"\n{heading} {'; '.join(parts)}")

    if error_count > 0 or (warnings_as_errors is True and warning_count > 0):
        import sys

        raise SystemExit(EXIT_MISMATCH if "rebrew.cli" in sys.modules else 1)


if __debug__ and os.environ.get("REBREW_SELFCHECK"):
    # Helper-thread W031 fold-back self-check (opt-in via REBREW_SELFCHECK=1
    # so normal CLI invocations do not pay ~89 ms of import-time mkdtemp/I/O
    # and eager metadata_rules/bindings/functions imports).
    # ``main`` submits ``check_W031_metadata_store`` on a one-worker helper
    # with private copies of ``raw_docs``/``store_lint_cache`` and folds them
    # back after the join so ``check_W034_identity_paths`` reads the same docs
    # the inline path would. A dropped fold-back re-reads the store uncached;
    # a cache primed with ``([], [])`` silences a real W034 finding. Pin
    # both: the memo dicts must equal the inline dicts, and W034 seeded
    # from them must match the inline W034 exactly (finding present).
    import shutil as _shutil
    import tempfile as _tempfile
    from types import SimpleNamespace as _SimpleNamespace

    _w031_selfcheck_dir = _tempfile.mkdtemp(prefix="rebrew-lint-w031-")
    _w031_selfcheck_root = Path(_w031_selfcheck_dir)
    try:
        (_w031_selfcheck_root / "rebrew-functions.toml").write_text(
            'format = 3\n["SERVER.0x1000"]\nfile = "/etc/passwd"\nstatus = "TYPO"\nsize = -1\n',
            encoding="utf-8",
        )
        _w031_selfcheck_cfg: Any = _SimpleNamespace(
            metadata_dir=_w031_selfcheck_root, root=_w031_selfcheck_root
        )
        _w031_inline_raw: dict[Path, Any] = {}
        _w031_inline_cache: dict[Path, Any] = {}
        _w031_inline = check_W031_metadata_store(
            _w031_selfcheck_cfg, raw_docs=_w031_inline_raw, store_lint_cache=_w031_inline_cache
        )
        _w031_helper_raw: dict[Path, Any] = {}
        _w031_helper_cache: dict[Path, Any] = {}
        _w031_helper = check_W031_metadata_store(
            _w031_selfcheck_cfg, raw_docs=_w031_helper_raw, store_lint_cache=_w031_helper_cache
        )

        def _w031_warn_sig(results: Any) -> list[tuple[int, str, str]]:
            return [(w[0], w[1], w[2]) for r in results for w in r.warnings]

        _w031_inline_sig = _w031_warn_sig(_w031_inline)
        _w031_helper_sig = _w031_warn_sig(_w031_helper)
        assert _w031_inline_sig, "W031 selfcheck produced no warnings"
        assert _w031_helper_sig == _w031_inline_sig, (
            f"W031 helper/inline diverged: helper={_w031_helper_sig!r} inline={_w031_inline_sig!r}"
        )
        assert _w031_helper_raw == _w031_inline_raw, (
            "W031 memo fold-back diverged: "
            f"helper_raw={_w031_helper_raw!r} inline_raw={_w031_inline_raw!r} "
            f"helper_cache={_w031_helper_cache!r} inline_cache={_w031_inline_cache!r}"
        )
        assert _w031_helper_cache == _w031_inline_cache, (
            "W031 memo fold-back diverged: "
            f"helper_raw={_w031_helper_raw!r} inline_raw={_w031_inline_raw!r} "
            f"helper_cache={_w031_helper_cache!r} inline_cache={_w031_inline_cache!r}"
        )
        _w034_inline_sig = _w031_warn_sig(
            check_W034_identity_paths(
                _w031_selfcheck_cfg, raw_docs=_w031_inline_raw, store_lint_cache=_w031_inline_cache
            )
        )
        _w034_helper_sig = _w031_warn_sig(
            check_W034_identity_paths(
                _w031_selfcheck_cfg, raw_docs=_w031_helper_raw, store_lint_cache=_w031_helper_cache
            )
        )
        assert _w034_inline_sig, "W034 selfcheck produced no warnings"
        assert _w034_helper_sig == _w034_inline_sig, (
            f"W034 fold-back diverged: helper={_w034_helper_sig!r} inline={_w034_inline_sig!r}"
        )
    finally:
        # A failed assert (or check raising) must not orphan the mkdtemp dir:
        # an embedder catching the ImportError and retrying would accumulate
        # one per attempt, outside every swept cache base.
        _shutil.rmtree(_w031_selfcheck_dir, ignore_errors=True)
    del (
        _shutil,
        _tempfile,
        _SimpleNamespace,
        _w031_selfcheck_dir,
        _w031_selfcheck_root,
        _w031_selfcheck_cfg,
        _w031_inline_raw,
        _w031_inline_cache,
        _w031_inline,
        _w031_helper_raw,
        _w031_helper_cache,
        _w031_helper,
        _w031_inline_sig,
        _w031_helper_sig,
        _w034_inline_sig,
        _w034_helper_sig,
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.lint.cli import main_entry as _cli_main_entry

    _cli_main_entry()


if __name__ == "__main__":
    main_entry()
