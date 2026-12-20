"""Match prebuilt static archives, object files, or upstream library sources against a target binary.

Provides ``rebrew match-lib`` for bulk library identification and verification:
- Extracts object members from static archives (``.a``) using a built-in Unix ``ar``
  reader, or accepts individual ``.o``/``.obj`` files directly.
- Alternatively compiles ``.c``/``.cpp`` translation units from ``--source-dir``
  using the project's configured toolchain overlay, with optional ``--flag-grid``
  probing across ``{-O0, -O2, -O3, -O3 -DNDEBUG, -Os} x {"", -fPIC} x {"", -fno-exceptions}``
  to auto-detect winning per-library ``cflags``.
- Compares each object symbol against the target binary via
  :func:`rebrew.matcher.parsers.parse_obj_symbol_and_relocs` and
  :func:`rebrew.compare.coff_reloc.smart_reloc_compare` (matching by symbol name
  when available, or uniquely by relocation-normalized bytes/size on stripped
  binaries).
- Optionally writes verified ``kind = "LIBRARY"`` entries into
  ``rebrew-functions.toml`` via ``--apply`` without clobbering existing entries.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Annotated, Any
lazy import itertools
lazy import shlex
lazy import tempfile

import typer

from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.catalog import cached_function_list
lazy from rebrew.compare.coff_reloc import smart_reloc_compare
lazy from rebrew.compiler.compile import compile_to_obj
lazy from rebrew.config import ProjectConfig
lazy from rebrew.formats.binary_loader import decode_binary_name, extract_raw_bytes, load_binary
lazy from rebrew.matcher.parsers import parse_obj_symbol_and_relocs
lazy from rebrew.metadata.functions import load_metadata, update_statuses_batch
lazy from rebrew.utils import TerminalTable, untrusted_ident, untrusted_text
lazy from rebrew.workspace.names import is_placeholder_name

_AR_MAGIC = b"!<arch>\n"
_OBJ_MAGICS = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\x4c\x01", b"\x64\x86")
_ARM_MAPPING_SYM_RE = re.compile(r"^\$[atdx](\.|$)")
_OPT_FLAG_RE = re.compile(r"^-O[0123szg]?$")
_GCC_CLONE_SUFFIX_RE = re.compile(r"(?:\.(?:part|isra|constprop|cold)\.\d+)+$")

DEFAULT_OPT_LEVELS: tuple[str, ...] = ("-O0", "-O2", "-O3", "-O3 -DNDEBUG", "-Os")
DEFAULT_PIC_FLAGS: tuple[str, ...] = ("", "-fPIC")
DEFAULT_EXC_FLAGS: tuple[str, ...] = ("", "-fno-exceptions")


def _resolve_include_dirs(include_dirs: list[str] | None) -> list[str] | None:
    """Resolve relative ``-I`` / ``--include`` paths against CWD before compiling in a tempdir."""
    if not include_dirs:
        return include_dirs
    return [str(Path(d).resolve()) for d in include_dirs]


app = typer.Typer(
    help="Match prebuilt archives, objects, or library sources against the target binary.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew match-lib --archive libc_nano.a --note 'newlib 10.3' --dry-run\n\n"
        "  rebrew match-lib --archive libgcc.a --apply --note 'libgcc 10.3.1'\n\n"
        "  rebrew match-lib --source-dir vendor/zlib --flag-grid --json\n"
    ),
)


@dataclass(frozen=True, slots=True)
class TargetFunction:
    """A candidate function in the target binary."""

    va: int
    size: int
    name: str
    raw_bytes: bytes


@dataclass(frozen=True, slots=True)
class LibraryMatch:
    """A verified match between a library object symbol and a target binary function."""

    va: int
    size: int
    symbol: str
    target_name: str
    status: str  # "EXACT" or "RELOC"
    member: str
    match_mode: str  # "symbol" or "bytes"
    cflags: str = ""
    reloc_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize this match for JSON output."""
        return {
            "va": f"0x{self.va:08X}",
            "size": self.size,
            "symbol": self.symbol,
            "target_name": self.target_name,
            "status": self.status,
            "member": self.member,
            "match_mode": self.match_mode,
            "cflags": self.cflags,
            "reloc_count": self.reloc_count,
        }


@dataclass(frozen=True, slots=True)
class FlagGridResult:
    """Probe outcome for one candidate cflags combination in ``--flag-grid``."""

    cflags: str
    matched: int
    exact: int
    reloc: int
    matched_bytes: int
    compiled: int
    failed: int

    def score(self) -> tuple[int, int, int]:
        """Return ranking tuple ``(matched, exact, matched_bytes)``."""
        return (self.matched, self.exact, self.matched_bytes)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this flag-grid result for JSON output."""
        return asdict(self)


def extract_ar_members(archive_path: Path, dest_dir: Path) -> list[Path]:
    """Extract object members from a Unix ``ar`` archive (or return a single ``.o`` file).

    Handles GNU symbol tables (``/``), GNU long filename tables (``//``),
    GNU extended names (``/offset``), BSD extended names (``#1/len``), and
    2-byte member alignment padding without requiring an external ``ar`` binary.
    """
    path = Path(archive_path)
    if not path.is_file():
        raise FileNotFoundError(f"Archive or object not found: {path}")

    data = path.read_bytes()
    if not data.startswith(_AR_MAGIC):
        # Treat as a standalone object file.
        return [path]

    dest_dir.mkdir(parents=True, exist_ok=True)
    pos = len(_AR_MAGIC)
    n = len(data)
    gnu_strtab = b""
    extracted: list[Path] = []
    idx = 0

    while pos + 60 <= n:
        header = data[pos : pos + 60]
        if header[58:60] != b"`\n":
            raise ValueError(f"Malformed ar member header at offset {pos} in {path}")
        raw_name = header[0:16].decode("ascii", errors="replace")
        size_str = header[48:58].decode("ascii", errors="replace").strip()
        try:
            member_size = int(size_str)
        except ValueError as exc:
            raise ValueError(
                f"Invalid ar member size {size_str!r} at offset {pos} in {path}"
            ) from exc

        body_start = pos + 60
        body_end = body_start + member_size
        if body_end > n:
            raise ValueError(f"Truncated ar member at offset {pos} in {path}")
        body = data[body_start:body_end]
        pos = body_end + (member_size & 1)

        stripped = raw_name.strip()
        if stripped in ("/", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED"):
            continue
        if stripped == "//":
            gnu_strtab = body
            continue

        member_name: str
        if stripped.startswith("#1/"):
            name_len = int(stripped[3:])
            member_name = body[:name_len].rstrip(b"\x00").decode("utf-8", errors="replace")
            body = body[name_len:]
        elif stripped.startswith("/") and stripped[1:].isdigit():
            off = int(stripped[1:])
            end_slash = gnu_strtab.find(b"/\n", off)
            if end_slash < 0:
                end_slash = gnu_strtab.find(b"\n", off)
            if end_slash < 0:
                end_slash = len(gnu_strtab)
            member_name = gnu_strtab[off:end_slash].rstrip(b"/").decode("utf-8", errors="replace")
        else:
            member_name = stripped.rstrip("/")

        is_obj = member_name.endswith((".o", ".obj")) or any(
            body.startswith(magic) for magic in _OBJ_MAGICS
        )
        if not is_obj or not body:
            continue

        safe_base = re.sub(r"[^A-Za-z0-9._-]", "_", Path(member_name).name or f"member_{idx}.o")
        out_path = dest_dir / f"{idx:04d}_{safe_base}"
        out_path.write_bytes(body)
        extracted.append(out_path)
        idx += 1

    return extracted


def list_obj_defined_functions(obj_path: Path) -> list[str]:
    """Return defined function symbol names present in an ELF/COFF/Mach-O object file."""
    from rebrew.formats.binary_loader import lief

    path_str = str(obj_path)
    try:
        with obj_path.open("rb") as f:
            magic = f.read(4)
    except OSError:
        return []

    names: list[str] = []
    seen: set[str] = set()

    if magic == b"\x7fELF":
        elf = lief.ELF.parse(path_str)
        if elf is None:
            return []
        exec_flag = int(lief.ELF.Section.FLAGS.EXECINSTR)
        for sym in elf.symtab_symbols:
            name = decode_binary_name(sym.name) or ""
            if not name or name in seen:
                continue
            if _ARM_MAPPING_SYM_RE.match(name) or name.startswith(".L"):
                continue
            if sym.shndx == 0 or sym.section is None:
                continue
            if not (int(sym.section.flags) & exec_flag):
                continue
            if sym.type not in (lief.ELF.Symbol.TYPE.FUNC, lief.ELF.Symbol.TYPE.NOTYPE):
                continue
            if sym.size == 0 and sym.type != lief.ELF.Symbol.TYPE.FUNC:
                continue
            seen.add(name)
            names.append(name)
        return names

    binary = lief.parse(path_str)
    if binary is None:
        return []
    for sym in getattr(binary, "symbols", []):
        name = getattr(sym, "name", "") or ""
        if not name or name in seen or name.startswith("."):
            continue
        if getattr(sym, "size", 0) > 0 or getattr(sym, "value", 0) >= 0:
            seen.add(name)
            names.append(name)
    return names


def _build_fast_byte_reader(binary_path: Path) -> Any:
    """Build a fast in-memory VA->bytes slicer for *binary_path*, falling back to ``extract_raw_bytes``."""
    info = load_binary(binary_path)
    raw = info.data
    sections = []
    for sec in info.sections.values():
        if sec.raw_size > 0:
            sections.append((sec.va, sec.va + sec.raw_size, sec.file_offset))

    def _read(va: int, size: int) -> bytes:
        if size <= 0:
            return b""
        for start, end, file_off in sections:
            if start <= va and va + size <= end:
                off = file_off + (va - start)
                return raw[off : off + size]
        try:
            return extract_raw_bytes(binary_path, va, size) or b""
        except Exception:
            return b""

    return _read


def load_target_functions(cfg: ProjectConfig) -> list[TargetFunction]:
    """Load target binary functions (from ELF ``.symtab`` and/or ``cached_function_list``)."""
    from rebrew.formats.binary_loader import lief

    bin_path = cfg.target_binary
    if not bin_path.exists():
        raise FileNotFoundError(f"Target binary not found: {bin_path}")

    read_bytes = _build_fast_byte_reader(bin_path)
    by_va: dict[int, tuple[int, str]] = {}

    # 1. Seed from rebrew-functions.toml metadata rows for this target module.
    meta = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    for (mod, va), entry in meta.items():
        if mod != cfg.module:
            continue
        size = int(entry.get("size", 0) or 0)
        name = str(entry.get("symbol") or entry.get("name") or f"fcn_{va:08x}")
        if va > 0 and size > 0:
            by_va[va] = (size, name)

    # 2. Seed from cached function inventory (e.g. Ghidra/intake function list).
    for fn in cached_function_list(cfg) or []:
        va = int(fn.get("va", 0))
        size = int(fn.get("size", 0))
        name = str(fn.get("name", "") or f"fcn_{va:08x}")
        if va > 0 and size > 0 and va not in by_va:
            by_va[va] = (size, name)

    # 3. Enrich / populate from ELF symtab when unstripped.
    with bin_path.open("rb") as f:
        is_elf = f.read(4) == b"\x7fELF"
    if is_elf:
        elf = lief.ELF.parse(str(bin_path))
        if elf is not None:
            is_arm = elf.header.machine_type == lief.ELF.ARCH.ARM
            for sym in elf.symtab_symbols:
                if sym.type != lief.ELF.Symbol.TYPE.FUNC:
                    continue
                if sym.size <= 0 or sym.value == 0:
                    continue
                va = int(sym.value) & ~1 if is_arm else int(sym.value)
                name = decode_binary_name(sym.name) or f"fcn_{va:08x}"
                existing = by_va.get(va)
                if existing is None or existing[1].startswith(("fcn_", "sub_", "FUN_")):
                    by_va[va] = (int(sym.size), name)

    funcs: list[TargetFunction] = []
    for va, (size, name) in sorted(by_va.items()):
        code = read_bytes(va, size)
        if len(code) == size:
            funcs.append(TargetFunction(va=va, size=size, name=name, raw_bytes=code))
    return funcs


def build_flag_grid(
    base_cflags: str,
    *,
    opt_levels: tuple[str, ...] = DEFAULT_OPT_LEVELS,
    pic_flags: tuple[str, ...] = DEFAULT_PIC_FLAGS,
    exc_flags: tuple[str, ...] = DEFAULT_EXC_FLAGS,
) -> list[str]:
    """Generate candidate compiler flag strings over ``opt_levels x pic_flags x exc_flags``.

    Any existing ``-O*`` token in *base_cflags* is replaced by the grid's
    optimization flag so the probed optimization level takes effect.
    """
    base_tokens = [tok for tok in shlex.split(base_cflags) if not _OPT_FLAG_RE.match(tok)]
    combos: list[str] = []
    seen: set[str] = set()
    for opt, pic, exc in itertools.product(opt_levels, pic_flags, exc_flags):
        tokens = list(base_tokens)
        if opt:
            for tok in shlex.split(opt):
                if tok not in tokens:
                    tokens.append(tok)
        if pic and pic not in tokens:
            tokens.append(pic)
        if exc and exc not in tokens:
            tokens.append(exc)
        rendered = " ".join(tokens)
        if rendered not in seen:
            seen.add(rendered)
            combos.append(rendered)
    return combos


def _compare_bytes_against_target(
    obj_bytes: bytes,
    reloc_offsets: dict[int, str] | None,
    typed_records: list[Any],
    tf: TargetFunction,
    name_to_va: dict[str, int],
    *,
    sorted_offsets: list[int] | None = None,
) -> tuple[str | None, int]:
    """Compare *obj_bytes* against *tf*; return ``('EXACT'|'RELOC'|None, reloc_count)``."""
    if len(obj_bytes) != len(tf.raw_bytes) or not obj_bytes:
        return None, 0
    if obj_bytes == tf.raw_bytes:
        return "EXACT", 0

    reloc_count = len(reloc_offsets) if reloc_offsets else len(typed_records)
    if reloc_count == 0:
        return None, 0

    # Use typed records when available and all targets are resolvable, otherwise mask by
    # offset list so stripped binaries (whose callees are unnamed) still verify every
    # non-relocated instruction byte strictly.
    if typed_records and name_to_va:
        matched, _mc, _tot, valid, invalid = smart_reloc_compare(
            obj_bytes,
            tf.raw_bytes,
            typed_records,
            name_to_va,
            section_va=tf.va,
        )
        if matched and not invalid:
            return "RELOC", len(valid)

    offsets = (
        sorted_offsets
        if sorted_offsets is not None
        else (sorted(reloc_offsets.keys()) if reloc_offsets else [r.offset for r in typed_records])
    )
    matched, _mc, _tot, valid, invalid = smart_reloc_compare(
        obj_bytes,
        tf.raw_bytes,
        offsets,
        None,
        section_va=tf.va,
    )
    if matched and not invalid:
        return "RELOC", len(valid)
    return None, 0


def match_object_files(
    obj_paths: list[Path],
    target_funcs: list[TargetFunction],
    *,
    min_stripped_size: int = 8,
    cflags: str = "",
) -> list[LibraryMatch]:
    """Match defined symbols in *obj_paths* against *target_funcs*."""
    by_name: dict[str, list[TargetFunction]] = {}
    by_clone_base: dict[str, list[TargetFunction]] = {}
    by_size: dict[int, list[TargetFunction]] = {}
    name_to_va: dict[str, int] = {}
    for tf in target_funcs:
        by_name.setdefault(tf.name, []).append(tf)
        stripped = tf.name.lstrip("_")
        if stripped != tf.name:
            by_name.setdefault(stripped, []).append(tf)
        clone_base = _GCC_CLONE_SUFFIX_RE.sub("", tf.name)
        if clone_base != tf.name:
            by_clone_base.setdefault(clone_base, []).append(tf)
        # Only stripped / unnamed target functions enter the byte-only size
        # fallback: on unstripped targets whose real symbol names are known,
        # scanning by_size for unmatched C++ inlines/templates causes a 100x
        # slowdown and cross-symbol false positives.
        if is_placeholder_name(tf.name):
            by_size.setdefault(tf.size, []).append(tf)
        name_to_va[tf.name] = tf.va

    matched_vas: dict[int, LibraryMatch] = {}

    def _record_hit(hit: LibraryMatch) -> None:
        prev = matched_vas.get(hit.va)
        # Prefer EXACT over RELOC, and symbol match over byte match.
        if prev is None or (prev.status != "EXACT" and hit.status == "EXACT"):
            matched_vas[hit.va] = hit

    for obj_path in obj_paths:
        symbols = list_obj_defined_functions(obj_path)
        for sym in symbols:
            obj_bytes, reloc_offsets, typed_records = parse_obj_symbol_and_relocs(obj_path, sym)
            if not obj_bytes:
                continue

            sorted_offsets = (
                sorted(reloc_offsets.keys())
                if reloc_offsets
                else ([r.offset for r in typed_records] if typed_records else [])
            )

            # 1. Prefer exact symbol-name match (unstripped targets), including
            #    all VAs that share the same static/local/COMDAT symbol name and
            #    GCC IPA clone variants (.part.N / .isra.N / .constprop.N / .cold.N).
            name_candidates: list[TargetFunction] = []
            seen_cand_vas: set[int] = set()
            for group in (by_name.get(sym), by_name.get(sym.lstrip("_"))):
                if group:
                    for tf in group:
                        if tf.va not in seen_cand_vas:
                            seen_cand_vas.add(tf.va)
                            name_candidates.append(tf)
            sym_clone_base = _GCC_CLONE_SUFFIX_RE.sub("", sym)
            if sym_clone_base != sym:
                for tf in by_clone_base.get(sym_clone_base, ()):
                    if tf.va not in seen_cand_vas:
                        seen_cand_vas.add(tf.va)
                        name_candidates.append(tf)

            matched_any = False
            for tf in name_candidates:
                status, rcount = _compare_bytes_against_target(
                    obj_bytes,
                    reloc_offsets,
                    typed_records,
                    tf,
                    name_to_va,
                    sorted_offsets=sorted_offsets,
                )
                if status is not None:
                    matched_any = True
                    _record_hit(
                        LibraryMatch(
                            va=tf.va,
                            size=tf.size,
                            symbol=sym,
                            target_name=tf.name,
                            status=status,
                            member=obj_path.name,
                            match_mode="symbol",
                            cflags=cflags,
                            reloc_count=rcount,
                        )
                    )

            # 2. Fallback to size + relocation-normalized byte match (stripped targets).
            reloc_n = len(reloc_offsets) if reloc_offsets else len(typed_records)
            unmasked_bytes = len(obj_bytes) - 4 * reloc_n
            if (
                not matched_any
                and len(obj_bytes) >= min_stripped_size
                and unmasked_bytes >= min_stripped_size
            ):
                size_candidates = by_size.get(len(obj_bytes), [])
                byte_hits: list[tuple[TargetFunction, str, int]] = []
                for tf in size_candidates:
                    status, rcount = _compare_bytes_against_target(
                        obj_bytes,
                        reloc_offsets,
                        typed_records,
                        tf,
                        name_to_va,
                        sorted_offsets=sorted_offsets,
                    )
                    if status is not None:
                        byte_hits.append((tf, status, rcount))
                        if len(byte_hits) > 1:
                            # Ambiguous: only a unique byte match is accepted.
                            break
                if len(byte_hits) == 1:
                    tf, status, rcount = byte_hits[0]
                    _record_hit(
                        LibraryMatch(
                            va=tf.va,
                            size=tf.size,
                            symbol=sym,
                            target_name=tf.name,
                            status=status,
                            member=obj_path.name,
                            match_mode="bytes",
                            cflags=cflags,
                            reloc_count=rcount,
                        )
                    )

    return sorted(matched_vas.values(), key=lambda m: m.va)


def collect_source_files(source_dir: Path) -> list[Path]:
    """Return sorted ``.c``/``.cc``/``.cpp``/``.cxx`` translation units under *source_dir*."""
    if source_dir.is_file():
        return [source_dir]
    exts = {".c", ".cc", ".cpp", ".cxx"}
    return sorted(p for p in source_dir.rglob("*") if p.is_file() and p.suffix.lower() in exts)


def _resolve_tu_toolchain(cfg: ProjectConfig, src: Path, toolchain: str | None) -> str | None:
    """Resolve toolchain profile for *src*, preferring a sibling ``-g++`` profile for C++ TUs."""
    if toolchain:
        return toolchain
    if src.suffix.lower() in {".cc", ".cpp", ".cxx"}:
        profile = getattr(cfg, "compiler_profile", "") or ""
        if profile.endswith("-gcc"):
            candidate = profile[:-4] + "-g++"
            from rebrew.compiler.toolchain import get_toolchain

            try:
                if get_toolchain(candidate) is not None:
                    return candidate
            except KeyError, ValueError, OSError:
                return None
    return None


def _compile_sources_with_flags(
    cfg: ProjectConfig,
    source_files: list[Path],
    cflags: str,
    workdir: Path,
    *,
    toolchain: str | None = None,
    extra_include_dirs: list[str] | None = None,
    verbose: bool = False,
    errors_out: list[tuple[str, str]] | None = None,
) -> tuple[list[Path], int]:
    """Compile *source_files* with *cflags*; return ``(compiled_objs, failed_count)``."""
    workdir.mkdir(parents=True, exist_ok=True)
    resolved_includes = _resolve_include_dirs(extra_include_dirs)
    objs: list[Path] = []
    failed = 0
    for idx, src in enumerate(source_files):
        obj_name = f"lib_{idx:04d}_{src.stem}.o"
        tu_tc = _resolve_tu_toolchain(cfg, src, toolchain)
        obj_path, err = compile_to_obj(
            cfg,
            src,
            cflags,
            workdir,
            use_cache=True,
            obj_name=obj_name,
            toolchain=tu_tc,
            extra_include_dirs=resolved_includes,
        )
        if obj_path is not None and Path(obj_path).is_file():
            objs.append(Path(obj_path))
        else:
            failed += 1
            diag = (err or "").strip() or "compilation failed (no stderr)"
            if errors_out is not None:
                errors_out.append((str(src), diag))
            elif verbose:
                console.print(f"[yellow]compile failed[/yellow] ({src.name}): {diag}")
    return objs, failed


def probe_flag_grid(
    cfg: ProjectConfig,
    source_files: list[Path],
    target_funcs: list[TargetFunction],
    *,
    base_cflags: str | None = None,
    toolchain: str | None = None,
    seed_limit: int = 3,
    min_stripped_size: int = 8,
    extra_include_dirs: list[str] | None = None,
    verbose: bool = False,
) -> tuple[str, list[FlagGridResult]]:
    """Probe compiler flag combinations on seed TUs and return ``(winning_cflags, results)``."""
    effective_base = base_cflags if base_cflags is not None else (cfg.cflags or "")
    has_cpp = any(p.suffix.lower() in {".cc", ".cpp", ".cxx"} for p in source_files)
    resolved_includes = _resolve_include_dirs(extra_include_dirs)
    grid = build_flag_grid(
        effective_base,
        exc_flags=DEFAULT_EXC_FLAGS if has_cpp else ("",),
    )
    seeds = source_files[: max(1, seed_limit)]
    results: list[FlagGridResult] = []

    with tempfile.TemporaryDirectory(prefix="rebrew-flag-grid-") as tmp:
        tmp_root = Path(tmp)
        for idx, combo in enumerate(grid):
            combo_dir = tmp_root / f"combo_{idx:02d}"
            combo_dir.mkdir(parents=True, exist_ok=True)
            objs, failed = _compile_sources_with_flags(
                cfg,
                seeds,
                combo,
                combo_dir,
                toolchain=toolchain,
                extra_include_dirs=resolved_includes,
                verbose=verbose,
            )
            matches = match_object_files(
                objs, target_funcs, min_stripped_size=min_stripped_size, cflags=combo
            )
            exact = sum(1 for m in matches if m.status == "EXACT")
            reloc = len(matches) - exact
            matched_bytes = sum(m.size for m in matches)
            results.append(
                FlagGridResult(
                    cflags=combo,
                    matched=len(matches),
                    exact=exact,
                    reloc=reloc,
                    matched_bytes=matched_bytes,
                    compiled=len(objs),
                    failed=failed,
                )
            )

    best = max(results, key=lambda r: (r.score(), r.compiled))
    return best.cflags, results


def apply_library_matches(
    cfg: ProjectConfig,
    matches: list[LibraryMatch],
    *,
    note: str = "",
) -> tuple[int, int]:
    """Write verified ``LIBRARY`` entries to ``rebrew-functions.toml`` without clobbering existing rows.

    Returns ``(applied_count, skipped_existing_count)``.
    """
    existing = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    module = cfg.module
    updates: list[dict[str, Any]] = []
    skipped_existing = 0

    for m in matches:
        row = existing.get((module, m.va), {})
        # Never clobber an already-matched function or a row bound to user source.
        if row and (
            row.get("file")
            or (
                row.get("kind") not in (None, "", "LIBRARY")
                and row.get("status") in ("EXACT", "RELOC")
            )
            or row.get("status") in ("EXACT", "RELOC")
        ):
            skipped_existing += 1
            continue

        fields: dict[str, Any] = {
            "size": m.size,
        }
        if note:
            fields["note"] = note
        if m.cflags:
            fields["cflags"] = m.cflags

        updates.append(
            {
                "module": module,
                "va": m.va,
                "new_status": m.status,
                "updated_by": "match",
                "fields": fields,
                "identity": {"name": m.symbol, "kind": "LIBRARY", "symbol": m.symbol},
                "overwrite_name": False,
            }
        )

    if not updates:
        return 0, skipped_existing
    applied = update_statuses_batch(cfg.metadata_dir, updates)
    return applied, skipped_existing


@app.callback(invoke_without_command=True)
def main(
    archive: Annotated[
        list[Path] | None,
        typer.Option(
            "--archive",
            "-a",
            help="Prebuilt static archive (.a) or object file (.o/.obj) to match (repeatable).",
        ),
    ] = None,
    source_dir: Annotated[
        Path | None,
        typer.Option(
            "--source-dir",
            "-s",
            help="Upstream library source directory (or single .c/.cpp file) to compile and match.",
        ),
    ] = None,
    flag_grid: Annotated[
        bool,
        typer.Option(
            "--flag-grid",
            help="Probe {-O0, -O2, -O3, -O3 -DNDEBUG, -Os} x {'', -fPIC} x {'', -fno-exceptions} on seed files to auto-detect winning cflags.",
        ),
    ] = False,
    seed_limit: Annotated[
        int,
        typer.Option(
            "--seed-limit",
            help="Maximum seed translation units compiled per combo during --flag-grid probing.",
            min=1,
        ),
    ] = 3,
    include: Annotated[
        list[str] | None,
        typer.Option(
            "--include",
            "-I",
            help="Additional include directory for --source-dir compilation (repeatable).",
        ),
    ] = None,
    cflags: Annotated[
        str | None,
        typer.Option(
            "--cflags",
            help="Override base compiler flags for --source-dir compilation.",
        ),
    ] = None,
    toolchain: Annotated[
        str | None,
        typer.Option(
            "--toolchain",
            help="Override compiler toolchain profile for --source-dir compilation.",
        ),
    ] = None,
    note: Annotated[
        str,
        typer.Option(
            "--note",
            help="Library name/version note to record on matched LIBRARY metadata entries.",
        ),
    ] = "",
    min_size: Annotated[
        int,
        typer.Option(
            "--min-size",
            help="Minimum function byte size for stripped (byte-only) matching.",
            min=1,
        ),
    ] = 8,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output results as JSON"),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview changes without writing"),
    ] = False,
    apply: Annotated[
        bool,
        typer.Option(
            "--apply",
            help="Write verified LIBRARY matches into rebrew-functions.toml without clobbering existing entries.",
        ),
    ] = False,
    target: str | None = TargetOption,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            "-v",
            help="Show per-TU compiler stderr diagnostics when --source-dir files fail to compile.",
        ),
    ] = False,
) -> None:
    """Match prebuilt archives/objects or upstream library sources against the target binary."""
    if not archive and source_dir is None:
        error_exit(
            "Provide at least one --archive (.a/.o) or --source-dir path.",
            json_mode=json_output,
        )
    if apply and dry_run:
        error_exit("--apply and --dry-run are mutually exclusive.", json_mode=json_output)

    cfg = require_config(target=target, json_mode=json_output)
    try:
        target_funcs = load_target_functions(cfg)
    except (FileNotFoundError, OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)

    matches: list[LibraryMatch] = []
    grid_results: list[FlagGridResult] = []
    winning_cflags = cflags if cflags is not None else (cfg.cflags or "")
    compiled_count = 0
    failed_count = 0
    compile_errors: list[tuple[str, str]] = []
    resolved_includes = _resolve_include_dirs(include)

    with tempfile.TemporaryDirectory(prefix="rebrew-match-lib-") as tmp:
        tmp_path = Path(tmp)
        obj_paths: list[Path] = []

        if archive:
            for idx, arch in enumerate(archive):
                try:
                    members = extract_ar_members(arch, tmp_path / f"ar_{idx}")
                except (FileNotFoundError, ValueError, OSError) as exc:
                    error_exit(str(exc), json_mode=json_output)
                obj_paths.extend(members)
            matches.extend(
                match_object_files(
                    obj_paths,
                    target_funcs,
                    min_stripped_size=min_size,
                    cflags="",
                )
            )

        if source_dir is not None:
            if not source_dir.exists():
                error_exit(f"Source path not found: {source_dir}", json_mode=json_output)
            src_files = collect_source_files(source_dir)
            if not src_files:
                error_exit(
                    f"No .c/.cpp source files found under: {source_dir}",
                    json_mode=json_output,
                )
            if flag_grid:
                winning_cflags, grid_results = probe_flag_grid(
                    cfg,
                    src_files,
                    target_funcs,
                    base_cflags=cflags,
                    toolchain=toolchain,
                    seed_limit=seed_limit,
                    min_stripped_size=min_size,
                    extra_include_dirs=resolved_includes,
                    verbose=verbose and not json_output,
                )
            src_objs, failed_count = _compile_sources_with_flags(
                cfg,
                src_files,
                winning_cflags,
                tmp_path / "src_objs",
                toolchain=toolchain,
                extra_include_dirs=resolved_includes,
                verbose=verbose and not json_output,
                errors_out=compile_errors if verbose else None,
            )
            compiled_count = len(src_objs)
            src_matches = match_object_files(
                src_objs,
                target_funcs,
                min_stripped_size=min_size,
                cflags=winning_cflags,
            )
            # Merge by VA, preserving EXACT over RELOC.
            merged: dict[int, LibraryMatch] = {m.va: m for m in matches}
            for m in src_matches:
                prev = merged.get(m.va)
                if prev is None or (prev.status != "EXACT" and m.status == "EXACT"):
                    merged[m.va] = m
            matches = sorted(merged.values(), key=lambda m: m.va)

    applied = 0
    skipped_existing = 0
    if apply and not dry_run:
        applied, skipped_existing = apply_library_matches(cfg, matches, note=note)

    exact_count = sum(1 for m in matches if m.status == "EXACT")
    reloc_count = len(matches) - exact_count
    total_bytes = sum(m.size for m in matches)

    if json_output:
        payload: dict[str, Any] = {
            "target": cfg.module,
            "target_functions": len(target_funcs),
            "matched": len(matches),
            "exact": exact_count,
            "reloc": reloc_count,
            "matched_bytes": total_bytes,
            "note": note,
            "applied": applied,
            "skipped_existing": skipped_existing,
            "dry_run": dry_run or not apply,
            "matches": [m.to_dict() for m in matches],
        }
        if source_dir is not None:
            payload["winning_cflags"] = winning_cflags
            payload["compiled"] = compiled_count
            payload["failed"] = failed_count
            if verbose and compile_errors:
                payload["compile_errors"] = [
                    {"source": src, "error": err} for src, err in compile_errors
                ]
        if grid_results:
            payload["flag_grid"] = [r.to_dict() for r in grid_results]
        json_print(payload)
        return

    console.print(
        f"\n[bold]match-lib[/bold] ({cfg.module}): "
        f"{len(matches)} matched ({exact_count} EXACT, {reloc_count} RELOC, "
        f"{total_bytes} bytes)"
    )
    if grid_results:
        console.print(f"Winning cflags: [cyan]{winning_cflags}[/cyan]")
    if verbose and compile_errors:
        for src_path, diag in compile_errors:
            console.print(
                f"[yellow]compile failed[/yellow] ({untrusted_ident(Path(src_path).name)}): {untrusted_text(diag)}"
            )
    if apply and not dry_run:
        console.print(
            f"Applied [green]{applied}[/green] LIBRARY entries to rebrew-functions.toml "
            f"(skipped {skipped_existing} existing)."
        )
    elif matches:
        console.print("[dim]Dry-run: pass --apply to record LIBRARY entries.[/dim]")

    if matches:
        table = TerminalTable(show_header=True, header_style="bold")
        table.add_column("VA", style="cyan")
        table.add_column("Size", justify="right")
        table.add_column("Status")
        table.add_column("Mode", style="dim")
        table.add_column("Symbol")
        table.add_column("Member", style="dim")
        for m in matches[:100]:
            table.add_row(
                f"0x{m.va:08X}",
                str(m.size),
                m.status,
                m.match_mode,
                m.symbol,
                m.member,
            )
        console.print(table)
        if len(matches) > 100:
            console.print(
                f"[dim]... and {len(matches) - 100} more (use --json for full list).[/dim]"
            )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
