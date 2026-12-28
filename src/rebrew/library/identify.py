"""Combined library-identification pass.

Runs the three existing identification backends against the target binary
and writes new ``library_*.h`` entries for uncovered functions, so CRT/zlib
library code is marked without manual triage:

1. **CRT source matching** (``crt_match``) — strongest: a reference source
   match carries a module and a confidence score.
2. **FLIRT** (``flirt``) — library function names from ``.sig``/``.pat``
   signatures (ambiguous matches are skipped, never guessed).
3. **IAT import stubs** (``rebrew.formats.import_table.find_import_stubs``). ``jmp [IAT]``
   thunks whose target API is the function identity.

Candidates are merged by VA with provenance ranking (CRT > FLIRT > import)
and only VAs with no existing FUNCTION/LIBRARY annotation are written, so the
command is safe to re-run (idempotent) and never overwrites a decompiled
function.  High-confidence CRT matches also get their ``SOURCE`` metadata
written (same rule as ``rebrew library crt-match --fix-source``).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
lazy import math
lazy import re
lazy from collections.abc import Iterator
lazy from pathlib import Path, PureWindowsPath
lazy from typing import Any

import typer

from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    print_truncated_if,
    require_config,
    select_output_fields,
    untrusted_ident,
)
lazy from rebrew.library.flirt import unstated_marks
lazy from rebrew.source.c_rename import c_name_from_symbol
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.utils import (
    atomic_write_text,
    counted,
    error_text,
    floor_places,
    fold_ident,
    library_header_name,
    library_module_token,
    older_library_module,
    pe_name_token,
    publish_new_file,
    try_parse_int,
)

app = typer.Typer(
    help="Identify library functions (FLIRT + imports + CRT) into library_*.h.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew library identify  # Identify and write library entries\n\n"
        "  rebrew library identify --dry-run  # Preview without writing\n\n"
        "  rebrew library identify --json\n\n"
        "  rebrew library identify --offset 20 --limit 10 --json\n\n"
        "[dim]Records LIBRARY rows in rebrew-functions.toml and keeps a "
        "library_<module>.h so the scan can find them. Existing bindings are preserved. "
        "With --build-sigs, a dry run still writes signature artifacts. "
        "--offset/--limit page the candidate listing only; writes still cover every hit.[/dim]"
    ),
)

#: CRT API name prefixes → MSVCRT module (used when the backend does not
#: carry a module, i.e. FLIRT hits and import stubs).
_CRT_PREFIXES = (
    "mem",
    "str",
    "fopen",
    "fclose",
    "fread",
    "fwrite",
    "fseek",
    "ftell",
    "fflush",
    "fprintf",
    "printf",
    "scanf",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "atoi",
    "atol",
    "atof",
    "abs",
    "labs",
    "qsort",
    "bsearch",
    "rand",
    "srand",
    "tolower",
    "toupper",
    "isalpha",
    "isdigit",
    "isalnum",
    "isspace",
    "islower",
    "isupper",
    "time",
    "localtime",
    "gmtime",
    "mktime",
    "clock",
    "exit",
    "abort",
    "atexit",
    "getenv",
    "putenv",
    "system",
    "assert",
    "signal",
    "raise",
    "sin",
    "cos",
    "tan",
    "sqrt",
    "pow",
    "floor",
    "ceil",
    "fabs",
    "exp",
    "log",
)

#: Provenance rank: CRT source match beats a FLIRT name beats an import thunk.
_KIND_RANK = {"crt": 3, "flirt": 2, "import": 1}


@dataclass(frozen=True, slots=True)
class LibCandidate:
    """One identified library function."""

    va: int
    name: str
    module: str
    kind: str  # "crt" | "flirt" | "import"
    confidence: float
    source_ref: str = ""
    source_line: int = 0
    names: tuple[str, ...] = ()
    #: Key of the signature file whose architecture the index does not state, when a name
    #: rests on one (loaded on request only).
    signature_file: str = ""
    #: The libraries whose evidence names the function, sorted, at most
    #: :data:`MAX_REPORTED_MODULES`; for a FLIRT match those whose signature sets DECLARE
    #: its first real name, not those whose pattern matched here.  ``module`` is set only
    #: when there is exactly one.
    modules: tuple[str, ...] = ()
    #: How many more libraries declare it than ``modules`` lists.
    more_modules: int = 0

    @property
    def writable(self) -> bool:
        """One name and one library, from evidence that may be written as a library entry."""
        return bool(self.name and self.module) and not self.signature_file

    def as_dict(self) -> dict[str, Any]:
        """The CLI and dispatch report row for this candidate.

        A non-finite confidence (a corrupt backend row) reads as ``0.0``:
        ``round(inf, 2)``/``round(nan, 2)`` survives as that float and the
        ``--json`` printer (``allow_nan=False``) then raises instead of
        reporting the candidate.
        """
        conf = self.confidence
        # Floor, not round: the auto-write gate reads ``>= 0.85`` on the
        # raw confidence, and round(0.8499, 2) == 0.85 would report a
        # candidate as meeting a gate it did not meet. ``math.isfinite``
        # raises OverflowError on a huge int past float range (a corrupt
        # backend row), where flooring would read it as a huge confidence;
        # the except lane reads it as unmeasured instead.
        try:
            safe_conf = floor_places(conf, 2) if math.isfinite(conf) else 0.0
        except OverflowError:
            safe_conf = 0.0
        return {
            "va": f"0x{self.va:08x}",
            "name": self.name,
            "module": self.module,
            "kind": self.kind,
            "confidence": safe_conf,
            "modules": list(self.modules),
            "more_modules": self.more_modules,
            **({"names": list(self.names)} if self.names else {}),
            **({"source_ref": self.source_ref} if self.source_ref else {}),
            **unstated_marks(self.signature_file),
        }


#: zlib/zlib-adjacent API name prefixes → ZLIB module (FLIRT hits without
#: per-file attribution).
_ZLIB_PREFIXES = (
    "deflate",
    "inflate",
    "crc32",
    "adler32",
    "zlib",
    "compress",
    "uncompress",
    "gzopen",
    "gzread",
    "gzwrite",
    "gzclose",
    "gzgets",
    "gzputs",
    "gzseek",
    "gztell",
    "gzerror",
    "gzprintf",
    "gzdopen",
    "gzflush",
)

#: N64 libultra SDK prefixes → LIBULTRA module.
_LIBULTRA_PREFIXES = (
    "osCreateThread",
    "osStartThread",
    "osStopThread",
    "osDestroyThread",
    "osSetThreadPri",
    "osGetThreadPri",
    "osYieldThread",
    "osCreateMesgQueue",
    "osSendMesg",
    "osRecvMesg",
    "osJamMesg",
    "osSetEventMesg",
    "osCreatePiManager",
    "osCreateViManager",
    "osViSetMode",
    "osViSetSpecialFeatures",
    "osViSwapBuffer",
    "osSpTaskStart",
    "osSpTaskLoad",
    "osContInit",
    "osContStartReadData",
    "osContGetReadData",
    "osInvalDCache",
    "osInvalICache",
    "osWritebackDCache",
    "osVirtualToPhysical",
    "osPhysicalToVirtual",
    "osGetTime",
    "osSetTimer",
    "osStopTimer",
    "osInitialize",
    "guPerspective",
    "guLookAt",
    "guOrtho",
    "guRotate",
    "guTranslate",
    "guScale",
    "guMtxIdent",
    "guMtxCatF",
    "guMtxXFMF",
    "guNormalize",
    "guFrustum",
    "alSyn",
    "alSeqp",
    "alSndp",
    "alCSP",
    "alHeap",
)

#: PS1 Psy-Q SDK prefixes → PSYQ module.
_PSYQ_PREFIXES = (
    "ResetGraph",
    "DrawSync",
    "VSync",
    "ClearOTag",
    "ClearOTagR",
    "DrawOTag",
    "SetDispMask",
    "PutDispEnv",
    "PutDrawEnv",
    "SetDefDispEnv",
    "SetDefDrawEnv",
    "LoadImage",
    "StoreImage",
    "MoveImage",
    "GsInitGraph",
    "GsClearOt",
    "GsSortFastSprite",
    "SpuInit",
    "SpuStart",
    "SpuQuit",
    "SpuSetKey",
    "SpuSetVoiceAttr",
    "SpuWrite",
    "SpuMalloc",
    "CdInit",
    "CdControl",
    "CdRead",
    "CdSync",
    "PadInit",
    "PadRead",
    "InitPAD",
    "StartPAD",
    "RotMatrix",
    "TransMatrix",
    "ScaleMatrix",
    "SetRotMatrix",
    "SetTransMatrix",
    "InitGeom",
)

#: GameCube / Wii Dolphin SDK prefixes → DOLPHIN module.
_DOLPHIN_PREFIXES = (
    "OSInit",
    "OSCreateThread",
    "OSResumeThread",
    "OSSuspendThread",
    "OSCreateAlarm",
    "OSSetAlarm",
    "OSInitMessageQueue",
    "OSSendMessage",
    "OSReceiveMessage",
    "OSGetTime",
    "OSGetTick",
    "OSDisableInterrupts",
    "OSRestoreInterrupts",
    "OSReport",
    "OSPanic",
    "DCFlushRange",
    "DCInvalidateRange",
    "ICInvalidateRange",
    "LCEnable",
    "LCDisable",
    "GXInit",
    "GXBegin",
    "GXEnd",
    "GXPosition",
    "GXColor",
    "GXTexCoord",
    "GXNormal",
    "GXSetVtxDesc",
    "GXSetVtxAttrFmt",
    "GXSetNumChans",
    "GXSetNumTevStages",
    "GXSetTevOp",
    "GXLoadPosMtxImm",
    "GXSetProjection",
    "GXSetViewport",
    "GXCopyDisp",
    "GXDrawDone",
    "PADInit",
    "PADRead",
    "PADControlMotor",
    "PADClamp",
    "DVDInit",
    "DVDOpen",
    "DVDFastOpen",
    "DVDClose",
    "DVDRead",
    "DVDReadAsync",
    "DVDSeek",
    "DVDGetCommandBlockStatus",
    "VIInit",
    "VIConfigure",
    "VISetNextFrameBuffer",
    "VIFlush",
    "VIWaitForRetrace",
    "CARDInit",
    "CARDOpen",
    "CARDRead",
    "CARDWrite",
    "CARDMount",
)

#: Sig-file stem (minus the _vcN suffix) → canonical module.
_VC_SUFFIX_RE = re.compile(r"_vc\d+$")
_ORDINAL_RE = re.compile(r"ordinal_(\d+)")

_SIG_FILE_MODULES = {
    "msvcrt": "MSVCRT",
    "libcmt": "MSVCRT",
    "libc": "MSVCRT",
    "libcpmt": "MSVCRT",
    "oldnames": "MSVCRT",
    "zlib": "ZLIB",
    "libz": "ZLIB",
    "libultra": "LIBULTRA",
    "libgultra": "LIBULTRA",
    "libultra_rom": "LIBULTRA",
    "libultra_d": "LIBULTRA",
    "libgultra_rom": "LIBULTRA",
    "n64-libultra": "LIBULTRA",
    "psyq": "PSYQ",
    "libpsx": "PSYQ",
    "libgpu": "PSYQ",
    "libgte": "PSYQ",
    "libcd": "PSYQ",
    "libspu": "PSYQ",
    "libetc": "PSYQ",
    "libpad": "PSYQ",
    "libpress": "PSYQ",
    "libmcrd": "PSYQ",
    "libsn": "PSYQ",
    "libapi": "PSYQ",
    "libgs": "PSYQ",
    "psx_libc": "PSX_LIBC",
    "psx-libc": "PSX_LIBC",
    "dolphin": "DOLPHIN",
    "libdolphin": "DOLPHIN",
}


def _build_prefix_dispatch() -> dict[str, tuple[tuple[tuple[str, ...], str], ...]]:
    """Group prefix tables by first character, preserving module precedence."""
    grouped: dict[str, dict[str, list[str]]] = {}
    for prefixes, module in (
        (_CRT_PREFIXES, "MSVCRT"),
        (_ZLIB_PREFIXES, "ZLIB"),
        (_LIBULTRA_PREFIXES, "LIBULTRA"),
        (_PSYQ_PREFIXES, "PSYQ"),
        (_DOLPHIN_PREFIXES, "DOLPHIN"),
    ):
        for prefix in prefixes:
            grouped.setdefault(prefix[0], {}).setdefault(module, []).append(prefix)
    return {
        ch: tuple((tuple(items), module) for module, items in by_mod.items())
        for ch, by_mod in grouped.items()
    }


_PREFIX_BY_FIRST_CHAR = _build_prefix_dispatch()


def infer_module(name: str, default: str) -> str:
    """Best-effort module for a bare API name (FLIRT/import backends)."""
    bare = name.lstrip("_")
    if not bare:
        return default
    groups = _PREFIX_BY_FIRST_CHAR.get(bare[0])
    if groups is not None:
        for prefixes, module in groups:
            if bare.startswith(prefixes):
                return module
    return default


def _module_from_sig_file(filename: str, default: str) -> str:
    """Module attributed to a signature file by its name (e.g. msvcrt_vc6.pat).

    ``_vcN`` suffixes are stripped; known stems map to canonical modules
    (libcmt/msvcrt → MSVCRT, zlib → ZLIB); unknown stems become the uppercased
    stem (a ``foo_vc6.pat`` from a custom .lib → ``FOO``).

    The stem is folded with :func:`rebrew.utils.fold_ident` (NFC + casefold),
    not ``str.lower``: an NFD sig-file name from a decomposing volume and an
    NFC name from config must attribute to the same module, and ``straße``
    must match ``STRASSE``.
    """
    stem = fold_ident(Path(filename).stem)
    stem = _VC_SUFFIX_RE.sub("", stem)
    if stem in _SIG_FILE_MODULES:
        return _SIG_FILE_MODULES[stem]
    stem = stem[3:] if stem.startswith("lib") else stem
    if stem in _SIG_FILE_MODULES:
        return _SIG_FILE_MODULES[stem]
    return stem.upper() or default


def _crt_candidates(cfg: Any) -> list[LibCandidate]:
    """CRT source matches — the strongest provenance."""
    from rebrew.library.crt_match import match_all

    try:
        matches = match_all(cfg)
    except Exception as exc:  # best-effort backend
        console.print(
            f"[yellow]warning:[/yellow] CRT matching skipped: {error_text(untrusted_ident(exc))}"
        )
        return []
    # Same SOURCE spelling as `rebrew library crt-match --fix-source` (file:line for a
    # parsed definition): the two tools write the same key for the same match.
    from rebrew.library.crt_match import source_ref

    out: list[LibCandidate] = [
        LibCandidate(
            va=m.va,
            name=m.source.name,
            module=m.source.module.upper(),
            modules=(m.source.module.upper(),),
            kind="crt",
            confidence=m.confidence,
            source_ref=source_ref(m.source),
            source_line=m.source.line,
        )
        for m in matches
    ]
    return out


#: Most libraries a candidate's ``modules`` lists; ``more_modules`` counts the rest.
MAX_REPORTED_MODULES = 8

#: Bytes of signature files (on disk) compiled into one FLIRT matcher at a time.  One
#: matcher over the full recondb x86 set peaked at 10,080 MiB resident; the largest real
#: file (`flare_msvc_atlmfc_32_64.sig`, 7.6 MB) compiles in about 628 MiB.  A larger file
#: is a batch of its own.
IDENTIFY_BATCH_BYTES = 8 << 20


def _signature_batches(selected: list[tuple[Path, str]]) -> Iterator[list[tuple[Path, str]]]:
    """*selected* in order, in runs of at most :data:`IDENTIFY_BATCH_BYTES` of file bytes."""
    batch: list[tuple[Path, str]] = []
    size = 0
    for base, key in selected:
        try:
            file_size = (base / key).stat().st_size
        except OSError:
            # Unreadable: its parse reports it; it adds nothing to the batch.
            file_size = 0
        if batch and size + file_size > IDENTIFY_BATCH_BYTES:
            yield batch
            empty_batch: list[tuple[Path, str]] = []
            batch, size = empty_batch, 0
        batch.append((base, key))
        size += file_size
    if batch:
        yield batch


def _flirt_candidates(
    cfg: Any,
    default_module: str,
    unreadable: list[str] | None = None,
    zero_fill: list[int] | None = None,
    same_name: list[int] | None = None,
    *,
    include_unknown_architecture: bool = False,
    unknown_architecture: list[str] | None = None,
    quiet: bool = False,
) -> list[LibCandidate]:
    """FLIRT hits over the project's signature roots, the files a scan selects.

    The roots are :func:`rebrew.library.flirt.signature_roots` (the project's
    ``flirt_sigs/`` copies, then the recondb checkout), selected by
    :func:`rebrew.library.flirt.select_signature_files`, so identify answers
    from what ``rebrew library scan-signatures`` answers from.  The selected
    files are compiled in batches of at most :data:`IDENTIFY_BATCH_BYTES` of signature
    files, so the peak is about a batch's and not every file's at once, and their
    matches are merged offset by offset and filtered once, as one matcher over every
    file filters them (a scan answers the same); a candidate's ``modules`` are the
    libraries whose selected files declare its name, matched or not
    (``msvcrt_vc6.pat`` → MSVCRT, ``zlib_vc6.pat`` → ZLIB), refined by the
    name-prefix tables (CRT/zlib), and its ``module`` is set only when there is one.
    A file that cannot be read, parsed or compiled is skipped, and its key goes to
    *unreadable* when given.  The VA of each hit skipped as zero fill goes to
    *zero_fill* when given.  A match of a name an earlier match already carries
    within the 32 bytes before it is the same function through a sibling pattern:
    it is dropped, and its VA goes to *same_name* when given.  A file whose
    architecture the index does not state is left out (its key to
    *unknown_architecture*) unless *include_unknown_architecture*; then it is
    matched on its own and its candidates name it.  Raises
    :class:`~rebrew.library.flirt.SignatureIndexKeyError` when a signature index
    lists a key outside its directory, and whatever loading the target binary or
    selecting the signature files raises (an unreadable or wrong-schema
    ``index.json``, a binary the loader refuses), never a silent empty scan.
    """
    if not getattr(cfg, "root", None):
        return []
    from rebrew.formats.binary_loader import load_binary
    from rebrew.library.flirt import (
        ARCH_FAMILIES,
        SignatureFileError,
        UnreadableFiles,
        arch_stride,
        code_regions,
        compile_signatures,
        match_text,
        matches_at,
        offset_hits,
        parse_signature_file,
        same_name_overlap,
        select_signature_files,
        signature_roots,
    )

    unstated: list[tuple[Path, str]] = []
    # Failures propagate: an empty list would read as a scan that matched nothing.
    info = load_binary(cfg.target_binary)
    regions = code_regions(info)
    arch = ARCH_FAMILIES.get(getattr(info, "arch", "") or "", "")
    selected = select_signature_files(
        signature_roots(cfg.root), arch, unstated=unstated, quiet=quiet
    )
    if not include_unknown_architecture and unknown_architecture is not None:
        unknown_architecture.extend(key for _base, key in unstated)

    failed = UnreadableFiles(quiet=quiet)

    def parsed(base: Path, key: str) -> list[Any]:
        try:
            return parse_signature_file(base / key)
        except (OSError, SignatureFileError) as exc:  # one bad file must not abort the rest
            failed.add(key, exc)
            if unreadable is not None:
                unreadable.append(key)
            return []

    def compiled(files: list[tuple[str, list[Any]]]) -> Any | None:
        """The matcher of *files*' signatures; a file that does not compile is skipped as unreadable."""
        try:
            return compile_signatures([sig for _key, sigs in files for sig in sigs])
        except SignatureFileError:
            pass
        kept: list[Any] = []
        for key, sigs in files:  # find the files that broke the batch
            try:
                compile_signatures(sigs)
            except SignatureFileError as exc:
                failed.add(key, exc)
                if unreadable is not None:
                    unreadable.append(key)
            else:
                kept += sigs
        return compile_signatures(kept) if kept else None

    # Every module whose signature files declare a name: one, or the set of several.
    declared: dict[str, str | set[str]] = {}
    declared_get = declared.get
    stride = arch_stride(getattr(info, "arch", ""))
    # Per region, each matched offset's hits (their start names), gathered batch by batch;
    # filtered once below, as one scan over every selected file filters them.
    found: list[dict[int, list[tuple[str, ...]]]] = [{} for _region in regions]
    for batch in _signature_batches(selected):
        files: list[tuple[str, list[Any]]] = []
        for base, key in batch:
            file_sigs = parsed(base, key)
            file_module = _module_from_sig_file(Path(key).name, default_module)
            for sig in file_sigs:
                for entry in sig.names:
                    label = (
                        entry[0]
                        if type(entry) is tuple
                        else (entry[0] if isinstance(entry, tuple) else str(entry))
                    )
                    known = declared_get(label)
                    if known is None:
                        declared[label] = file_module
                    elif known != file_module:
                        if isinstance(known, set):
                            known.add(file_module)
                        else:
                            declared[label] = {known, file_module}
            if file_sigs:
                files.append((key, file_sigs))
        matcher = compiled(files) if files else None
        if matcher is None:
            continue
        for index, (_base_va, code_data, _name) in enumerate(regions):
            for offset, starts in offset_hits(matcher, code_data, stride=stride).items():
                found[index].setdefault(offset, []).extend(starts)

    out: list[LibCandidate] = []

    def candidates(matches: list[dict[str, Any]], source: str, source_module: str) -> None:
        for m in matches:
            # ``?`` (unknown) names sort last, so fall back to the first listed.
            first = m["name"] or m["names"][0]
            known = source_module or declared_get(first, default_module)
            if isinstance(known, str):
                libraries = [infer_module(first, known)]
            else:
                libraries = sorted({infer_module(first, module) for module in known})
            out.append(
                LibCandidate(
                    va=m["va"],
                    name=m["name"],
                    module=libraries[0] if len(libraries) == 1 else "",
                    kind="flirt",
                    confidence=0.5,
                    names=tuple(m.get("names", ())),
                    signature_file=source,
                    modules=tuple(libraries[:MAX_REPORTED_MODULES]),
                    more_modules=max(0, len(libraries) - MAX_REPORTED_MODULES),
                )
            )

    for index, (base_va, code_data, _name) in enumerate(regions):
        candidates(
            matches_at(
                found[index],
                code_data,
                base_va,
                arch=getattr(info, "arch", ""),
                endian=getattr(info, "endian", ""),
                zero_fill=zero_fill,
                same_name=same_name,
            ),
            "",
            "",
        )
    # An unstated-architecture file is matched on its own, and its candidates name it.
    for base, key in unstated if include_unknown_architecture else []:
        sigs = parsed(base, key)
        matcher = compiled([(key, sigs)]) if sigs else None
        if matcher is None:
            continue
        for base_va, code_data, _name in regions:
            candidates(
                match_text(
                    matcher,
                    code_data,
                    base_va,
                    arch=getattr(info, "arch", ""),
                    endian=getattr(info, "endian", ""),
                    zero_fill=zero_fill,
                    same_name=same_name,
                    source=key,
                ),
                key,
                _module_from_sig_file(Path(key).name, default_module),
            )

    failed.close()

    # Sibling patterns of one function often sit in different files (one per memory model).
    kept: list[LibCandidate] = []
    reported: list[tuple[int, frozenset[str]]] = []
    for cand in sorted(out, key=lambda c: c.va):
        names = list(cand.names) or [cand.name]
        if same_name_overlap(cand.va, names, reported):
            if same_name is not None:
                same_name.append(cand.va)
            continue
        reported.append((cand.va, frozenset(names)))
        kept.append(cand)
    return kept


def _import_candidates(cfg: Any, default_module: str) -> list[LibCandidate]:
    """IAT import stubs — jmp [IAT] thunks identify the imported API.

    The module comes from the import table: the DLL's stem in upper case
    (KERNEL32, DDRAW, ...), or the ELF library as the file names it
    (``libc.so.6``).  A name heuristic would be wrong: DirectDrawCreate is
    DirectX, not MSVCRT.  An import without a library falls back to the
    CRT-prefix heuristic.
    """
    from rebrew.formats.import_table import find_import_stub_slots, parse_imports

    try:
        stubs = find_import_stub_slots(cfg.target_binary)
        # IAT slot -> (API name, DLL). The slot, not the name, says which DLL:
        # ordinal N of two DLLs is one name.
        by_slot: dict[int, tuple[str, str]] = {
            iat_va: (str(rec.get("name", "")), str(rec.get("dll", "")))
            for rec in parse_imports(cfg.target_binary)
            if (iat_va := try_parse_int(rec["iat_va"])) is not None
        }
        elf = bool(stubs) and _is_elf(Path(cfg.target_binary))
    except Exception as exc:
        console.print(
            f"[yellow]warning:[/yellow] import-stub detection skipped: {error_text(untrusted_ident(exc))}"
        )
        return []

    ordinal_symbols: dict[tuple[str, int], str] | None = None
    out: list[LibCandidate] = []
    for va, slot in stubs.items():
        if slot not in by_slot:  # the binary changed between the two reads
            continue
        name, dll = by_slot[slot]
        if not dll:
            module = infer_module(name, default_module)
        else:
            module = dll if elf else dll.rsplit(".", 1)[0].upper()
        ordinal = _ORDINAL_RE.fullmatch(name)
        if ordinal:
            # An import by ordinal carries no name; the import library has one.
            if ordinal_symbols is None:
                ordinal_symbols = _ordinal_symbols(cfg)
            name = ordinal_symbols.get((module, int(ordinal[1])), name)
        out.append(
            LibCandidate(
                va=va, name=name, module=module, modules=(module,), kind="import", confidence=0.3
            )
        )
    return out


def _is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as image:
            return image.read(4) == b"\x7fELF"
    except OSError:
        return False


def _ordinal_symbols(cfg: Any) -> dict[tuple[str, int], str]:
    """``(DLL stem, ordinal) -> decorated symbol`` from the target's import libraries.

    Reads the configured ``external_libs`` archives that are on disk (path specs
    and stock archives already cached); an archive that cannot be read is
    skipped with a warning, and its ordinal imports keep ``ordinal_N``.
    """
    from rebrew.formats.archives import stock_lib_cache, stock_lib_valid
    from rebrew.library.inspect import inspect_archive

    root = Path(getattr(cfg, "root", "."))
    symbols: dict[tuple[str, int], str] = {}
    for spec in (getattr(cfg, "external_libs", None) or {}).values():
        spec = (spec or "").strip()
        if not spec:
            continue
        if "/" in spec or "\\" in spec:
            path = Path(spec.replace("\\", "/"))
            path = path if path.is_absolute() else root / path
        else:
            path = stock_lib_cache(root, spec, getattr(cfg, "compiler_profile", ""))
            if not stock_lib_valid(path):
                continue
        if not path.is_file():
            continue
        try:
            rows = inspect_archive(path, imports_only=True)
        except (OSError, ValueError) as exc:
            console.print(
                f"[yellow]warning:[/yellow] cannot read import library {untrusted_ident(path)}: {error_text(untrusted_ident(exc))}"
            )
            continue
        for row in rows:
            if row["kind"] == "import" and row["ordinal"] is not None:
                dll = PureWindowsPath(row["dll"]).stem.upper()
                symbols.setdefault((dll, int(row["ordinal"])), row["symbol"])
    return symbols


def _existing_vas(cfg: Any) -> set[int]:
    """VAs that already have a FUNCTION/LIBRARY row anywhere.

    Read all function bindings, including those outside library modules.
    Propagate scan failures so missing coverage data cannot authorize a write.
    """
    from rebrew.naming import load_existing_vas

    return set(load_existing_vas(cfg.reversed_dir, cfg))


def collect_candidates(
    cfg: Any,
    default_module: str | None = None,
    *,
    unreadable: list[str] | None = None,
    zero_fill: list[int] | None = None,
    same_name: list[int] | None = None,
    include_unknown_architecture: bool = False,
    unknown_architecture: list[str] | None = None,
    imports_only: bool = False,
    quiet: bool = False,
) -> list[LibCandidate]:
    """Run all three backends and merge by VA (best provenance wins).

    A signature file the FLIRT backend cannot read or parse is skipped, and its
    path in ``flirt_sigs/`` goes to *unreadable* when given.  A FLIRT hit on
    zero fill is skipped, and its VA goes to *zero_fill* when given; a sibling
    pattern's match of an earlier one's name likewise, to *same_name*.  A
    signature file whose architecture the index does not state is left out and its
    key goes to *unknown_architecture*, unless *include_unknown_architecture*:
    then a candidate one of whose names rests on it names the file
    (``signature_file``) and is not written.  The files it skips are printed,
    unless *quiet*.
    """
    if not default_module:
        # ``library_modules`` is a set: sort so the default module is stable
        # across processes (set iteration order varies with hash randomization).
        lib_modules = sorted(m for m in (getattr(cfg, "library_modules", []) or []) if m)
        default_module = lib_modules[0] if lib_modules else "MSVCRT"
        if not older_library_module(default_module):  # an ELF library keeps its name
            default_module = default_module.upper()

    merged: dict[int, LibCandidate] = {}
    names_at_va: dict[int, dict[str, None]] = {}
    unstated_at_va: dict[int, str] = {}
    sources = (
        _import_candidates(cfg, default_module)
        if imports_only
        else (
            _crt_candidates(cfg)
            + _flirt_candidates(
                cfg,
                default_module,
                unreadable,
                zero_fill,
                same_name,
                include_unknown_architecture=include_unknown_architecture,
                unknown_architecture=unknown_architecture,
                quiet=quiet,
            )
            + _import_candidates(cfg, default_module)
        )
    )
    for cand in sources:
        existing = merged.get(cand.va)
        if existing is None or _KIND_RANK[cand.kind] > _KIND_RANK[existing.kind]:
            merged[cand.va] = cand
        elif existing.kind == cand.kind == "flirt":
            names = names_at_va.setdefault(
                cand.va, dict.fromkeys(existing.names or (existing.name,))
            )
            added = dict.fromkeys(name for name in cand.names or (cand.name,) if name not in names)
            names.update(added)
            if added and cand.signature_file:
                unstated_at_va.setdefault(cand.va, cand.signature_file)
    for va, names in names_at_va.items():
        if len(names) > 1:
            # A name that rests on an unstated-architecture file marks the merged candidate.
            source = merged[va].signature_file or unstated_at_va.get(va, "")
            merged[va] = replace(merged[va], name="", names=tuple(names), signature_file=source)
    return sorted(merged.values(), key=lambda c: c.va)


_LIBRARY_BANNER = "/* Library function identities live in rebrew-functions.toml. */\n"


def prepare_library_header(header: Path) -> None:
    """Create an inventory placeholder; library identities live only in metadata.

    Exclusive-create via a staged temp published without clobbering: a
    check-then-``atomic_write_text`` let a peer that created authored
    declarations between the check and the replace lose them to the banner.
    """
    import os
    import uuid

    if header.is_file():
        return
    header.parent.mkdir(parents=True, exist_ok=True)
    tmp = header.with_name(f".{header.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        atomic_write_text(tmp, _LIBRARY_BANNER, encoding="utf-8")
        publish_new_file(tmp, header)
    finally:
        tmp.unlink(missing_ok=True)


def _library_candidate_row(
    cfg: Any,
    header: Path,
    cand: LibCandidate,
    source: str,
    *,
    header_file: str | None = None,
) -> dict[str, Any]:
    """Build one LIBRARY row. The header file is the row's ``file``."""
    if header_file is None:
        from rebrew.metadata.functions import identity_file

        header_file = identity_file(header, cfg.metadata_dir)

    # The module and the name are raw target-binary text. A token has no
    # newline, so neither can break out of a later comment or a TOML string.
    token = pe_name_token(cand.name)
    row: dict[str, Any] = {
        "module": library_module_token(cand.module),
        "va": cand.va,
        "identity": {
            "file": header_file,
            "kind": "LIBRARY",
            # ``hook@@12`` is ``hook`` and ``__foo`` is ``_foo``.
            "name": c_name_from_symbol(token),
            "symbol": token,
        },
    }
    if source:
        row["fields"] = {"source": source}
    return row


def write_candidates(cfg: Any, candidates: list[LibCandidate], existing: set[int]) -> int:
    """Record new LIBRARY rows for *candidates*.

    Only VAs not in *existing* are written (idempotent). Each module keeps a
    ``library_<module>.h`` so the header scan can find the rows. High-confidence
    CRT matches with a parsed definition also store SOURCE (same rule as
    ``rebrew library crt-match --fix-source``: filename-only evidence never
    auto-writes). Returns the count.
    """
    from rebrew.library.crt_match import SOURCE_AUTO_WRITE_MIN_CONFIDENCE
    from rebrew.metadata.functions import identity_file

    written = 0
    by_module: dict[str, list[LibCandidate]] = {}
    for cand in candidates:
        if cand.va in existing or not cand.writable:
            continue
        by_module.setdefault(cand.module, []).append(cand)

    metadata_dir = cfg.metadata_dir
    rows: list[dict[str, Any]] = []
    for module, cands in sorted(by_module.items()):
        # The module comes from the target's import table (or a .pat stem), so
        # it is untrusted text: library_header_name keeps a "../" DLL name from
        # writing its header outside the reversed dir, and gives every writer
        # the same file for one module.
        header = cfg.reversed_dir / library_header_name(module)
        prepare_library_header(header)
        header_file = identity_file(header, metadata_dir)
        for cand in cands:
            source = ""
            # Finite guard like source_auto_writable: ``inf >= 0.85`` is
            # true, so a corrupt non-finite confidence must not auto-write
            # SOURCE provenance. (``isfinite`` raises OverflowError on a
            # huge-int confidence; that reads as unmeasured, not qualifying.)
            try:
                conf_qualifies = math.isfinite(cand.confidence) and (
                    cand.confidence >= SOURCE_AUTO_WRITE_MIN_CONFIDENCE
                )
            except OverflowError:
                conf_qualifies = False
            if (
                cand.kind == "crt"
                and conf_qualifies
                and cand.source_line > 0
                and cand.source_ref
                and "\n" not in cand.source_ref
                and "\r" not in cand.source_ref
            ):
                source = cand.source_ref
            rows.append(_library_candidate_row(cfg, header, cand, source, header_file=header_file))
            existing.add(cand.va)
            written += 1
    if rows:
        # One store edit for the whole pass: a per-row write re-read and
        # re-serialized an ever-growing rebrew-functions.toml once per
        # candidate.
        from rebrew.metadata.functions import record_function_rows

        record_function_rows(cfg.metadata_dir, rows)
    return written


def _iter_libs(libs_dir: Path) -> Iterator[Path]:
    """Yield *.lib files in *libs_dir*, case-insensitively (MSVC ships .LIB)."""
    for p in sorted(libs_dir.iterdir()):
        if p.is_file() and is_folded_suffix(p, ".lib"):
            yield p


def _resolve_lib_dir(cfg: Any, lib_dir: Path | None) -> Path | None:
    """Locate the toolchain's .lib directory (for --build-sigs).

    Order: explicit ``--lib-dir`` → the project's own ``tools/`` trees that
    contain ``*.lib`` files → the vendored
    ``msvc/6.0-win32/source/VC98/Lib`` in the recompile-toolchains
    checkout.  The project's tree wins over the shared checkout, so a project
    that pins its own MSVC libraries builds signatures from those.
    """
    if lib_dir is not None:
        return lib_dir if lib_dir.is_dir() else None
    candidates: list[Path] = [cfg.root / "tools" / "msvc-6.0-win32" / "VC98" / "Lib"]
    if getattr(cfg, "root", None):
        # Deeper globs too: tools/msvc6.3/VC98/Lib sits one level beyond
        # tools/*/VC98/Lib and never matched.
        for pattern in (
            "tools/*/Lib",
            "tools/*/*/Lib",
            "tools/*/*/*/Lib",
            "tools/*/VC98/Lib",
            "tools/*/*/VC98/Lib",
        ):
            candidates.extend(sorted(cfg.root.glob(pattern)))
    # Use the shared checkout after checking project-local libraries.
    from rebrew.compiler.toolchain_paths import toolchains_repo

    candidates.append(toolchains_repo() / "msvc" / "6.0-win32" / "source" / "VC98" / "Lib")
    for cand in candidates:
        # Existence only: sorting and materializing every *.lib just to ask
        # "is the directory empty?" was O(n log n) work on large Lib trees.
        if cand.is_dir() and any(
            p.is_file() and is_folded_suffix(p, ".lib") for p in cand.iterdir()
        ):
            return cand
    return None


def build_flirt_sigs(cfg: Any, lib_dir: Path | None = None) -> int:
    """Generate ``flirt_sigs/<lib>_vc6.pat`` from every ``*.lib`` in *lib_dir*.

    Returns the number of .pat files written (0 when no libs are found).
    """
    from rebrew.library.gen_flirt_pat import generate_pat

    libs_dir = _resolve_lib_dir(cfg, lib_dir)
    if libs_dir is None:
        console.print(
            "[yellow]warning:[/yellow] no .lib directory found (tried toolchain/msvc/6.0-win32/source/"
            "VC98/Lib and tools/*/Lib); pass --lib-dir"
        )
        return 0
    out_dir = cfg.root / "flirt_sigs"
    out_dir.mkdir(parents=True, exist_ok=True)
    written = 0
    skipped = 0
    empty = 0
    for lib in _iter_libs(libs_dir):
        out_path = out_dir / f"{fold_ident(lib.stem)}_vc6.pat"
        try:
            stats = generate_pat(lib, out_path)
        except (ValueError, OSError) as exc:
            # One unparseable .lib must not abort sig generation for the rest.
            skipped += 1
            console.print(
                f"[yellow]warning:[/yellow] skipped {untrusted_ident(lib.name)}: {error_text(untrusted_ident(exc))}"
            )
            continue
        if stats["signatures"] == 0:
            # Import libraries are valid COFF archives with no function
            # bodies. generate_pat leaves no file; count them apart from
            # the archives that actually produced patterns.
            empty += 1
            continue
        written += 1
        console.print(
            f"{out_path.name}: {counted(stats['signatures'], 'signature')}"
            + (f", {stats['skipped_weak']:,} weak skipped" if stats["skipped_weak"] else "")
        )
    if empty:
        console.print(
            f"[dim]{counted(empty, '.lib file')} had no signable code; no .pat file kept[/dim]"
        )
    if skipped:
        console.print(f"[dim]{counted(skipped, 'unparseable .lib file')} skipped[/dim]")
    return written


@app.callback(invoke_without_command=True)
def main(
    module: str | None = typer.Option(
        None,
        "--module",
        help="Default module for names no backend classified (default: first configured library_modules, else MSVCRT)",
    ),
    build_sigs: bool = typer.Option(
        False,
        "--build-sigs",
        help="Generate flirt_sigs/*.pat before identification, even with --dry-run",
    ),
    lib_dir: Path | None = typer.Option(
        None,
        "--lib-dir",
        help="Toolchain .lib directory for --build-sigs (default: search project tools/ first, then the shared toolchain checkout)",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    include_unknown_architecture: bool = typer.Option(
        False,
        "--with-unknown-arch",
        help=(
            "Also load signature files whose architecture is not stated; on a test "
            "program they added 5,525 matches, 2 of them right"
        ),
        rich_help_panel="Signature files",
    ),
    imports_only: bool = typer.Option(
        False,
        "--imports-only",
        help="Only identify PE import thunks (skip FLIRT and CRT heuristics)",
    ),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum candidates to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many candidates before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Identify library functions and write library_*.h entries."""

    selected = select_output_fields(
        fields,
        (
            "va",
            "name",
            "module",
            "kind",
            "confidence",
            "modules",
            "more_modules",
            "names",
            "source_ref",
        ),
        json_mode=json_output,
    )
    cfg = require_config(target=target, json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)

    # Generate sigs once (even in dry-run: the .pat files are build artifacts
    # the identification needs; only the library_*.h writes are previewed).
    sigs_written = 0
    if build_sigs:
        sigs_written = build_flirt_sigs(cfg, lib_dir)

    zero_fill: list[int] = []
    same_name: list[int] = []
    unknown_architecture: list[str] = []
    candidates = collect_candidates(
        cfg,
        module,
        zero_fill=zero_fill,
        same_name=same_name,
        include_unknown_architecture=include_unknown_architecture,
        unknown_architecture=unknown_architecture,
        imports_only=imports_only,
    )
    skipped_zero_fill = len(set(zero_fill))
    skipped_same_name = len(set(same_name))
    try:
        existing = _existing_vas(cfg)
    except Exception as exc:
        # Fail closed: an empty existing-set would write LIBRARY bindings over
        # already-decompiled functions.  Surface the scan error and refuse.
        error_exit(
            f"cannot scan existing annotations (refusing to write LIBRARY bindings): {exc}",
            json_mode=json_output,
        )

    fresh = [c for c in candidates if c.va not in existing]
    to_write = sum(c.writable for c in fresh)

    # `--json` changes only the output ENCODING: it must still write.
    # --offset/--limit page the listed candidates only; writes still cover all.
    written = 0
    if not dry_run:
        written = write_candidates(cfg, candidates, existing)

    total = len(candidates)
    paged = candidates[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))

    if json_output:
        json_print(
            {
                "sigs_written": sigs_written,
                "identified": total,
                "already_annotated": total - len(fresh),
                "to_write": to_write,
                "written": written,
                "skipped_zero_fill": skipped_zero_fill,
                "skipped_same_name_overlap": skipped_same_name,
                "skipped_unknown_architecture": len(unknown_architecture),
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
                "candidates": (
                    [
                        {key: row[key] for key in selected if key in row}
                        for row in (c.as_dict() for c in paged)
                    ]
                    if selected
                    else [c.as_dict() for c in paged]
                ),
            }
        )
        return

    if skipped_zero_fill:
        console.print(
            f"[dim]Skipped {counted(skipped_zero_fill, 'FLIRT match')} on zero fill[/dim]"
        )
    if unknown_architecture:
        console.print(
            f"[dim]Left out {counted(len(unknown_architecture), 'signature file')} whose architecture "
            "the index does not state; --with-unknown-arch loads them[/dim]"
        )
    if skipped_same_name:
        console.print(
            f"[dim]Skipped {counted(skipped_same_name, 'consecutive FLIRT match')} "
            "with the same name[/dim]"
        )
    if dry_run:
        console.print(f"{counted(total, 'library function')} identified")
        console.print(f"[dim]{total - len(fresh)} already annotated, {to_write} to write[/dim]")
        if build_sigs:
            console.print(f"[dim]{counted(sigs_written, 'signature')} written[/dim]")
        for c in paged:
            if c.va in existing or not c.writable:
                continue
            console.print(
                f"  [dim]0x{c.va:08x}[/dim] {c.name} ({c.module}, {c.kind}, "
                # Floored/non-finite-safe like as_dict: raw ``:.2f`` reads
                # 0.8499 as 0.85 beside the >= 0.85 gate it did not meet,
                # and ``inf`` as a confidence.
                f"confidence {c.as_dict()['confidence']:.2f})"
            )
    else:
        console.print(
            f"Wrote {counted(written, 'library entry')} "
            f"({total} identified, {total - len(fresh)} already annotated)."
        )
    print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
    for c in paged:
        marked = (
            f" (architecture not stated: {untrusted_ident(c.signature_file)})"
            if c.signature_file
            else ""
        )
        if c.names:
            names = ", ".join(untrusted_ident(name) for name in c.names)
            console.print(f"  [dim]0x{c.va:08x}[/dim] candidates: {names}{marked}")
        elif marked:
            console.print(f"  [dim]0x{c.va:08x}[/dim] {untrusted_ident(c.name)}{marked}")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
