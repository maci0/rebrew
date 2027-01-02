"""collect.py – Status report model and project health data collection.

Aggregates coverage data from annotations, function structure, data metadata,
and the verify cache into a :class:`StatusReport`.  No compilation is performed.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any
lazy import bisect
lazy import math
lazy import unicodedata
lazy from collections.abc import Callable, Iterator
lazy from operator import itemgetter
lazy from pathlib import Path

lazy from rebrew.config import DEFAULT_CONTENT_WINDOW, ProjectConfig
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.formats.ne_analysis import NeImage, comparison_content
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import (
    MERGED_SPAN_NP_THRESHOLD,
    byte_size,
    floor_pct,
    last_change_ns,
    merged_span_bytes,
    numpy_module,
    older_library_module,
    try_parse_int,
)
lazy from rebrew.utils import clip_span as clip_span
lazy from rebrew.workspace.status import MATCHED_STATUSES, effective_status

log = logging.getLogger(__name__)

#: Largest reference or built NE image whose content overlap status measures.  The
#: ``rebrew.coverage_report`` and ``rebrew.report`` ops run status in the worker's own
#: process, which serves several calls at once, and the window index costs about 50
#: bytes of memory per image byte: a 2 MiB image compared with itself peaked at 131 MiB
#: RSS, 162 MiB for the whole op call.  Win16 NE executables are rarely over 1 MiB.
NE_CONTENT_MAX_IMAGE_BYTES = 2 << 20


def _nonneg_int(value: Any) -> int | None:
    """``try_parse_int`` when the result is >= 0; else ``None``.

    File offsets, VAs, and extents cannot be negative. ``try_parse_int(-5)
    or 0`` keeps -5 (truthy), a negative ``file_offset`` used as a slice
    index reads from the end of the image, and a negative IAT VA with a
    large size carves legitimate ``.data`` out of postlink accounting.
    """
    parsed = try_parse_int(value)
    return parsed if parsed is not None and parsed >= 0 else None


#: Digit bound for a hand-edited size string: no real extent exceeds
#: 2**63 bytes (mirrors ``naming._bounded_int``), and checking the digit
#: count first keeps ``int()`` off an unbounded string — a 4000-digit
#: spelling parses under the interpreter digit limit into an absurd size
#: that leaks into byte totals and JSON instead of reading as absent.
_MAX_SIZE_DIGITS = len(str(2**63 - 1))


def _size_from_string(digits: str) -> int:
    """Annotated size from an ASCII digit string, or 0 when past 2**63-1."""
    if len(digits) > _MAX_SIZE_DIGITS:
        return 0
    try:
        value = int(digits)
    except ValueError:
        return 0
    return value if value <= 2**63 - 1 else 0


__all__ = [
    "CODE_ACCOUNT_CAPTION",
    "DATA_SECTION_ORDER",
    "SourceData",
    "StatusReport",
    "VerifyInfo",
    "attach_file_similarity",
    "classify_text_gaps",
    "classify_unattributed_ranges",
    "code_account_headline",
    "code_account_parts",
    "collect_status",
    "compare_file_bytes",
    "compute_text_size",
    "copied_span_index",
    "cut_range",
    "data_byte_coverage",
    "effective_status",
    "find_built_image",
    "initialized_data_ranges",
    "linker_produced_match",
    "load_cache_raw",
    "load_verify_details",
    "load_verify_info",
    "load_verify_statuses",
    "merge_claimed",
    "native_tail_span",
    "ordered_data_sections",
    "pe_data_directory",
    "postlink_copied_ranges",
    "span_is_copied",
    "target_binary",
    "unclaimed",
]

#: What the code-account percentage counts. Status, todo, and catalog print this.
CODE_ACCOUNT_CAPTION = "Matched functions, identified libraries, and alignment padding."

DATA_SECTION_ORDER = (".data", ".rdata", ".bss")


def ordered_data_sections(sections: dict[str, dict[str, int]]) -> list[str]:
    """``.data``, ``.rdata``, ``.bss``, then any other section name."""
    head = [name for name in DATA_SECTION_ORDER if name in sections]
    tail = sorted(name for name in sections if name not in DATA_SECTION_ORDER)
    return head + tail


def code_account_parts(pct: float, accounted: int, total: int) -> tuple[str, str]:
    """Label and byte line for the code account of a known virtual ``.text``."""
    return (
        f"Code account  {pct}% of virtual .text",
        f"    {byte_size(accounted)} / {byte_size(total)}",
    )


def code_account_headline(pct: float, accounted: int, total: int) -> str:
    """The code-account line as console markup, shared by every progress surface."""
    label, amounts = code_account_parts(pct, accounted, total)
    return f"[bold]{label}[/bold][dim]{amounts}[/dim]"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class VerifyInfo:
    """Summary of the last verify run."""

    timestamp: str = ""
    passed: int = 0
    failed: int = 0
    total: int = 0
    stale: bool = False  # sources/metadata newer than cache, or its mtime unreadable
    #: Passes on VAs status counts as library code (not progress).
    library_passed: int = 0
    #: Last-verify rows on library-attributed VAs, passed or not.
    library_total: int = 0


@dataclass(slots=True)
class StatusReport:
    """Aggregated project health data."""

    target: str = ""
    binary: str = ""
    arch: str = ""

    total_functions: int = 0
    covered_functions: int = 0
    source_files: int = 0

    # Per-status breakdown
    status_counts: dict[str, int] = field(default_factory=dict)
    similarity: dict[str, dict[str, float | int]] = field(default_factory=dict)

    # Byte-level coverage
    matched_bytes: int = 0
    #: Function extents per verdict, including LIBRARY and NO_SOURCE.
    status_bytes: dict[str, int] = field(default_factory=dict)
    total_text_bytes: int = 0
    #: Bytes of non-matching function extents, unstarted functions, and
    #: unverified native tails.
    unmatched_bytes: int = 0
    #: Alignment-fill bytes in .text gaps and native tails; non-fill gaps are
    #: listed in unattributed_ranges. None when the binary could not be read.
    padding_bytes: int | None = None
    embedded_data_bytes: int = field(default=0, init=False)
    embedded_data_matched_bytes: int = field(default=0, init=False)
    unattributed_ranges: list[tuple[int, int]] = field(default_factory=list)
    # Alignment fill found inside those tails; counted as padding.
    tail_padding_bytes: int = 0
    # Discoverer extent beyond the compiled body: attributed to the function,
    # never compared, so out of the matched bytes; listed for auditing.
    unverified_tail_ranges: list[tuple[int, int]] = field(default_factory=list)
    unattributed_bytes: int | None = None

    # Naked reconstructions (`source = "naked"`), byte-exact via a generated
    # skeleton: reproduced, NOT decompiled, so counted apart from decompiled coverage.
    naked_matched: int = 0
    naked_bytes: int = 0

    # Per-module status breakdown: {module: {status: count}}
    module_status: dict[str, dict[str, int]] = field(default_factory=dict)

    # Library match identifications, excluded from the progress table but
    # counted here so the number stays visible.
    library_identified: int = 0
    #: LIBRARY bytes attributed by derived span: an identified row without a
    #: recorded extent owns the unclaimed bytes up to the next known start.
    library_derived_bytes: int = 0
    #: Trusted coverage only: the library rows' bytes, and the rows and bytes a
    #: trusted verdict matched (``library_verified_bytes`` is inside
    #: ``matched_bytes``). A library row without one is library, not verified:
    #: neither matched nor counted against the original code.
    library_bytes: int = 0
    library_verified: int = 0
    library_verified_bytes: int = 0

    verify_info: VerifyInfo | None = None

    # Set when the function inventory failed to load (every count is an
    # unmeasured zero). Rendered and serialized so a degraded report never
    # reads as "nothing left to do".
    load_error: str = ""

    # Effective-status overlay: functions whose status the verify cache
    # overrode, and those stuck on MISSING_SIZE (no metadata SIZE, so verify
    # could not extract). Surfaced so the overlay is not emergent behavior.
    verify_overrides: int = 0
    verify_missing_size: int = 0
    # Functions whose entire byte delta is register allocation
    # (effective_match in the verify cache): the prove queue.
    effective_matches: int = 0

    # Data verification verdicts from rebrew-data.toml STATUS (written by
    # `verify --data`): symbol counts per verdict, and the same counts per
    # section. This target's module and library modules only. EXACT also counts
    # in data_verified (its bytes match); DISPLACED also counts in data_drift
    # (the link put it elsewhere), so the byte buckets keep their meaning.
    data_exact: int = 0
    data_verified: int = 0
    data_displaced: int = 0
    data_drift: int = 0
    data_unchecked: int = 0
    data_sections: dict[str, dict[str, int]] = field(default_factory=dict)
    # Verified symbol bytes inside the file-backed .data and .rdata, and
    # the size of those ranges. The BSS tail is not file bytes, so it stays
    # a symbol count and is not part of this ratio.
    data_verified_bytes: int = 0
    data_total_bytes: int = 0
    #: Disjoint file-backed byte counts; uncertain verdicts win overlaps.
    data_bytes: dict[str, int] = field(default_factory=dict)
    data_conflicting_verified_bytes: int = 0

    # Whole-file compare of the image the linker wrote. Span is the longer
    # length, so a shorter file's tail counts as unmatched.
    file_matched_bytes: int = 0
    file_total_bytes: int = 0
    file_built: str = ""
    file_sections: dict[str, dict[str, int]] = field(default_factory=dict)
    #: Configured `[targets.<name>].raw_link` naming no file; empty when unset
    #: or present. Reported, not scored as zero, so a mistyped path does not
    #: look like a never-built project.
    file_missing_raw_link: str = ""
    #: NE only: reference bytes inside runs of at least ``file_content_window``
    #: bytes found anywhere in the built image, the `binary ne-compare`
    #: ``content_bytes``. None when not measured.
    file_content_bytes: int | None = None
    file_content_window: int = 0
    file_reference_bytes: int = 0

    @property
    def coverage_pct(self) -> float:
        """Percentage of total functions that have a C source file (covered)."""
        if self.total_functions == 0:
            return 0.0
        return floor_pct(self.covered_functions, self.total_functions)

    @property
    def matched_pct(self) -> float:
        """Percentage of total functions that are byte-matched (EXACT or RELOC).

        PROVEN is excluded: it records semantic equivalence while the
        compiled bytes still differ from the target.
        """
        if self.total_functions == 0:
            return 0.0
        return floor_pct(self.matched_functions, self.total_functions)

    @property
    def matched_functions(self) -> int:
        """Number of byte-matched (EXACT or RELOC) functions."""
        return sum(self.status_counts.get(s, 0) for s in MATCHED_STATUSES)

    @property
    def decompiled_pct(self) -> float:
        """Percentage of total functions byte-matched by REAL C (naked
        reconstructions excluded): ct-recomp's "decompiled" vs "byte-covered
        via asm" split."""
        if self.total_functions == 0:
            return 0.0
        decompiled = max(0, self.matched_functions - self.naked_matched)
        return floor_pct(decompiled, self.total_functions)

    @property
    def accounted_text_bytes(self) -> int:
        """Matched function bytes, library bytes credited by the active coverage mode, and alignment fill."""
        return self.matched_bytes + (self.padding_bytes or 0) + self.embedded_data_matched_bytes

    @property
    def byte_coverage_pct(self) -> float:
        """Share of ``.text`` that is a matched function or alignment fill.

        Library bytes credited by the active coverage mode count with the
        matched functions. ``CC``, ``NOP``, and zero bytes sitting between
        those functions are alignment, so they count too. Declared embedded data counts only where it matches a configured raw link.
        """
        if self.total_text_bytes == 0:
            return 0.0
        return floor_pct(self.accounted_text_bytes, self.total_text_bytes)

    @property
    def data_total(self) -> int:
        """Named data symbols on this target (verified + drift + unchecked)."""
        return self.data_verified + self.data_drift + self.data_unchecked

    @property
    def data_byte_pct(self) -> float:
        """Share of initialized data verified without conflicting verdicts."""
        if self.data_total_bytes == 0:
            return 0.0
        return floor_pct(self.data_verified_bytes, self.data_total_bytes)

    @property
    def file_similarity_pct(self) -> float:
        """Same-offset share of the longer of the reference and the built image."""
        if self.file_total_bytes == 0:
            return 0.0
        return floor_pct(self.file_matched_bytes, self.file_total_bytes)

    @property
    def file_content_pct(self) -> float:
        """Content-overlap share of the reference; 0.0 when not measured."""
        if self.file_content_bytes is None or self.file_reference_bytes == 0:
            return 0.0
        return floor_pct(self.file_content_bytes, self.file_reference_bytes)

    def to_dict(self) -> dict[str, Any]:
        """Serialize for JSON output."""
        d: dict[str, Any] = {
            "target": self.target,
            "binary": self.binary,
            "arch": self.arch,
            "functions": {"total": self.total_functions, "covered": self.covered_functions},
            "status": self.status_counts,
            "similarity": self.similarity,
            "modules": self.module_status,
            "library_identified": self.library_identified,
            "library_bytes": self.library_bytes,
            "library_verified": self.library_verified,
            "library_verified_bytes": self.library_verified_bytes,
            "coverage_pct": self.coverage_pct,
            "matched_pct": self.matched_pct,
            "decompiled_pct": self.decompiled_pct,
            "naked_matched": self.naked_matched,
            "naked_bytes": self.naked_bytes,
            "source_files": self.source_files,
            "data": {
                "exact": self.data_exact,
                "verified": self.data_verified,
                "displaced": self.data_displaced,
                "drift": self.data_drift,
                "unchecked": self.data_unchecked,
                "total": self.data_total,
                "sections": {
                    name: self.data_sections[name]
                    for name in ordered_data_sections(self.data_sections)
                },
            },
        }
        if self.data_total_bytes > 0:
            data: dict[str, Any] = d["data"]
            data.update(
                verified_bytes=self.data_verified_bytes,
                total_bytes=self.data_total_bytes,
                byte_pct=self.data_byte_pct,
                bytes=self.data_bytes,
                conflicting_verified_bytes=self.data_conflicting_verified_bytes,
            )
        if self.total_text_bytes > 0:
            d.update(
                matched_bytes=self.matched_bytes,
                total_text_bytes=self.total_text_bytes,
                byte_coverage_pct=self.byte_coverage_pct,
                unmatched_bytes=self.unmatched_bytes,
                padding_bytes=self.padding_bytes,
                embedded_data_bytes=self.embedded_data_bytes,
                embedded_data_matched_bytes=self.embedded_data_matched_bytes,
                unattributed_bytes=self.unattributed_bytes,
                status_bytes=self.status_bytes,
                accounted_text_bytes=self.accounted_text_bytes,
                library_derived_bytes=self.library_derived_bytes,
            )
        for key, ranges in (
            ("unattributed_ranges", self.unattributed_ranges),
            ("unverified_tail_ranges", self.unverified_tail_ranges),
        ):
            if ranges:
                d[key] = [{"va": f"0x{va:08x}", "size": size} for va, size in ranges]
        if self.verify_info is not None:
            d["last_verify"] = {
                "timestamp": self.verify_info.timestamp,
                "passed": self.verify_info.passed,
                "library_passed": self.verify_info.library_passed,
                "library_total": self.verify_info.library_total,
                "failed": self.verify_info.failed,
                "total": self.verify_info.total,
                "stale": self.verify_info.stale,
            }
            # The effective-status overlay (verify cache vs metadata).
            d["verify_cache"] = {
                "overrides": self.verify_overrides,
                "missing_size": self.verify_missing_size,
                "effective_matches": self.effective_matches,
            }

        if self.file_total_bytes > 0:
            file: dict[str, Any] = {
                "matched_bytes": self.file_matched_bytes,
                "total_bytes": self.file_total_bytes,
                "similarity_pct": self.file_similarity_pct,
                "built": self.file_built,
                "unmatched_bytes": self.file_total_bytes - self.file_matched_bytes,
                "sections": self.file_sections,
            }
            d["file"] = file
            if self.file_content_bytes is not None:
                file["content"] = {
                    "window": self.file_content_window,
                    "covered_bytes": self.file_content_bytes,
                    "reference_bytes": self.file_reference_bytes,
                    "pct": self.file_content_pct,
                }
        if self.file_missing_raw_link:
            d["missing_raw_link"] = self.file_missing_raw_link
        if self.load_error:
            d["load_error"] = self.load_error
        return d


# ---------------------------------------------------------------------------
# Data collection
# ---------------------------------------------------------------------------

#: Cap one ``frombuffer`` / XOR chunk so a multi-hundred-MiB image never
#: materializes two full uint8 views or one giant int (``same_byte_count``
#: caps at 16 MiB; status keeps 4 MiB for cache locality).
_COMPARE_FILE_CHUNK = 4 * 1024 * 1024
#: Below this shared size a single big-int XOR beats NumPy import/setup; at
#: and above it, prefer the shared probe with a chunked XOR fallback.
_COMPARE_FILE_NP_THRESHOLD = 65536


def compare_file_bytes(reference: bytes | memoryview, built: bytes | memoryview) -> tuple[int, int]:
    """Same-offset match count and span.

    The span is the longer length. Bytes the shorter file does not have are
    unmatched, so a truncated image cannot score as the whole reference.
    Accepts ``memoryview`` so callers can score section windows without
    copying each slice into a new ``bytes`` object.

    Exact integer equality, bit for bit with a scalar per-byte walk. Routes
    through :func:`rebrew.utils.numpy_module` so tests can force each lane the
    same way as ``ne_compare`` / ``merged_span_bytes``; when the probe is empty
    the chunked big-int XOR fallback keeps the same count.
    """

    # Only byte-format contiguous buffers may take the lanes below: a
    # strided memoryview raises BufferError in frombuffer/from_bytes, and
    # a non-byte-format one counts elements while the lanes count bytes.
    # Materializing via tobytes() keeps the byte contract for both. Any
    # other bytes-like driver (``array`` of wider elements, ``bytearray``)
    # goes through ``memoryview`` first: ``int.from_bytes`` on an
    # ``array('H')`` would read element values, not their bytes, and the
    # NumPy lane would read a different length than the span counts.
    def _byte_view(buf: bytes | memoryview) -> bytes | memoryview:
        if isinstance(buf, (bytes, bytearray)) and not isinstance(buf, memoryview):
            # Fast path for the common bytes/bytearray callers: bytearray
            # supports frombuffer/from_bytes as bytes; leave untouched.
            return buf
        view = buf if isinstance(buf, memoryview) else memoryview(buf)
        if view.format not in (None, "B", "b", "c") or not view.contiguous or view.ndim != 1:
            return view.tobytes()
        return view

    reference = _byte_view(reference)
    built = _byte_view(built)
    span = max(len(reference), len(built))
    if len(reference) == len(built) and reference == built:
        return span, span
    size = min(len(reference), len(built))
    if size >= _COMPARE_FILE_NP_THRESHOLD:
        np = numpy_module()
        if np is not None:
            ref_arr = np.frombuffer(reference, dtype=np.uint8, count=size)
            built_arr = np.frombuffer(built, dtype=np.uint8, count=size)
            matches = 0
            for off in range(0, size, _COMPARE_FILE_CHUNK):
                end = min(off + _COMPARE_FILE_CHUNK, size)
                matches += int(np.count_nonzero(ref_arr[off:end] == built_arr[off:end]))
            return matches, span
        # No numpy: chunked big-int XOR so a huge image never materializes one
        # giant int + bytes copy (same contract as ne_compare / fingerprints).
        matches = 0
        for off in range(0, size, _COMPARE_FILE_CHUNK):
            end = min(off + _COMPARE_FILE_CHUNK, size)
            width = end - off
            xor = int.from_bytes(reference[off:end], "little") ^ int.from_bytes(
                built[off:end], "little"
            )
            matches += xor.to_bytes(width, "little").count(0)
        return matches, span
    # A byte matches where the XOR of the two images is zero: the big-integer XOR and
    # bytes.count run over whole words in C instead of one Python comparison per byte.
    xor = int.from_bytes(reference[:size], "little") ^ int.from_bytes(built[:size], "little")
    return xor.to_bytes(size, "little").count(0), span


def linker_produced_match(
    reference: bytes, built: bytes, splice: tuple[int, int] | None = None
) -> tuple[int, int]:
    """Match count and span, with a reference-byte splice left out of both.

    ``splice`` is a half-open ``[start, end)`` in each buffer. Dropping it
    from the span means copied answer-key bytes cannot raise the score. A
    tail past the shorter file still counts as unmatched.

    Compares head and tail windows via ``memoryview`` so a multi-MiB image
    never allocates concatenated copies of the cut buffers.
    """
    if splice is None:
        return compare_file_bytes(reference, built)
    start, end = splice
    if start < 0 or end < start:
        return compare_file_bytes(reference, built)

    n_ref, n_built = len(reference), len(built)
    if start >= n_ref and start >= n_built:
        return compare_file_bytes(reference, built)

    def _cut_len(length: int) -> int:
        if start >= length:
            return length
        return start + (length - min(end, length))

    # start past only one buffer: that side is unspliced, so the first
    # min(shorter, start) bytes of the cut longer side are a plain prefix.
    if start >= n_ref:
        matched, _ = compare_file_bytes(reference, memoryview(built)[:n_ref])
        return matched, max(n_ref, _cut_len(n_built))
    if start >= n_built:
        matched, _ = compare_file_bytes(memoryview(reference)[:n_built], built)
        return matched, max(_cut_len(n_ref), n_built)

    head_matched, _ = compare_file_bytes(memoryview(reference)[:start], memoryview(built)[:start])
    tail_matched, tail_span = compare_file_bytes(
        memoryview(reference)[min(end, n_ref) :],
        memoryview(built)[min(end, n_built) :],
    )
    return head_matched + tail_matched, start + tail_span


def find_built_image(root: Path, target_name: str, raw_link: Path | None = None) -> Path | None:
    """The image status scores.

    A configured ``raw_link`` is that file only: a missing one does not fall
    back to the postlinked ``build/<target>``. Without one, only
    ``build/<target>`` is eligible; another target's image is never substituted.
    """
    if raw_link is not None:
        path = Path(raw_link)
        return path if path.is_file() else None
    direct = Path(root) / "build" / target_name
    return direct if direct.is_file() else None


def _display_built(root: Path, path: Path, *, resolved_root: Path | None = None) -> str:
    # ``resolved_root`` lets a caller that displays several paths under one
    # root (``attach_file_similarity``) pay the root ``resolve()`` once
    # instead of per path; the per-path resolve stays (symlink-correct).
    try:
        base = resolved_root if resolved_root is not None else Path(root).resolve()
        return path.resolve().relative_to(base).as_posix()
    except ValueError:
        return str(path)


def attach_file_similarity(
    report: StatusReport,
    cfg: ProjectConfig,
    *,
    info: BinaryInfo | None = None,
    built_bytes: bytes | None = None,
) -> None:
    """Score the raw link when configured, otherwise the built image.

    *info* is the caller's already-parsed target binary (``collect_status``
    has one). Passing it skips a second ``load_binary`` and reuses the
    image bytes when the parse already holds them, so status does not
    re-read the reference file for the section windows. *built_bytes*
    likewise reuses raw-link bytes already read for embedded-data credit.
    """
    raw = getattr(cfg, "raw_link", None)
    resolved_root = Path(cfg.root).resolve()
    built = find_built_image(cfg.root, cfg.target_name, raw)
    if built is None:
        # A configured raw_link never falls back to build/<target>, so a
        # missing one scores nothing at all.  Say so: the panel would
        # otherwise read as "not built yet" on a project that built fine.
        if raw is not None:
            report.file_missing_raw_link = _display_built(
                cfg.root, Path(raw), resolved_root=resolved_root
            )
            log.warning(
                "status: configured raw_link %s does not exist, no image "
                "similarity score (not falling back to build/%s)",
                raw,
                cfg.target_name,
            )
        return
    ref = Path(getattr(cfg, "target_binary", "") or "")
    if not ref.is_file():
        return
    # Prefer the caller's parse: ``collect_status`` already paid for it, and
    # ``BinaryInfo.data`` is the same bytes a fresh ``read_bytes`` would
    # return (often already warm from gap/tail accounting on this run).
    reference = info.data if info is not None else ref.read_bytes()
    produced = built_bytes if built_bytes is not None else built.read_bytes()
    matched, total = compare_file_bytes(reference, produced)
    report.file_matched_bytes = matched
    report.file_total_bytes = total
    report.file_built = _display_built(cfg.root, built, resolved_root=resolved_root)
    largest = max(len(reference), len(produced))
    if getattr(cfg, "binary_format", "") == "ne" and largest > NE_CONTENT_MAX_IMAGE_BYTES:
        log.warning(
            "status: NE content overlap not measured: an image is %d bytes, over %d "
            "(rebrew binary ne-compare measures it)",
            largest,
            NE_CONTENT_MAX_IMAGE_BYTES,
        )
    elif getattr(cfg, "binary_format", "") == "ne":
        window = getattr(cfg, "content_window", DEFAULT_CONTENT_WINDOW)
        try:
            covered, ref_bytes, _ = comparison_content(
                NeImage.from_bytes(ref, reference), NeImage.from_bytes(built, produced), window
            )
        except ValueError as exc:
            log.warning("status: no NE content overlap for %s: %s", built, exc)
        else:
            report.file_content_bytes = covered
            report.file_reference_bytes = ref_bytes
            report.file_content_window = window
    if info is None:
        loaded = target_binary(cfg)
        info = loaded[1] if loaded is not None else None
    if info is not None:
        # Section windows via memoryview: ``bytes[lo:hi]`` would allocate a
        # full copy of each raw section for the XOR/NumPy count.
        # _nonneg_int: bare file_offset/raw_size can be a corrupt
        # bool/float/negative on a hand-built BinaryInfo; True would invent a
        # 1-byte window and shift every later section's cursor, and a
        # negative offset clipped to 0 would score the image head as that
        # section.
        ref_view, produced_view = memoryview(reference), memoryview(produced)
        windows: list[tuple[int, int, str]] = []
        for sec in info.sections.values():
            off = _nonneg_int(sec.file_offset)
            raw = _nonneg_int(sec.raw_size)
            if off is None or raw is None or raw <= 0:
                continue
            windows.append((off, raw, sec.name))
        windows.sort(key=lambda item: item[0])
        cursor = 0
        for off, raw, name in windows:
            lo, hi = max(cursor, off), min(len(reference), off + raw)
            if hi <= lo:
                continue
            same, span = compare_file_bytes(ref_view[lo:hi], produced_view[lo:hi])
            report.file_sections[name] = {"matched_bytes": same, "total_bytes": span}
            cursor = hi
        report.file_sections["headers / other"] = {
            "matched_bytes": matched
            - sum(s["matched_bytes"] for s in report.file_sections.values()),
            "total_bytes": total - sum(s["total_bytes"] for s in report.file_sections.values()),
        }


def load_cache_raw(cfg: ProjectConfig) -> dict[str, Any] | None:
    """The verify-cache document for *cfg*, or None when it is not ours.

    One guard for every status reader: a cache written for another target,
    another binary, another compiler config, or another cache schema
    version must not drive this project's summary or effective statuses.
    The predicate itself lives in :mod:`rebrew.verify.cache` so status, todo,
    residue, and the compile path cannot drift apart on what "ours" means —
    each re-deriving it is how a cache earned under an older toolchain kept
    being reported as current while ``rebrew verify`` recompiled it away.
    """
    from rebrew.verify.cache import cache_identity_matches, load_verify_cache_raw

    # Every status reader only looks at the document, so share the memoized
    # entries instead of deep-copying the whole cache per reader.
    raw = load_verify_cache_raw(cfg, isolate=False)
    if not isinstance(raw, dict) or not cache_identity_matches(raw, cfg):
        return None
    return raw


def _verify_details_and_counts(
    raw: dict[str, Any] | None, library_vas: frozenset[int] | set[int]
) -> tuple[dict[int, tuple[str, bool]], tuple[int, int, int, int]]:
    """Per-VA details + summary counts from a validated cache document, one pass.

    ``load_verify_details`` keyed on ``canonical_va_key`` and skipped
    non-string statuses; ``load_verify_info`` counted rows with any truthy
    status, resolving VA from the entry's ``va`` field first. Both rules
    preserved for the counts, the details rule for the map.
    """
    from rebrew.metadata.document import canonical_va_key

    details: dict[int, tuple[str, bool]] = {}
    passed = failed = library_passed = library_total = 0
    if not isinstance(raw, dict):
        return details, (0, 0, 0, 0)
    entries = raw.get("entries")
    if not isinstance(entries, dict):
        return details, (0, 0, 0, 0)
    for va_str, entry_data in entries.items():
        if not isinstance(entry_data, dict):
            continue
        status = entry_data.get("status", "")
        if entry_data.get("status"):
            _va = try_parse_int(entry_data.get("va"), base=16)
            if _va is None:
                parsed_key = canonical_va_key(va_str)
                _va = parsed_key if type(parsed_key) is int else None
            on_library = _va is not None and _va in library_vas
            library_total += on_library
            if entry_data.get("passed", False):
                passed += 1
                library_passed += on_library
            else:
                failed += 1
        if not isinstance(status, str) or not status:
            continue
        va = canonical_va_key(va_str)
        if type(va) is not int:
            continue
        details[va] = (status, bool(entry_data.get("effective_match", False)))
    return details, (passed, failed, library_passed, library_total)


def load_verify_info(
    cfg: ProjectConfig,
    library_vas: frozenset[int] | set[int] = frozenset(),
    raw: dict[str, Any] | None = None,
    *,
    sources: list[Path] | None = None,
    counts: tuple[int, int, int, int] | None = None,
) -> VerifyInfo | None:
    """Load last verify summary from the verify cache file.

    Passes on *library_vas* are also counted separately: verify compiles
    them, but status leaves library code out of progress.  *raw* is the
    already-validated document when the caller has one, so a run that also
    needs the effective statuses reads the cache once.
    """
    from rebrew.metadata.functions import metadata_path
    from rebrew.verify.cache import cache_path_for

    cache_path = cache_path_for(cfg, for_read=True)
    if raw is None:
        raw = load_cache_raw(cfg)
    if raw is None:
        return None

    entries = raw.get("entries")
    if not isinstance(entries, dict) or not entries:
        return None

    if counts is None:
        _unused, counts_tuple = _verify_details_and_counts(raw, library_vas)
    else:
        counts_tuple = counts
    passed, failed, library_passed, library_total = counts_tuple

    # ISO-8601 with explicit offset, like every instant the package emits:
    # " UTC" breaks ``datetime.fromisoformat``; minute truncation would merge
    # consecutive runs.
    cache_mtime_ns: int | None
    try:
        st = cache_path.stat()
        from rebrew.metadata.document import utc_from_epoch_ns

        timestamp = utc_from_epoch_ns(st.st_mtime_ns).isoformat(timespec="seconds")
        cache_mtime_ns = st.st_mtime_ns
    except OSError:
        timestamp = ""
        cache_mtime_ns = None
    # Stale when a source or function metadata (SIZE/CFLAGS/TOOLCHAIN need no
    # source rewrite) changed after the cache. ``last_change_ns`` includes
    # ctime, so a same-size rewrite restoring the old mtime still reads newer.
    # Stat each path once; chain so a cold ``iter_sources`` walk can stop at
    # the first newer file without materializing the whole tree first.
    # An unreadable cache mtime reports stale.
    stale = cache_mtime_ns is None
    if cache_mtime_ns:
        import itertools
        import os

        os_stat = os.stat
        paths: Any = iter_sources(cfg.reversed_dir, cfg) if sources is None else sources
        for src in itertools.chain(paths, (metadata_path(cfg),)):
            try:
                if last_change_ns(os_stat(src)) > cache_mtime_ns:
                    stale = True
                    break
            except OSError:
                continue

    return VerifyInfo(
        timestamp=timestamp,
        passed=passed,
        failed=failed,
        total=passed + failed,
        stale=stale,
        library_passed=library_passed,
        library_total=library_total,
    )


def load_verify_statuses(cfg: ProjectConfig, raw: dict[str, Any] | None = None) -> dict[int, str]:
    """Load per-VA verify statuses from the verify cache.

    Returns a dict mapping VA -> verify status (e.g. "EXACT", "NEAR_MATCHING",
    "COMPILE_ERROR").  Used to override optimistic source statuses. *raw* is
    the already-validated document when the caller has one.
    """
    details = load_verify_details(cfg, raw=raw)
    return {va: status for va, (status, _effective) in details.items()}


def load_verify_details(
    cfg: ProjectConfig, raw: dict[str, Any] | None = None
) -> dict[int, tuple[str, bool]]:
    """Load per-VA ``(status, effective_match)`` from the verify cache.

    *effective_match* marks register-allocation differences that may be worth
    proving. *raw* is the already-validated
    document when the caller has one.
    """
    if raw is None:
        raw = load_cache_raw(cfg)
    if raw is None:
        return {}
    details, _counts = _verify_details_and_counts(raw, frozenset())
    return details


#: Fill bytes the linker and compiler place between functions.
_PADDING_BYTES = b"\xcc\x90\x00"


def _gap_fill(chunk: bytes, fill_bytes: bytes) -> tuple[int, int]:
    """Edge fill in one gap chunk as ``(fill, first_unattributed_index)``.

    Recognize fill at the edges; zero operands inside unknown code are not
    alignment. ``bytes.strip`` scans in C.
    """
    lead_stripped = chunk.lstrip(fill_bytes)
    lead = len(chunk) - len(lead_stripped)
    # Trailing fill sits after the leading run, so stripping the already
    # left-stripped bytes gives the same interior as a full strip, without
    # rescanning the leading fill.
    fill = len(chunk) - len(lead_stripped.rstrip(fill_bytes))
    return fill, lead


def _count_gap(
    chunk: bytes, padding: int, unattributed: int, fill_bytes: bytes = _PADDING_BYTES
) -> tuple[int, int]:
    """Fold one uncovered *chunk* into the running gap totals."""
    fill, _lead = _gap_fill(chunk, fill_bytes)
    return padding + fill, unattributed + (len(chunk) - fill)


def native_tail_span(
    span_start: int, span_size: int, inventory_size: int, next_start: int | None, text_hi: int
) -> tuple[int, int] | None:
    """Bytes between a matched body and the row's native extent end.

    A discoverer extent can be longer than the annotated body: a split part,
    an internal jump table, or alignment the next entry does not start on.
    Those bytes belong to the discovered function, so attribute them instead
    of leaving them as unattributed ``NO_FUNCTION`` fill.  They stay unmatched:
    the byte comparison only covered *span_size*.
    """
    end = span_start + span_size
    native_end = span_start + inventory_size
    if next_start is not None:
        native_end = min(native_end, next_start)
    native_end = min(native_end, text_hi)
    if native_end <= end:
        return None
    return end, native_end - end


def _similarity_mean(values: list[float]) -> float:
    """Mean of stored similarities without intermediate overflow.

    ``sum(values) / len(values)`` overflows to inf for hand-edited finite
    similarities near float max (two 1e308 entries), and that inf then
    breaks JSON output (``allow_nan=False``). The scaled ``fsum`` below
    stays finite for every finite input. Empty or non-finite input reads
    as 0.0 (unmeasured) instead of raising ``ZeroDivisionError`` or
    poisoning JSON output with inf/NaN.
    """
    finite: list[float] = []
    for value in values:
        # bool is an int subclass: float(True) is 1.0 and would invent a
        # 1% mean from a hand-edited ``similarity = true``. Non-finite
        # floats are skipped the same way.
        if isinstance(value, bool):
            continue
        # Check in the input type first: math.isfinite coerces to float and
        # raises OverflowError past float range; such an entry reads as
        # unmeasured instead of crashing the report.
        if isinstance(value, float) and not math.isfinite(value):
            continue
        try:
            as_float = float(value)
        except TypeError, ValueError, OverflowError:
            continue
        # String forms (``"nan"``, ``"inf"``) survive float() as non-finite
        # and would poison fsum / JSON (allow_nan=False) the same way a
        # bare float nan would; re-check after conversion.
        if not math.isfinite(as_float):
            continue
        finite.append(as_float)
    if not finite:
        return 0.0
    try:
        return math.fsum(finite) / len(finite)
    except OverflowError:
        # Intermediate overflow (entries near float max): scale down by the
        # count first, then the sum fits and the mean is exact at scale.
        return math.fsum(value / len(finite) for value in finite)


def _span_intervals(
    text: bytes, text_va: int, spans: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    """Clamp each ``(va, size)`` span to a half-open interval in *text*, sorted."""
    intervals: list[tuple[int, int]] = []
    for va, size in spans:
        lo = max(0, va - text_va)
        hi = min(len(text), va - text_va + size)
        if hi > lo:
            intervals.append((lo, hi))
    intervals.sort()
    return intervals


def classify_text_gaps(
    text: bytes, text_va: int, spans: list[tuple[int, int]], fill_bytes: bytes = _PADDING_BYTES
) -> tuple[int, int]:
    """``(padding, unattributed)``: bytes of *text* in none of *spans*.

    *spans* are ``(va, size)`` function extents. Edge runs of alignment fill
    count as padding; anything else is code or data no known
    function covers (a thunk, a switch table, an undiscovered function).

    Only the complement of the spans is classified: the covered ranges are
    merged into an interval list and the gaps between them are counted in
    place, so the cost tracks the gap bytes rather than the section size.
    """
    intervals = _span_intervals(text, text_va, spans)
    padding = unattributed = 0
    cursor = 0
    for lo, hi in intervals:
        if lo > cursor:
            padding, unattributed = _count_gap(text[cursor:lo], padding, unattributed, fill_bytes)
        cursor = max(cursor, hi)
    if cursor < len(text):
        padding, unattributed = _count_gap(text[cursor:], padding, unattributed, fill_bytes)
    return padding, unattributed


def classify_unattributed_ranges(
    text: bytes, text_va: int, spans: list[tuple[int, int]], fill_bytes: bytes = _PADDING_BYTES
) -> tuple[int, list[tuple[int, int]]]:
    """``(padding, unattributed_ranges)`` for bytes of *text* in no span.

    Edge alignment fill counts as padding; the middle of each gap is returned
    as an absolute ``(va, size)`` range so a caller can tell what the
    unattributed bytes are instead of only how many.
    """
    text_end = text_va + len(text)
    intervals = sorted(
        (va, end)
        for va, size in spans
        if size > 0 and va < text_end and (end := va + size) > text_va
    )
    return _unattributed_intervals(text, text_va, intervals, fill_bytes)


def _unattributed_intervals(
    text: bytes, text_va: int, intervals: list[tuple[int, int]], fill_bytes: bytes
) -> tuple[int, list[tuple[int, int]]]:
    """Classify gaps between ordered absolute intervals overlapping *text*."""
    padding = 0
    ranges: list[tuple[int, int]] = []
    cursor = text_va
    for lo, hi in intervals:
        if lo > cursor:
            chunk = text[cursor - text_va : lo - text_va]
            fill, lead = _gap_fill(chunk, fill_bytes)
            padding += fill
            if len(chunk) > fill:
                ranges.append((cursor + lead, len(chunk) - fill))
        cursor = max(cursor, hi)
    if cursor - text_va < len(text):
        chunk = text[cursor - text_va :]
        fill, lead = _gap_fill(chunk, fill_bytes)
        padding += fill
        if len(chunk) > fill:
            ranges.append((cursor + lead, len(chunk) - fill))
    return padding, ranges


def _text_gap_ranges(
    cfg: ProjectConfig, spans: list[tuple[int, int]], info: BinaryInfo | None = None
) -> tuple[int, list[tuple[int, int]]] | None:
    """:func:`classify_unattributed_ranges` over the target's ``.text``.

    A target without one (NE: ``SEG1``..``SEGn``) is classified over every
    code section, the set its ``text_size`` sums. *info* is the caller's
    already-parsed target binary; passing it saves one full parse per
    status run.
    """
    if info is None:
        if not cfg.target_binary.is_file():
            return None
        try:
            from rebrew.formats.binary_loader import load_binary

            info = load_binary(cfg.target_binary)
        except (OSError, ValueError) as exc:
            log.warning("cannot load %s for .text gap ranges: %s", cfg.target_binary, exc)
            return None
    text = info.sections.get(".text")
    code = [text] if text is not None else [s for s in info.sections.values() if s.is_code]
    if not code:
        log.warning("%s has no code section for .text gap ranges", cfg.target_binary)
        return None
    # For multiple code sections, merge once so each section takes only
    # the intervals it overlaps. The single-section gap walk can consume
    # overlapping intervals directly.
    merged = (
        merge_claimed([(va, va + size) for va, size in spans if size > 0])
        if len(code) > 1
        else None
    )
    start_of = itemgetter(0)
    end_of = itemgetter(1)
    # Gap fill is the configured arch's preset table (``ProjectConfig.padding_bytes``
    # via ``arch_padding_bytes``); ``_PADDING_BYTES`` (x86) is the default when no
    # arch is named.
    fill_bytes = bytes(getattr(cfg, "padding_bytes", _PADDING_BYTES))
    padding = 0
    ranges: list[tuple[int, int]] = []
    for sec in code:
        # _nonneg_int: a corrupt bool/float/negative offset or size must not
        # invent a 1-byte code window (True), truncate a float (12.9 -> 12),
        # or slice from the end of the image (file_offset=-5, large extent).
        off = _nonneg_int(sec.file_offset)
        size = _nonneg_int(sec.size) or 0
        raw = _nonneg_int(sec.raw_size) or 0
        va = _nonneg_int(sec.va) or 0
        extent = min(size, raw)
        if off is None or extent <= 0:
            continue
        sec_bytes = info.data[off : off + extent]
        if merged is None:
            sec_padding, sec_ranges = classify_unattributed_ranges(sec_bytes, va, spans, fill_bytes)
        else:
            first = bisect.bisect_right(merged, va, key=end_of)
            stop = bisect.bisect_left(merged, va + len(sec_bytes), key=start_of)
            sec_padding, sec_ranges = _unattributed_intervals(
                sec_bytes, va, merged[first:stop], fill_bytes
            )
        padding += sec_padding
        ranges += sec_ranges
    return padding, ranges


def _matching_embedded_bytes(
    cfg: ProjectConfig,
    reference: BinaryInfo,
    items: list[tuple[int, int]],
    pieces: list[tuple[int, int]],
) -> tuple[int, bytes | None]:
    """Credit embedded data reproduced at its reference VA in the configured raw link. Each
    item (its pieces outside function claims) counts whole when every byte is equal, else not
    at all, as a function does; a byte shared by overlapping items counts once.

    Also returns the loaded ``raw_link`` bytes so :func:`attach_file_similarity`
    avoids reading the file a second time.
    """
    from rebrew.formats.binary_loader import load_binary

    raw_link = getattr(cfg, "raw_link", None)
    if not pieces or raw_link is None:
        return 0, None
    raw_path = Path(raw_link)
    if not raw_path.is_absolute():
        raw_path = cfg.root / raw_path
    try:
        if raw_path.samefile(cfg.target_binary):
            return 0, None
        built = load_binary(raw_path)
    except (OSError, ValueError) as exc:
        # An unreadable configured raw_link is a broken link, not "nothing
        # reproduced": log it so the zero credit is diagnosable, without
        # failing the best-effort status report.
        log.warning(
            "raw_link %s could not be read for status credit; counting no reproduced bytes: %s",
            raw_path,
            exc,
        )
        return 0, None
    built_data = built.data
    section = built.sections.get(".text")
    if section is None:
        return 0, built_data
    # _nonneg_int: a corrupt bool/float/negative .text bound must not invent a
    # 1-byte window that credits embedded data outside the real section.
    sec_va = _nonneg_int(section.va) or 0
    sec_size = _nonneg_int(section.size) or 0
    raw = _nonneg_int(section.raw_size) or 0
    end = sec_va + min(sec_size, raw)
    # Invariants for the piece loop: the built .text bounds/offset and the
    # reference's .text offset are fixed. Slicing by offset is the verbatim
    # body of extract_bytes_at_va(trim_padding=False) for a piece inside
    # .text (which the bounds check already bounds to the raw extent), so
    # no per-piece section search runs; expected length is checked before
    # comparing, as before.
    ref_section = reference.sections.get(".text")
    if ref_section is None:
        return 0, built_data
    ref_va = _nonneg_int(ref_section.va) or 0
    ref_size = _nonneg_int(ref_section.size) or 0
    ref_raw = _nonneg_int(ref_section.raw_size) or 0
    ref_end = ref_va + min(ref_size, ref_raw)
    built_off = (_nonneg_int(section.file_offset) or 0) - sec_va
    ref_off = (_nonneg_int(ref_section.file_offset) or 0) - ref_va
    ref_data = reference.data
    built_len = len(built_data)
    ref_len = len(ref_data)
    view = memoryview(ref_data)

    def reproduced(lo: int, hi: int) -> bool:
        if not sec_va <= lo < hi <= end:
            return False
        # Same extent check extract_bytes_at_va makes for the reference:
        # a piece past its .text raw extent reads short, hence no credit.
        if not ref_va <= lo < hi <= ref_end:
            return False
        size = hi - lo
        b_start = built_off + lo
        if b_start < 0 or b_start + size > built_len:
            return False
        r_start = ref_off + lo
        if r_start < 0 or r_start + size > ref_len:
            return False
        return built_data.startswith(view[r_start : r_start + size], b_start)

    # Item membership is constant between consecutive endpoints. Split
    # the unclaimed union there so each byte is compared at most once.
    # A mismatch anywhere in a part disqualifies every item covering it.
    cuts = sorted({point for item in items for point in item})
    failed: list[int] = []
    index = 0
    for lo, hi in pieces:
        while index < len(cuts) and cuts[index] <= lo:
            index += 1
        while index < len(cuts) and cuts[index] < hi:
            if not reproduced(lo, cuts[index]):
                failed.append(lo)
            lo = cuts[index]
            index += 1
        if not reproduced(lo, hi):
            failed.append(lo)
    if not failed:
        return sum(hi - lo for lo, hi in pieces), built_data

    credited = []
    for lo, hi in items:
        first = bisect.bisect_left(failed, lo)
        if first == len(failed) or failed[first] >= hi:
            credited.append((lo, hi))
    return sum(hi - lo for lo, hi in _clip_merged(merge_claimed(credited), pieces)), built_data


def _split_tail_fill(
    cfg: ProjectConfig, ranges: list[tuple[int, int]], info: BinaryInfo | None = None
) -> tuple[int, list[tuple[int, int]]]:
    """Split native tails into ``(fill_bytes, measured_ranges)``.

    A native tail beyond the compiled body is either fill or code the compile
    never measured.  Only fill leaves the unverified bucket, so a table is not
    reclassified as padding by a byte-looking guess. *info* is the caller's
    already-parsed target binary.
    """
    if not ranges or (info is None and not cfg.target_binary.is_file()):
        return 0, list(ranges)
    try:
        from rebrew.binary.sections import is_all_padding
        from rebrew.formats.binary_loader import PADDING_BYTES

        if info is None:
            from rebrew.formats.binary_loader import load_binary

            info = load_binary(cfg.target_binary)
        sec = info.sections[".text"]
    except (OSError, KeyError, ValueError) as exc:
        log.warning("cannot load %s for tail fill split: %s", cfg.target_binary, exc)
        return 0, list(ranges)
    # _nonneg_int: a corrupt bool/float/negative .text window must not invent a
    # 1-byte slice that reclassifies every native tail as non-fill, or read
    # the image tail via a negative file_offset slice.
    off = _nonneg_int(sec.file_offset)
    size = _nonneg_int(sec.size) or 0
    raw = _nonneg_int(sec.raw_size) or 0
    va = _nonneg_int(sec.va) or 0
    extent = min(size, raw)
    if off is None or extent <= 0:
        return 0, list(ranges)
    text_bytes = info.data[off : off + extent]
    fill = 0
    kept: list[tuple[int, int]] = []
    for lo, span in ranges:
        start = lo - va
        chunk = text_bytes[start : start + span]
        if len(chunk) == span and is_all_padding(chunk, PADDING_BYTES):
            fill += span
        else:
            kept.append((lo, span))
    return fill, kept


def compute_text_size(cfg: ProjectConfig) -> int:
    """Compute .text section size from binary headers. Returns 0 if unavailable."""
    if not cfg.target_binary.exists():
        return 0
    try:
        from rebrew.binary.sections import get_text_section_size

        return get_text_section_size(
            cfg.target_binary,
            root=getattr(cfg, "root", None),
            target=str(getattr(cfg, "target_name", "") or ""),
        )
    except (ImportError, OSError, ValueError) as exc:
        # 0 hides the byte-coverage bar, which reads as "no coverage" rather
        # than "the section headers could not be read".
        log.warning(".text size unavailable, byte coverage omitted: %s", exc)
        return 0


def merge_claimed(claimed: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort half-open intervals and union the ones that overlap or touch.

    Subtraction needs only the union, and a merged list is disjoint, so
    :func:`unclaimed` can bisect to the first overlapping claim instead of
    walking every earlier function in the section.

    Exact half-open unions, bit for bit with the scalar merge below. Routes
    through :func:`rebrew.utils.numpy_module` so tests can force each lane the
    same way as ``merged_span_bytes`` / ``ne_compare``; when the probe is empty
    the scalar merge keeps the same intervals.
    """
    n = len(claimed)
    if n >= MERGED_SPAN_NP_THRESHOLD:
        np = numpy_module()
        if np is not None:
            import itertools

            try:
                # int64 lanes truncate floats and coerce bools silently, so
                # only exact int pairs may take them; anything else (and
                # over-int64 ints, via OverflowError below) keeps scalar.
                if not all(
                    len(pair) == 2 and type(lo) is int and type(hi) is int
                    for pair in claimed
                    for lo, hi in (pair,)
                ):
                    raise TypeError("non-int claim")
                arr = np.fromiter(
                    itertools.chain.from_iterable(claimed), dtype=np.int64, count=2 * n
                ).reshape(-1, 2)
                starts = arr[:, 0]
                ends = arr[:, 1]
                valid = ends > starts
                if not np.any(valid):
                    return []
                starts = starts[valid]
                ends = ends[valid]
                order = np.argsort(starts, kind="quicksort")
                starts = starts[order]
                max_ends = np.maximum.accumulate(ends[order])
                gap_idx = np.flatnonzero(starts[1:] > max_ends[:-1])
                out_starts = np.empty(gap_idx.size + 1, dtype=np.int64)
                out_ends = np.empty(gap_idx.size + 1, dtype=np.int64)
                out_starts[0] = starts[0]
                out_ends[-1] = max_ends[-1]
                if gap_idx.size:
                    out_starts[1:] = starts[gap_idx + 1]
                    out_ends[:-1] = max_ends[gap_idx]
                return list(zip(out_starts.tolist(), out_ends.tolist(), strict=True))
            except OverflowError, ValueError, TypeError:
                pass
    merged: list[tuple[int, int]] = []
    for lo, hi in sorted(claimed):
        if hi <= lo:
            continue
        if merged and lo <= merged[-1][1]:
            if hi > merged[-1][1]:
                merged[-1] = (merged[-1][0], hi)
        else:
            merged.append((lo, hi))
    return merged


def unclaimed(lo: int, hi: int, claimed: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Subtract *claimed* (sorted and disjoint) half-open intervals from a span."""
    if hi <= lo:
        return []
    index = bisect.bisect_left(claimed, (lo, lo))
    if index and claimed[index - 1][1] > lo:
        index -= 1
    pieces: list[tuple[int, int]] = []
    cursor = lo
    count = len(claimed)
    while index < count:
        claim_lo, claim_hi = claimed[index]
        index += 1
        if claim_lo >= hi:
            break
        if claim_hi <= cursor:
            continue
        if claim_lo > cursor:
            pieces.append((cursor, claim_lo))
        cursor = claim_hi
        if cursor >= hi:
            break
    if cursor < hi:
        pieces.append((cursor, hi))
    return pieces


#: ``load_data`` return value: inventory functions, resolved rows, and the
#: VA-to-file navigation map.
SourceData = tuple[list[Any], dict[int, dict[str, str]], dict[int, str]]


def _clip_merged(
    spans: list[tuple[int, int]], ranges: list[tuple[int, int]]
) -> Iterator[tuple[int, int]]:
    """Intersect two sorted, disjoint unions, advancing at least one end per step."""
    i = j = 0
    while i < len(spans) and j < len(ranges):
        lo, hi = spans[i]
        start, end = ranges[j]
        if lo < end and start < hi:
            yield max(lo, start), min(hi, end)
        if hi <= end:
            i += 1
        if end <= hi:
            j += 1


def data_byte_coverage(
    spans: list[tuple[int, int]], ranges: list[tuple[int, int]]
) -> tuple[int, int]:
    """Covered bytes inside *ranges*, and the size of their union.

    *spans* are half-open symbol extents. A symbol that runs
    past the file-backed range is clipped. Overlap counts once.
    """
    # A single section can be clipped during the union itself. Avoid sorting
    # the symbols twice and keeping a second copy of every intersection.
    if len(ranges) == 1:
        lo, hi = ranges[0]
        if hi <= lo:
            return 0, 0
        return merged_span_bytes(spans, section=(lo, hi - lo)), hi - lo

    # Union each side first. Clipping every pair can otherwise materialize
    # len(spans) * len(ranges) intersections for a single covered run.
    merged_ranges = merge_claimed(ranges)
    total = sum(hi - lo for lo, hi in merged_ranges)
    if not spans or not merged_ranges:
        return 0, total
    clipped = _clip_merged(merge_claimed(spans), merged_ranges)
    return sum(hi - lo for lo, hi in clipped), total


def pe_data_directory(info: BinaryInfo, kind: str) -> tuple[int, int]:
    """``(va, size)`` of the PE data directory *kind* (``IAT``, ``IMPORT_TABLE``), or ``(0, 0)``.

    Read from :attr:`BinaryInfo.data_directories`, which the loader fills for
    either optional-header magic. A directory the image does not carry is
    ``(0, 0)``: the caller must not treat that as an address to cut, and
    ``(0, 0)`` is the only value that says "absent".
    """
    for directory in info.data_directories:
        if directory.kind == kind:
            # _nonneg_int: a corrupt bool/float/negative directory entry must
            # not invent a 1-byte cut (True) at VA 1, or a negative VA with a
            # large size that carves .data out of postlink accounting.
            va = _nonneg_int(directory.va)
            size = _nonneg_int(directory.size)
            if va is None or size is None:
                return 0, 0
            return va, size
    return 0, 0


def cut_range(ranges: list[tuple[int, int]], lo: int, hi: int) -> list[tuple[int, int]]:
    """Drop ``[lo, hi)`` from every range."""
    if hi <= lo:
        return ranges
    out: list[tuple[int, int]] = []
    for start, end in ranges:
        if hi <= start or lo >= end:
            out.append((start, end))
            continue
        if start < lo:
            out.append((start, min(end, lo)))
        if hi < end:
            out.append((max(start, hi), end))
    return [(a, b) for a, b in out if b > a]


def target_binary(cfg: ProjectConfig) -> tuple[Path, BinaryInfo] | None:
    """Path and parse of the configured target binary, or None if unusable."""
    path = getattr(cfg, "target_binary", None)
    if path is None:
        return None
    binary = Path(path)
    if not binary.is_file():
        return None
    try:
        from rebrew.formats.binary_loader import load_binary

        return binary, load_binary(binary)
    except (OSError, KeyError, ValueError) as exc:
        log.warning("cannot load %s for target binary: %s", path, exc)
        return None


def initialized_data_ranges(
    cfg: ProjectConfig, info: BinaryInfo | None = None
) -> list[tuple[int, int]]:
    """File-backed ``.data`` and ``.rdata`` the link is responsible for.

    Virtual size past the raw size is the BSS tail: those bytes are not in
    the file, so their verdicts count symbols rather than initialized bytes.
    Raw size past the virtual size is file alignment. The overlap is the
    initialized bytes a verified symbol can cover.

    The IAT and the import directory through the end of ``.rdata`` are not
    in that overlap. ``postlink`` copies both from the reference, so a raw
    link that differs there has not lost game data. *info* is the caller's
    already-parsed target binary.
    """
    if info is None:
        loaded = target_binary(cfg)
        if loaded is None:
            return []
        _path, info = loaded
    ranges: list[tuple[int, int]] = []
    for name in (".data", ".rdata"):
        sec = info.sections.get(name)
        if sec is None:
            continue
        # _nonneg_int: bare int() truncates a float size (12.9 -> 12) and
        # invents 1 from bool True; a negative VA would cut the wrong window.
        size = _nonneg_int(sec.size) or 0
        raw_size = _nonneg_int(sec.raw_size) or 0
        extent = min(size, raw_size)
        if extent > 0:
            start = _nonneg_int(sec.va) or 0
            ranges.append((start, start + extent))
    for cut_start, cut_end in postlink_copied_ranges(cfg, info=info):
        ranges = cut_range(ranges, cut_start, cut_end)
    return ranges


def postlink_copied_ranges(
    cfg: ProjectConfig, info: BinaryInfo | None = None
) -> list[tuple[int, int]]:
    """IAT, and the import directory through the end of ``.rdata``.

    ``postlink`` copies both from the reference. A raw-link difference there
    is not a data row the status table should call drift. *info* is the
    caller's already-parsed target binary.
    """
    if info is None:
        loaded = target_binary(cfg)
        if loaded is None:
            return []
        _path, info = loaded
    rdata = info.sections.get(".rdata")
    rdata_end = 0
    if rdata is not None:
        size = _nonneg_int(rdata.size) or 0
        raw_size = _nonneg_int(rdata.raw_size) or 0
        extent = min(size, raw_size)
        if extent > 0:
            rdata_end = (_nonneg_int(rdata.va) or 0) + extent
    copied: list[tuple[int, int]] = []
    iat_va, iat_size = pe_data_directory(info, "IAT")
    imp_va, _imp_size = pe_data_directory(info, "IMPORT_TABLE")
    # _nonneg_int: a monkeypatched or corrupt bool/float/negative directory
    # size must not invent a 1-byte cut (True), truncate a float (12.9 -> 12),
    # or carve .data with a negative VA.
    iat_va = _nonneg_int(iat_va) or 0
    iat_size = _nonneg_int(iat_size) or 0
    imp_va = _nonneg_int(imp_va) or 0
    if iat_size > 0:
        copied.append((iat_va, iat_va + iat_size))
    if imp_va and rdata_end > imp_va:
        copied.append((imp_va, rdata_end))
    return copied


def span_is_copied(va: int, size: int, copied: list[tuple[int, int]]) -> bool:
    """True when ``[va, va + size)`` sits entirely inside a copied range.

    *copied* is walked per data row by the status/todo collectors over a
    2-range list today, so the linear scan is the right shape; callers
    passing a long range list sort it once and probe with
    :func:`copied_span_index` instead.
    """
    if size <= 0:
        return False
    end = va + size
    return any(lo <= va and end <= hi for lo, hi in copied)


def copied_span_index(copied: list[tuple[int, int]]) -> Callable[[int, int], bool]:
    """Return an O(log n) ``span_is_copied`` probe over *copied*, sorted once.

    The closure captures the sorted ranges and their starts; each probe
    binary-searches the last range starting at or before ``va`` — the only
    range that can contain ``[va, va+size)`` when ranges are disjoint.
    Overlapping ranges fall back to the linear predicate so a probe whose
    containing range is not the last starter still answers correctly.
    """
    ordered = sorted(copied)
    starts = [lo for lo, _hi in ordered]
    disjoint = all(prev[1] <= nxt[0] for prev, nxt in pairwise(ordered))

    def contains(va: int, size: int) -> bool:
        if size <= 0 or not ordered:
            return False
        end = va + size
        if not disjoint:
            return any(lo <= va and end <= hi for lo, hi in ordered)
        index = bisect.bisect_right(starts, va) - 1
        return index >= 0 and end <= ordered[index][1]

    return contains


def _trusted_status_map(
    trusted: Any, root: Path, reversed_dir: Path, filenames_by_va: dict[int, str]
) -> dict[int, str]:
    """Trusted status per VA, resolving each unique binding path once.

    :meth:`~rebrew.workspace.status.TrustedCoverage.verdict` resolves its
    source on every call. A status report asks once per function, so many
    VAs that share a file would repeat the same ``Path.resolve``. Match that
    predicate with a filename-keyed relative-path cache instead.
    """
    resolved_root = root.resolve()
    rel_by_name: dict[str, str | None] = {}

    def rel_source(filename: str) -> str | None:
        if not filename:
            return None
        if filename in rel_by_name:
            return rel_by_name[filename]
        try:
            source = (reversed_dir / filename).resolve()
        except OSError:
            rel_by_name[filename] = None
            return None
        if not source.is_relative_to(resolved_root):
            rel_by_name[filename] = None
            return None
        name = source.relative_to(resolved_root).as_posix()
        # NFC: records carry the NFC identity; an NFD on-disk spelling on a
        # decomposing volume must still match (see ``TrustedVerification``).
        if not name.isascii():
            name = unicodedata.normalize("NFC", name)
        rel_by_name[filename] = name
        return name

    records = {record.va: record for record in trusted.records}
    out: dict[int, str] = {}
    for va, filename in filenames_by_va.items():
        record = records.get(va)
        if record is None:
            out[va] = "UNKNOWN"
            continue
        rel = rel_source(filename)
        out[va] = record.status if rel is not None and record.source == rel else "UNKNOWN"
    return out


#: Sentinel for "caller did not supply the validated verify-cache document".
#: ``None`` is a supplied value (no cache), so it cannot mark omission.
_VERIFY_CACHE_UNSET: Any = object()


_FAST_STATUSES = frozenset(
    {
        "EXACT",
        "RELOC",
        "PROVEN",
        "NEAR_MATCHING",
        "STUB",
        "SKIP",
        "COMPILE_ERROR",
        "EXTRACT_ERROR",
    }
)


def collect_status(
    cfg: ProjectConfig,
    *,
    tree: list[Path] | None = None,
    data: SourceData | None = None,
    metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
    trusted: Any = None,
    bound_inventory: list[dict[str, Any]] | None = None,
    source_bindings: Any = None,
    verify_raw: Any = _VERIFY_CACHE_UNSET,
) -> StatusReport:
    """Collect all project health data into a StatusReport.

    This is the single testable entry point for status data collection.
    It reads source bindings, metadata, and function structure (no compilation).

    When a verify cache exists, its byte verdicts override metadata statuses so
    that functions which fail verification (NEAR_MATCHING, COMPILE_ERROR) are
    not counted as byte-matched.  Metadata PROVEN/SKIP always win, and a
    metadata STUB wins over the cache's MISSING_SIZE (see
    :func:`effective_status`).

    *tree* and *data* are a :func:`rebrew.source.discovery.scan_files` result and the
    matching :func:`rebrew.naming.load_data` result for this config.  A caller
    that already loaded them (``todo`` does) passes both so the scan and
    source-binding pass are not repeated.

    *bound_inventory* is the retained inventory (``trusted_function_list``) a
    caller has already bound *trusted* against for this config and *tree*
    (``trusted.bind``); the source scan and the bind are not repeated.

    *verify_raw* is the already-validated verify-cache document
    (:func:`load_cache_raw` result, ``None`` when absent) a caller that also
    needs the per-VA statuses (``todo`` does) has loaded; passing it skips the
    second whole-file hash and entries walk this function would otherwise pay.
    """
    from rebrew.naming import load_data
    from rebrew.source.discovery import iter_source_strs, scan_file_strs

    report = StatusReport(target=cfg.target_name, binary=str(cfg.target_binary), arch=cfg.arch)

    # Reuse the reversed-tree walk for source counts and source and library bindings.
    scan_tree: Any = tree if tree is not None else scan_file_strs(cfg.reversed_dir)

    try:
        if data is not None:
            ghidra_funcs, existing, _covered_vas = data
        elif source_bindings is not None:
            ghidra_funcs, existing, _covered_vas = load_data(
                cfg, tree=scan_tree, metadata=metadata, source_bindings=source_bindings
            )
        else:
            ghidra_funcs, existing, _covered_vas = load_data(cfg, tree=scan_tree, metadata=metadata)
        from rebrew.naming import external_vas, inside_annotated_vas, scope_to_target

        # Before scoping: external .lib rows (library modules such as D3DX8,
        # MSVCRT) leave the denominators whatever the module; identified
        # external code is not pending work. Flagged by
        # `targets.<name>.external_libs` plus LIBRARY binding rows.
        library_vas = external_vas(existing, getattr(cfg, "external_libs", None))
        existing = scope_to_target(existing, cfg)
        if trusted is not None:
            from rebrew.catalog.loaders import (
                scan_reversed_dir,
                trusted_function_list,
                trusted_function_sizes,
            )

            inventory = bound_inventory
            if inventory is None:
                inventory = trusted_function_list(cfg)
                path_tree = tree if tree is not None else [Path(s) for s in scan_tree]
                trusted.bind(
                    cfg,
                    scan_reversed_dir(cfg.reversed_dir, cfg=cfg, scanned=path_tree),
                    inventory,
                )
            sizes = trusted_function_sizes(inventory)
            # Resolve each unique binding path once: verdict() re-resolves
            # per call, and a trusted report asks once per function VA.
            status_by_va = _trusted_status_map(
                trusted,
                Path(cfg.root),
                Path(cfg.reversed_dir),
                {va: info["filename"] for va, info in existing.items() if va in sizes},
            )
            existing = {
                va: {
                    **info,
                    "size": str(sizes[va]),
                    "status": status_by_va.get(va, "UNKNOWN"),
                    "kind": "FUNCTION",
                    "source": "",
                }
                for va, info in existing.items()
                if va in sizes
            }
    except (OSError, KeyError, ValueError) as exc:
        if trusted is not None:
            raise
        # Degrade to a zeroed report. ValueError is what loaders raise for a
        # corrupt structure JSON. Report the failure: a zeroed panel reads as
        # "no work left" on a project with thousands of pending functions.
        log.warning(
            "status: could not load the function inventory (%s: %s); reporting zeroed coverage",
            type(exc).__name__,
            exc,
        )
        report.load_error = f"{type(exc).__name__}: {exc}"
        attach_file_similarity(report, cfg)
        return report

    # type() rejects bool: isinstance(True, int) would store size 1 and move
    # matched_bytes; a float size would poison integer byte totals. Same rule
    # as naming._clip_to_next_start for inventory extents. A bool VA would
    # key the map at 1 and invent a span at the image base.
    size_by_va: dict[int, int] = {
        f.va: f.size if type(f.size) is int and f.size >= 0 else 0
        for f in ghidra_funcs
        if type(f.va) is int
    }
    ghidra_vas = size_by_va.keys()

    # Count FUNCTION rows and inventory entries, excluding recorded library
    # attributions. Vendored library code tracked as FUNCTION still counts;
    # this classification describes tracked work, not the code's origin.
    function_vas = (
        {va for va in existing if va not in library_vas} if library_vas else set(existing)
    )
    # Switch arms and split bodies inside an annotated function are not
    # functions (the same rule `rebrew todo` applies).
    pseudo_vas = inside_annotated_vas(ghidra_funcs, existing) if trusted is None else set()
    report.total_functions = len(function_vas | (ghidra_vas - library_vas - pseudo_vas))
    report.covered_functions = len(function_vas)

    src_dir = Path(cfg.reversed_dir)
    source_strs = iter_source_strs(src_dir, cfg, scanned=scan_tree)
    report.source_files = len(source_strs)

    # Verify cache for the effective-status overlay: metadata may say RELOC
    # while verify says STUB. A cached byte verdict wins except against
    # metadata PROVEN/SKIP; metadata STUB wins over a cached MISSING_SIZE
    # (effective_status). One validated read serves
    # per-VA details and the summary, since each load deep-copies the document.
    if trusted is not None:
        cache_raw = None
    elif verify_raw is _VERIFY_CACHE_UNSET:
        cache_raw = load_cache_raw(cfg)
    else:
        cache_raw = verify_raw
    # One entries walk yields both the per-VA details and the summary counts:
    # load_verify_details and load_verify_info each re-walked every entry
    # (VA parse + status check), so collect_status paid the pass twice.
    verify_details, verify_counts = (
        _verify_details_and_counts(cache_raw, library_vas)
        if trusted is None
        else ({}, (0, 0, 0, 0))
    )
    verify_statuses = {va: status for va, (status, _eff) in verify_details.items()}

    similarity_values: dict[str, list[float]] = {}
    # Single pass: status breakdown + byte-level coverage.
    status_counts: dict[str, int] = {}
    loaded = target_binary(cfg)
    text_section = loaded[1].sections.get(".text") if loaded is not None else None
    # Pseudo-functions (switch arms inside an annotated function) are not
    # starts: cutting at one gave the arm the rest of its matched parent.
    starts = sorted((size_by_va.keys() | existing.keys()) - pseudo_vas)
    next_start_map = dict(pairwise(starts))
    inventory_starts = sorted(size_by_va) if text_section is not None else []

    # _nonneg_int: bare section.size can be a corrupt float/bool/negative on a
    # hand-built BinaryInfo; .data/.rdata already sanitize the same way.
    if text_section is not None:
        text_lo = _nonneg_int(text_section.va) or 0
        _text_size = _nonneg_int(text_section.size) or 0
        text_hi = text_lo + _text_size
    else:
        text_lo = 0
        text_hi = 0
        _text_size = 0

    def _span(va: int, info: dict[str, str]) -> tuple[int, int]:
        """Start and size of *va*, clipped to .text and the next function.

        A compiled function's annotated SIZE is what verify compared, so it
        wins; the inventory extent can include padding or a split body.
        Library extents can be truncated in either annotation or discovery
        (for example, at the first return before another branch's epilogue),
        so retain the larger extent, bounded by the next function and .text.
        """
        # Bare int() truncates a hand-edited float size (12.9 -> 12) and
        # invents 1 from a bool; _nonneg_int rejects those and negatives
        # (``try_parse_int(-5) or 0`` keeps -5), so a corrupt size reads as
        # unknown instead of moving matched_bytes the wrong way.
        raw_size = info.get("size")
        if type(raw_size) is int and raw_size >= 0:
            annotated = raw_size
        elif type(raw_size) is str and raw_size.isascii() and raw_size.isdigit():
            annotated = int(raw_size) if len(raw_size) <= 4000 else _size_from_string(raw_size)
        else:
            annotated = _nonneg_int(raw_size) or 0
        inventory = size_by_va.get(va, 0)
        size = max(inventory, annotated) if va in library_vas else (annotated or inventory)
        size = max(0, size)
        nxt = next_start_map.get(va)
        if nxt is not None and va + size > nxt:
            size = nxt - va
        if text_section is not None:
            lo = max(va, text_lo)
            hi = min(va + size, text_hi)
            va, size = lo, max(0, hi - lo)
        return va, size

    matched_bytes = 0
    unmatched_bytes = 0
    spans: list[tuple[int, int]] = []
    native_tails: list[tuple[int, int]] = []
    naked_matched = 0
    naked_bytes = 0
    verify_overrides = 0
    verify_missing_size = 0
    effective_matches = 0
    library_identified = 0
    derived_starts: set[int] = set()
    has_verify_statuses = bool(verify_statuses)
    has_verify_details = bool(verify_details)
    has_text_section = text_section is not None
    has_library_vas = bool(library_vas)
    fast_statuses = _FAST_STATUSES
    matched_statuses = MATCHED_STATUSES
    status_bytes = report.status_bytes
    module_status = report.module_status
    status_counts_get = status_counts.get
    status_bytes_get = status_bytes.get
    module_status_get = module_status.get
    size_by_va_get = size_by_va.get
    next_start_get = next_start_map.get
    verify_statuses_get = verify_statuses.get
    verify_details_get = verify_details.get
    spans_append = spans.append

    for va, info in existing.items():
        # External .lib attributions (library match identifications, modules in
        # external_libs) are not reversing progress, so the progress table counts
        # them apart. They DO count toward .text byte coverage: the deliverable
        # reproduces the whole image, stock-linked library bytes included. The
        # row's STATUS is ignored: the attribution is the identification.
        if has_library_vas and va in library_vas:
            library_identified += 1
            span_va, size = _span(va, info)
            # An import stub of an ELF file is in .plt and owns no byte of .text.
            if size == 0 and text_lo <= va < text_hi:
                derived_starts.add(span_va)
            if trusted is None:
                matched_bytes += size
                status_bytes["LIBRARY"] = status_bytes_get("LIBRARY", 0) + size
            else:
                # Trusted coverage reads the project's classification as which
                # code is library, never as a match: only a trusted verdict
                # matches a library row.
                report.library_bytes += size
                if info.get("status") in matched_statuses:
                    report.library_verified += 1
                    report.library_verified_bytes += size
                    matched_bytes += size
                    status_bytes["LIBRARY"] = status_bytes_get("LIBRARY", 0) + size
            spans_append((span_va, size))
            # Bucketed as LIBRARY: a status left over from before the row was
            # identified as library code would read as reversing progress.
            module = info.get("module") or "?"
            mod_bucket = module_status_get(module)
            if mod_bucket is None:
                module_status[module] = {"LIBRARY": 1}
            else:
                mod_bucket["LIBRARY"] = mod_bucket.get("LIBRARY", 0) + 1
            continue
        ann_status = info.get("status", "STUB")
        # Naked reconstruction (`source = "naked"`): byte-exact via a generated
        # skeleton, reproduced, not decompiled (ct-recomp's NAKED_REQUIRED vs
        # PURE_C_EXACT). Read from the source annotation to survive status churn.
        naked = info.get("source") == "naked"
        v_status = verify_statuses_get(va) if has_verify_statuses else None
        if v_status is None and ann_status in fast_statuses:
            effective = ann_status
        else:
            effective = effective_status(ann_status, v_status)
        if effective != ann_status:
            verify_overrides += 1
        if effective == "MISSING_SIZE":
            verify_missing_size += 1
        if has_verify_details:
            v_det = verify_details_get(va)
            if v_det is not None and v_det[1] and effective not in matched_statuses:
                effective_matches += 1
        status_counts[effective] = status_counts_get(effective, 0) + 1
        score = info.get("similarity")
        if score is not None and effective == ann_status:
            # Hand-edited non-finite/non-numeric similarity: one NaN poisons
            # the mean and breaks JSON output (allow_nan=False). Out-of-range
            # values (metadata field is 0..100) would invent a mean no stored
            # verdict could produce — e.g. 500 beside 50 averages to 275.
            # bool True is an int subclass: float(True) is 1.0 and would
            # invent a 1% similarity from ``similarity = true``. Annotation
            # rows still carry numeric strings (``"75.0"``); float() those.
            if isinstance(score, bool):
                score_value = math.nan
            else:
                try:
                    score_value = float(score)
                except TypeError, ValueError, OverflowError:
                    score_value = math.nan
            if math.isfinite(score_value) and 0.0 <= score_value <= 100.0:
                similarity_values.setdefault(effective, []).append(score_value)

        raw_size = info.get("size")
        if type(raw_size) is int and raw_size >= 0:
            annotated = raw_size
        elif type(raw_size) is str and raw_size.isascii() and raw_size.isdigit():
            annotated = int(raw_size) if len(raw_size) <= 4000 else _size_from_string(raw_size)
        else:
            annotated = _nonneg_int(raw_size) or 0
        inventory_size = size_by_va_get(va, 0)
        size = annotated or inventory_size
        size = max(size, 0)
        nxt = next_start_get(va)
        if nxt is not None and va + size > nxt:
            size = nxt - va
        if has_text_section:
            lo = max(va, text_lo)
            hi = va + size
            hi = min(hi, text_hi)
            span_va = lo
            size = hi - lo if hi > lo else 0
        else:
            span_va = va

        status_bytes[effective] = status_bytes_get(effective, 0) + size
        spans_append((span_va, size))
        if effective in matched_statuses:
            if naked:
                naked_matched += 1
                naked_bytes += size
            matched_bytes += size
        else:
            unmatched_bytes += size
        module = info.get("module") or "?"
        mod_bucket = module_status_get(module)
        if mod_bucket is None:
            module_status[module] = {effective: 1}
        else:
            mod_bucket[effective] = mod_bucket.get(effective, 0) + 1
        if has_text_section and inventory_size > size:
            # Only a discovered entry defines a native boundary. A metadata row
            # without an inventory extent cannot claim the bytes after it, so a
            # split row must not cut the previous entry's native tail short.
            index = bisect.bisect_right(inventory_starts, va)
            next_start = inventory_starts[index] if index < len(inventory_starts) else None
            tail = native_tail_span(span_va, size, inventory_size, next_start, text_hi)
            if tail is not None:
                native_tails.append(tail)
    # One library whose older rows have the older name is one module.
    for module, older in [(name, older_library_module(name)) for name in module_status]:
        for status, count in module_status.pop(older, {}).items() if older else ():
            module_status[module][status] = module_status[module].get(status, 0) + count
    report.similarity = {
        status: {"count": len(values), "mean": _similarity_mean(values)}
        for status, values in similarity_values.items()
    }
    report.status_counts = status_counts
    report.library_identified = library_identified
    report.matched_bytes = matched_bytes
    report.naked_matched = naked_matched
    report.naked_bytes = naked_bytes
    # ``loaded`` already parsed the target this run; its ``text_size`` is the
    # same header read ``compute_text_size`` would re-pay (exists + layout
    # header / LIEF parse) when ``target_binary`` failed. Sanitized like
    # ``_text_size``: a corrupt bool/float/negative size reads as unknown.
    if text_section is not None:
        report.total_text_bytes = _text_size
    elif loaded is not None:
        report.total_text_bytes = _nonneg_int(loaded[1].text_size) or 0
    else:
        report.total_text_bytes = compute_text_size(cfg)
    # Functions nobody has started (not pseudo-functions, not library code).
    for va in ghidra_vas - existing.keys() - library_vas - pseudo_vas:
        span_va, size = _span(va, {})
        unmatched_bytes += size
        report.status_bytes["NO_SOURCE"] = report.status_bytes.get("NO_SOURCE", 0) + size
        spans.append((span_va, size))
    tail_bytes = 0
    tail_ranges: list[tuple[int, int]] = []
    if native_tails:
        claimed = merge_claimed([(va, va + size) for va, size in spans if size > 0])
        for va, size in native_tails:
            for lo, hi in unclaimed(va, va + size, claimed):
                tail_bytes += hi - lo
                tail_ranges.append((lo, hi - lo))
        spans.extend(tail_ranges)
    if tail_ranges:
        # The discoverer extent runs to the next start, so a tail is usually
        # alignment fill after the body: padding, not unverified function bytes.
        fill_bytes, measured = _split_tail_fill(
            cfg, tail_ranges, loaded[1] if loaded is not None else None
        )
        tail_bytes -= fill_bytes
        report.tail_padding_bytes = fill_bytes
        report.unverified_tail_ranges = measured
    if tail_bytes:
        unmatched_bytes += tail_bytes
        report.status_bytes["UNVERIFIED_TAIL"] = tail_bytes

    # An identified LIBRARY row without a recorded extent owns the bytes up to
    # the next known start: only bytes no other span claims (coarse inventory
    # functions and started rows win), never past .text.
    if derived_starts and text_section is not None:
        # Reuse the sanitized .text bounds from above; do not re-read raw
        # section fields that try_parse_int already refused.
        # Sort once: the same unique VAs feed known_starts and the unclaimed walk.
        derived_unique = sorted(derived_starts)
        known_starts = sorted(set(starts) | {min(va, text_hi) for va in derived_unique} | {text_hi})
        claimed = merge_claimed([(span_va, span_va + size) for span_va, size in spans if size > 0])

        derived = 0
        for va in derived_unique:
            lo = max(va, text_lo)
            index = bisect.bisect_right(known_starts, va)
            hi = known_starts[index] if index < len(known_starts) else text_hi
            hi = min(hi, text_hi)
            for piece_lo, piece_hi in unclaimed(lo, hi, claimed):
                length = piece_hi - piece_lo
                if length <= 0:
                    continue
                derived += length
                spans.append((piece_lo, length))
        report.library_derived_bytes = derived
        if trusted is None:
            matched_bytes += derived
            report.matched_bytes = matched_bytes
            report.status_bytes["LIBRARY"] = report.status_bytes.get("LIBRARY", 0) + derived
        else:
            report.library_bytes += derived

    report.unmatched_bytes = unmatched_bytes
    report.verify_overrides = verify_overrides
    report.verify_missing_size = verify_missing_size
    report.effective_matches = effective_matches

    # Data verdicts: count rebrew-data.toml STATUS values written by
    # `verify --data`.  Named symbols only — unnamed inventory rows carry
    # no verdict.
    from rebrew.data.layout import data_symbol_size
    from rebrew.metadata.data import (
        DATA_STATUS_DISPLACED,
        DATA_STATUS_EXACT,
        data_status_bucket,
        load_data_metadata,
        module_visible_in_scope,
        target_scope,
    )

    data_spans: dict[str, list[tuple[int, int]]] = {"verified": [], "drift": [], "unchecked": []}
    copied_ranges = postlink_copied_ranges(cfg, loaded[1] if loaded is not None else None)
    copied_contains = copied_span_index(copied_ranges) if copied_ranges else None
    embedded: list[tuple[int, int]] = []
    scope = target_scope(cfg)
    visible_modules: dict[str, bool] = {}
    visible_get = visible_modules.get
    arch = getattr(cfg, "arch", "x86_32")
    common_sections = frozenset({".data", ".rdata", ".bss", ".text", ".idata"})
    data_sections = report.data_sections
    data_sections_get = data_sections.get
    for (module, va), fields in load_data_metadata(cfg.metadata_dir, deepcopy=False).items():
        vis = visible_get(module)
        if vis is None:
            vis = module_visible_in_scope(module, scope)
            visible_modules[module] = vis
        if not vis:
            continue
        fields_get = fields.get
        if (
            trusted is None
            and text_section is not None
            and fields_get("section") == ".text"
            and fields_get("storage_kind") in {"span", "object", "literal"}
        ):
            extent = fields_get("size")
            # Prefer the sanitized .text bounds; raw_size still needs a
            # _nonneg_int gate so a corrupt float/negative cannot widen the window.
            raw_size = _nonneg_int(text_section.raw_size) or 0
            end = text_lo + min(_text_size, raw_size)
            # type() rejects bool: isinstance(True, int) invents a 1-byte span.
            if type(extent) is int and extent > 0 and text_lo <= va < va + extent <= end:
                embedded.append((va, va + extent))
        if not fields_get("name"):
            continue
        size = data_symbol_size(fields, arch=arch)
        if copied_contains is not None and copied_contains(va, size):
            continue
        if trusted is not None:
            verdict = ""
            bucket = "unchecked"
        else:
            raw_st = fields_get("status")
            if raw_st in (None, "", "UNCHECKED"):
                verdict = ""
                bucket = "unchecked"
            else:
                verdict = str(raw_st).strip().upper()
                bucket = data_status_bucket(verdict)
        if bucket == "verified":
            report.data_verified += 1
            report.data_exact += verdict == DATA_STATUS_EXACT
        elif bucket == "drift":
            report.data_drift += 1
            report.data_displaced += verdict == DATA_STATUS_DISPLACED
        else:
            report.data_unchecked += 1
        raw_sec = fields_get("section")
        if type(raw_sec) is str and raw_sec in common_sections:
            section = raw_sec
        else:
            section = str(raw_sec or "").strip().lower() or "(no section)"
        counts = data_sections_get(section)
        if counts is None:
            counts = {"verified": 0, "drift": 0, "unchecked": 0}
            data_sections[section] = counts
        counts[bucket] += 1
        if size > 0:
            data_spans[bucket].append((va, va + size))
    raw_link_bytes: bytes | None = None
    if embedded and loaded is not None:
        claimed = merge_claimed([(va, va + size) for va, size in spans])
        # Subtract claims from the union, never from every overlapping
        # item. Disjoint inputs give sorted, disjoint remainders.
        pieces = [
            piece for lo, hi in merge_claimed(embedded) for piece in unclaimed(lo, hi, claimed)
        ]
        report.embedded_data_bytes = sum(hi - lo for lo, hi in pieces)
        report.embedded_data_matched_bytes, raw_link_bytes = _matching_embedded_bytes(
            cfg, loaded[1], embedded, pieces
        )
        spans.extend((lo, hi - lo) for lo, hi in pieces)
    gaps = _text_gap_ranges(cfg, spans, loaded[1] if loaded is not None else None)
    if gaps is not None:
        report.padding_bytes = gaps[0] + report.tail_padding_bytes
        report.unattributed_ranges = gaps[1]
        # Any virtual tail with no file bytes remains unaccounted for.
        report.unattributed_bytes = (
            report.total_text_bytes
            - matched_bytes
            - unmatched_bytes
            - report.padding_bytes
            - report.embedded_data_bytes
            - (report.library_bytes - report.library_verified_bytes)
        )
    ranges = initialized_data_ranges(cfg, loaded[1] if loaded is not None else None)
    # Count each byte once. DRIFT beats UNCHECKED beats VERIFIED when
    # overlapping symbols disagree, so uncertainty cannot inflate progress.
    merged_ranges = merge_claimed(ranges) if ranges else []
    report.data_total_bytes = sum(end - start for start, end in merged_ranges)

    cumulative_merged: list[tuple[int, int]] = []
    previous = 0
    conflict = 0
    for bucket in ("drift", "unchecked", "verified"):
        report.data_bytes[bucket] = 0
        raw_spans = data_spans.pop(bucket)
        if not raw_spans or not merged_ranges:
            continue
        clipped = list(_clip_merged(merge_claimed(raw_spans), merged_ranges))
        if not clipped:
            continue
        if bucket == "verified":
            # No later bucket needs the final union. Only the intersection
            # with earlier claims can reduce verified coverage.
            verified = sum(end - start for start, end in clipped)
            conflict = sum(hi - lo for lo, hi in _clip_merged(clipped, cumulative_merged))
            report.data_bytes[bucket] = verified - conflict
            previous += report.data_bytes[bucket]
            break
        if cumulative_merged:
            cumulative_merged = merge_claimed(cumulative_merged + clipped)
        else:
            # Clipping two disjoint unions already yields a disjoint union.
            cumulative_merged = clipped
        covered = sum(end - start for start, end in cumulative_merged)
        report.data_bytes[bucket] = covered - previous
        previous = covered
    report.data_bytes["untracked"] = report.data_total_bytes - previous
    report.data_verified_bytes = report.data_bytes["verified"]
    report.data_conflicting_verified_bytes = conflict

    if trusted is None:
        sources_arg: Any = source_strs
        report.verify_info = load_verify_info(
            cfg, library_vas, cache_raw, sources=sources_arg, counts=verify_counts
        )
        attach_file_similarity(
            report,
            cfg,
            info=loaded[1] if loaded is not None else None,
            built_bytes=raw_link_bytes,
        )

    return report
