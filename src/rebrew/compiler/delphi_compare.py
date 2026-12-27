"""Per-function verdicts for Delphi 1.0: compare one target function with the same span of a build.

DCC links a whole program into one NE, with no per-function object. A function's verdict
compares the bytes at its target address with the bytes at the same NE segment and offset of a
fresh build of the program. The stock packager rewrites how DCC spells a fixup (a far pointer
becomes a stored offset plus a selector fixup), so the comparison also resolves every fixup the
way the loader would and compares the loaded bytes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING
lazy import hashlib
lazy from pathlib import Path

lazy from rebrew.compiler.delphi16 import UNIT_SUFFIXES, Delphi16Error, compile_ne
lazy from rebrew.compiler.result import UNCLASSIFIED_DIFF, classify_compare_result
lazy from rebrew.formats.ne_loader import NeParseError
lazy from rebrew.formats.ne_relocations import load_ne_segment
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.utils import bytes_differ, safe_shlex_split

if TYPE_CHECKING:
    from rebrew.compiler.result import CompareResult
    from rebrew.config import ProjectConfig

#: The profile whose verdicts come from a whole-program build.
DELPHI_PROFILE = "delphi-1.0"
_SEGMENT_SHIFT = 16
_OFFSET_MASK = 0xFFFF


def is_delphi(cfg: ProjectConfig, toolchain: str | None = None) -> bool:
    """True when *toolchain*, or the project's profile without one, is Delphi 1.0."""
    return (toolchain or getattr(cfg, "compiler_profile", "")) == DELPHI_PROFILE


def program_source(unit: Path) -> Path:
    """The program a unit compiles in: the one ``.dpr`` file beside it."""
    programs = [p for p in unit.parent.iterdir() if is_folded_suffix(p, ".dpr")]
    if len(programs) != 1:
        raise Delphi16Error(
            f"{unit.parent} needs exactly one .dpr program to build {unit.name}; "
            f"found {len(programs)}"
        )
    return programs[0]


def program_inputs_digest(unit: Path) -> str:
    """SHA-256 over the program and every sibling it stages, so any unit edit changes it.

    A function's bytes depend on the whole build (segment layout, callee offsets), not only on
    its own unit. Returns ``""`` when the program cannot be read, which marks the entry stale.
    """
    try:
        entries = sorted(unit.parent.iterdir())
        programs = [p for p in entries if is_folded_suffix(p, ".dpr")]
        if len(programs) != 1:
            return ""
        program = programs[0]
        h = hashlib.sha256()
        for path in entries:
            if path == program or (is_folded_suffix(path, *UNIT_SUFFIXES) and path.is_file()):
                h.update(path.name.encode("utf-8", errors="surrogateescape") + b"\0")
                # Streamed digest: read_bytes() pinned each unit whole only to hash it.
                with path.open("rb") as stream:
                    h.update(hashlib.file_digest(stream, "sha256").digest())
    except OSError:
        return ""
    return h.hexdigest()


def build_program(
    cfg: ProjectConfig, unit: Path, cflags: list[str], workdir: Path | None = None
) -> Path:
    """Compile the program *unit* belongs to with the project's flags; returns the NE path."""
    flags = safe_shlex_split(getattr(cfg, "base_cflags", "") or "") + list(cflags)
    backend = getattr(cfg, "execution_backend", "") or None
    return compile_ne(
        program_source(unit),
        workdir,
        timeout=cfg.compile_timeout,
        extra_args=flags,
        execution_backend=backend,
    ).exe_path


@dataclass(frozen=True, slots=True)
class _Span:
    """Up to *size* bytes of one function: file bytes, loaded bytes, and fixup coverage."""

    raw: bytes
    loaded: bytes
    covered: frozenset[int]
    starts: frozenset[int]


def _segment_span(image: bytes, va: int, size: int) -> _Span:
    """The function at flat *va*, stopping at the segment's end (a shorter build gives less)."""
    # ``va >> 16`` on a negative wraps the segment to 0/negative and
    # ``va & 0xFFFF`` yields a plausible offset; ``size`` as bool/float
    # silently compared a 1- or 10.9-byte span (float raised TypeError
    # outside the EXTRACT_ERROR lane). A byte address/extent is a plain
    # non-negative int or it is not a span at all.
    if type(va) is not int or type(size) is not int or va < 0 or size < 0:
        raise NeParseError(f"bad function span va={va!r} size={size!r}")
    index, start = (va >> _SEGMENT_SHIFT) + 1, va & _OFFSET_MASK
    segment = load_ne_segment(image, index)
    end = min(start + size, len(segment.raw))
    covered: set[int] = set()
    starts: set[int] = set()
    for location, fixup in segment.fixups.items():
        if location >= end:
            continue
        hi = location + fixup.width
        if hi <= start:
            continue
        lo = max(start, location)
        hi = min(hi, end)
        covered.update(range(lo - start, hi - start))
        starts.add(lo - start)
    return _Span(
        segment.raw[start:end], segment.image[start:end], frozenset(covered), frozenset(starts)
    )


def compare_ne_function(built: bytes, target: bytes, va: int, size: int) -> CompareResult:
    """Compare the function at *va* in the *target* NE with the same span of the *built* NE.

    EXACT when the loaded bytes are identical: same code, and every fixup resolves
    to the same segment, offset or import. RELOC when only fixed-up bytes differ in the loaded
    view (an unresolved entry or OS fixup, or a different target). A build whose segment ends
    inside the span is a SIZE_MISMATCH; anything else is a byte mismatch.
    """
    try:
        expected = _segment_span(target, va, size)
        if len(expected.raw) != size:
            raise NeParseError(f"segment ends {size - len(expected.raw)} bytes inside the function")
    except NeParseError as exc:
        return classify_compare_result(False, f"EXTRACT_ERROR: target: {exc}", None, None, None)
    try:
        actual = _segment_span(built, va, size)
    except NeParseError as exc:
        return classify_compare_result(False, f"COMPILE_ERROR: build: {exc}", None, None, None)
    # Equal file bytes are not enough: the fixup records, not the bytes under them, pick targets.
    if actual.loaded == expected.loaded:
        message = (
            "EXACT MATCH"
            if actual.raw == expected.raw
            else f"EXACT MATCH (loaded: {len(expected.starts)} fixups resolve to the same targets)"
        )
        return classify_compare_result(True, message, expected.raw, actual.raw, [])
    masked = expected.covered | actual.covered
    relocs = sorted(expected.starts | actual.starts)
    if len(actual.raw) != size:
        return classify_compare_result(
            False,
            f"SIZE_MISMATCH: build segment ends {size - len(actual.raw)} bytes inside the function",
            expected.raw,
            actual.raw,
            relocs,
            size_mismatch=True,
            size_delta=size - len(actual.raw),
        )
    width = len(actual.loaded)
    xor_bytes = (
        int.from_bytes(actual.loaded, "little") ^ int.from_bytes(expected.loaded, "little")
    ).to_bytes(width, "little")
    diffs = width - xor_bytes.count(0)
    if masked and diffs:
        diffs -= sum(1 for i in masked if xor_bytes[i])
    if diffs == 0:
        return classify_compare_result(
            True,
            f"RELOC-NORM MATCH ({len(relocs)} fixups masked)",
            expected.raw,
            actual.raw,
            relocs,
        )
    return classify_compare_result(
        False, f"{UNCLASSIFIED_DIFF}: {bytes_differ(diffs)}", expected.raw, actual.raw, relocs
    )


__all__ = [
    "DELPHI_PROFILE",
    "build_program",
    "compare_ne_function",
    "is_delphi",
    "program_inputs_digest",
    "program_source",
]
