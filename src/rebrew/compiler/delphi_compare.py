"""Per-function verdicts for Delphi 1.0: compare one target function with the same span of a build.

DCC links a whole program into one NE, with no per-function object. A function's verdict
compares the bytes at its target address with the bytes at the same NE segment and offset of a
fresh build of the program. Locations either side fixes up are masked: the loader overwrites
them, and the stock packager rewrites how DCC spells them (a far pointer becomes a stored offset
plus a selector fixup). The fixup targets themselves are not compared.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
lazy import hashlib
lazy from pathlib import Path

lazy from rebrew.compiler.delphi16 import UNIT_SUFFIXES, Delphi16Error, compile_ne
lazy from rebrew.compiler.result import UNCLASSIFIED_DIFF, classify_compare_result
lazy from rebrew.formats.ne_loader import NeParseError, parse_segments, read_ne_header
lazy from rebrew.formats.ne_relocations import read_segment_fixups
lazy from rebrew.utils import safe_shlex_split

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
    programs = [p for p in sorted(unit.parent.iterdir()) if p.suffix.lower() == ".dpr"]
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
        program = program_source(unit)
        h = hashlib.sha256()
        for path in sorted(unit.parent.iterdir()):
            if path == program or (path.is_file() and path.suffix.lower() in UNIT_SUFFIXES):
                h.update(path.name.encode("utf-8", errors="surrogateescape") + b"\0")
                h.update(hashlib.sha256(path.read_bytes()).digest())
    except OSError, Delphi16Error:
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


def _segment_span(image: bytes, va: int, size: int) -> tuple[bytes, set[int], set[int]]:
    """Up to *size* bytes at flat *va*, the span offsets fixups cover, and where those fixups start.

    The span stops at the segment's end, so a shorter build returns fewer bytes.
    """
    ne_offset, header = read_ne_header(image)
    segments = parse_segments(image, ne_offset, header)
    index, start = (va >> _SEGMENT_SHIFT) + 1, va & _OFFSET_MASK
    if not 1 <= index <= len(segments):
        raise NeParseError(f"NE segment {index} does not exist")
    segment = segments[index - 1]
    if not segment.on_disk or segment.is_iterated:
        raise NeParseError(f"NE segment {index} has no plain bytes in the file")
    raw = image[segment.file_offset : segment.file_offset + segment.length]
    end = min(start + size, len(raw))
    covered: set[int] = set()
    starts: set[int] = set()
    for location, fixup in read_segment_fixups(image, segment, raw).items():
        span = range(max(location, start), min(location + fixup.width, end))
        if span:
            covered.update(offset - start for offset in span)
            starts.add(span.start - start)
    return raw[start:end], covered, starts


def compare_ne_function(built: bytes, target: bytes, va: int, size: int) -> CompareResult:
    """Compare the function at *va* in the *target* NE with the same span of the *built* NE.

    Identical bytes are EXACT. Bytes equal outside both sides' fixup locations are RELOC. A build
    whose segment ends inside the span is a SIZE_MISMATCH; anything else is a byte mismatch.
    """
    try:
        expected, target_covered, target_starts = _segment_span(target, va, size)
        if len(expected) != size:
            raise NeParseError(f"segment ends {size - len(expected)} bytes inside the function")
    except NeParseError as exc:
        return classify_compare_result(False, f"EXTRACT_ERROR: target: {exc}", None, None, None)
    try:
        actual, built_covered, built_starts = _segment_span(built, va, size)
    except NeParseError as exc:
        return classify_compare_result(False, f"COMPILE_ERROR: build: {exc}", None, None, None)
    if actual == expected:
        return classify_compare_result(True, "EXACT MATCH", expected, actual, [])
    masked = target_covered | built_covered
    relocs = sorted(target_starts | built_starts)
    if len(actual) != size:
        return classify_compare_result(
            False,
            f"SIZE_MISMATCH: build segment ends {size - len(actual)} bytes inside the function",
            expected,
            actual,
            relocs,
            size_mismatch=True,
            size_delta=size - len(actual),
        )
    diffs = sum(
        1
        for i, (a, b) in enumerate(zip(actual, expected, strict=True))
        if a != b and i not in masked
    )
    if diffs == 0:
        return classify_compare_result(
            True, f"RELOC-NORM MATCH ({len(relocs)} fixups masked)", expected, actual, relocs
        )
    return classify_compare_result(
        False, f"{UNCLASSIFIED_DIFF}: {diffs} byte diffs", expected, actual, relocs
    )


__all__ = [
    "DELPHI_PROFILE",
    "build_program",
    "compare_ne_function",
    "is_delphi",
    "program_inputs_digest",
    "program_source",
]
