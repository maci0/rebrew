"""The ``rebrew library match`` command.

Statically linked library code sits in the target's .text looking exactly like
game code, and a decompiler names it ``fcn_XXXX`` like anything else. Reversing
it is wasted effort: the linker supplies those bytes anyway. The existing
detectors do not settle it:

- ``rebrew library scan-signatures`` matches short byte signatures against prebuilt .pat files.
  A signature set built from a different library build misses real matches
  (measured: 9 of 68 CRT functions on one MSVC6 project), and short patterns
  cannot cover every function.
- ``rebrew library crt-match`` compares against reference *source*, which exists only
  for the CRT/zlib families.

This command compares **whole function bodies** against the archives the
project actually links (.lib / .a), masking each object's relocation slots.
Equal fixed bytes identify candidates. Masked wrappers can also resemble
unrelated code; ``--va --resolve-callees`` checks known direct native callees
before choosing between them. Neither path establishes the linked provider.

Details that matter, learned from real linked CRT code:

- MSVC marks CRT helpers such as ``_initterm`` and ``_parse_cmdline`` static
  (COFF storage class 3). They never appear in the archive symbol index, so an
  index built from external symbols alone reports them absent. The archive
  index here comes from ``gen_flirt_pat.parse_coff_obj``, which covers both
  classes.
- A body that is mostly relocation slots (a pointer table such as
  ``__sys_errlist``) "matches" anything once its slots are masked. Candidates
  must be at least half fixed bytes.
- Zero-code weak aliases in MSVC's machine-neutral tcmap members forward to
  ordinary CRT bodies. Their names remain candidates; the body cannot choose
  between an alias and its target.

Usage:

    rebrew library match --lib LIBCMT.LIB                  # scan all reversed funcs
    rebrew library match --lib LIBCMT.LIB --va 0x1001a7f7  # one function
    rebrew library match --lib a.lib --lib b.lib --allow libcode_allowlist.txt

Exit status is 0 when all comparisons finish without a candidate and 1 when
a candidate remains. Configuration errors, library errors, and unchecked
functions take precedence and exit 2.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from threading import Lock
lazy import json
lazy import logging
lazy import math
lazy import re
lazy import subprocess
lazy import uuid
lazy from operator import itemgetter
lazy from typing import TYPE_CHECKING, Any

import typer
lazy import msgspec

from rebrew.cli import (
    EXIT_ERROR,
    EXIT_MISMATCH,
    EXIT_OK,
    TargetOption,
    console,
    error_exit,
    json_print,
    parse_va,
    require_config,
)
lazy from rebrew.config import target_module
lazy from rebrew.formats.archives import stock_lib_cache as stock_lib_cache
lazy from rebrew.formats.archives import stock_lib_valid as stock_lib_valid
lazy from rebrew.formats.binary_loader import (
    decode_binary_name,
    extract_bytes_at_va,
    extract_raw_bytes,
    load_binary,
)
lazy from rebrew.formats.coff import load_coff
lazy from rebrew.formats.omf16 import Omf16Error, is_omf16, omf_symbols, parse_obj_omf16
lazy from rebrew.library.gen_flirt_pat import (
    CodeSection,
    coff_code_sections,
    parse_archive,
    parse_coff_aliases,
    parse_coff_obj,
)
lazy from rebrew.utils import (
    agree,
    atomic_write_text,
    container_runtime,
    counted,
    error_text,
    file_lock,
    read_json_text,
    run_process_group,
    sha256_file,
    tail_text,
    untrusted_ident,
)
lazy from rebrew.workspace.config import config_path

MIN_BYTES = 8
MIN_FIXED_FRACTION = 0.5
PREFIX_BYTES = 32

Index = dict[str, list[tuple[str, bytes, set[int]]]]


_FRACTION_RATIO_CACHE: dict[float, Fraction] = {}
_FRACTION_RATIO_LOCK = Lock()
if TYPE_CHECKING:
    from fractions import Fraction


def _fraction_ratio(fraction: float) -> Fraction:
    """The caller's decimal cut as an exact ratio, memoized per float value.

    ``Fraction(str(float(fraction)))`` is the conversion
    :func:`_enough_fixed_bytes` has always made; the scan loops call it
    per index entry with the one frame-constant fraction, so the string
    parse and GCD reduction repeat per entry for the same ratio. The
    cache keys on the float itself (``-0.0`` hashes and compares equal
    to ``0.0``, and both convert to ratio 0, so sharing is exact).
    """
    from fractions import Fraction

    # Lock the check-compute-store and the bounded clear together: scan
    # workers share this memo, and an unlocked clear/insert races a peer's
    # get (``RuntimeError: dictionary changed size during iteration`` is
    # impossible here, but a clear between another thread's bound check and
    # insert can exceed the bound and a free-threaded build can corrupt
    # the dict mid-resize).
    with _FRACTION_RATIO_LOCK:
        ratio = _FRACTION_RATIO_CACHE.get(fraction)
        if ratio is None:
            ratio = Fraction(str(float(fraction)))
            # Bound the memo: callers pass one or two cuts per run, and an
            # unbounded cache keyed on arbitrary floats would only grow.
            if len(_FRACTION_RATIO_CACHE) >= 16:
                _FRACTION_RATIO_CACHE.clear()
            _FRACTION_RATIO_CACHE[fraction] = ratio
        return ratio


def _enough_fixed_bytes(fixed_count: int, total: int, fraction: float) -> bool:
    """True when *fixed_count* / *total* meets *fraction* without float thresholds.

    ``fixed_count >= fraction * total`` used a binary float product: a
    non-dyadic fraction (``0.85``) can sit just below or above the exact
    decimal cut at large *total*, and ``0.5 * total`` is a float compared
    to an int. Cross-multiply in integers against the caller's decimal
    fraction (same shape as ``library.presence.classify``).
    """
    if total <= 0:
        return False
    if isinstance(fraction, bool) or not isinstance(fraction, (int, float)):
        return False
    try:
        if not math.isfinite(fraction) or fraction < 0.0:
            return False
    except OverflowError:
        return False
    if fraction <= 0.0:
        return True
    ratio = _fraction_ratio(float(fraction))
    return fixed_count * ratio.denominator >= ratio.numerator * total


def _ratio_cut(fraction: float) -> tuple[int, int] | None:
    """(numerator, denominator) cut for fraction, None when invalid.

    Validation mirrors ``_enough_fixed_bytes`` verbatim (bool, non-number,
    non-finite, negative, past-float-range refuse; zero cuts nothing, so
    (0, 1) passes every non-negative fixed count). Scan loops compute
    it once and cross-multiply ints per candidate instead of re-locking
    the ratio memo per entry.
    """
    if isinstance(fraction, bool) or not isinstance(fraction, (int, float)):
        return None
    try:
        if not math.isfinite(fraction) or fraction < 0.0:
            return None
    except OverflowError:
        return None
    value = float(fraction)
    ratio = _fraction_ratio(value)
    return (ratio.numerator, ratio.denominator)


def _meets_cut(fixed_count: int, total: int, cut: tuple[int, int] | None) -> bool:
    """``_enough_fixed_bytes`` against a precomputed cut."""
    if total <= 0 or cut is None:
        return False
    numerator, denominator = cut
    if numerator == 0:
        return True
    return fixed_count * denominator >= numerator * total


def _minimum_fixed_count(total: int, fraction: float) -> int:
    """Return the exact fixed-byte threshold for a single comparison length."""
    cut = _ratio_cut(fraction)
    if total <= 0 or cut is None:
        return total + 1
    numerator, denominator = cut
    return (numerator * total + denominator - 1) // denominator


_FO_OUTPUT_RE = re.compile(r'[/\\]Fo(?::\s*)?(?:"([^"]+)"|([^\s"]+))')

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Compare against one static library\n"
    "  rebrew library match --lib msvcrt.lib\n\n"
    "  rebrew library match --stock-lib libcmt.lib  # Match the stock CRT\n\n"
    "  # One function, machine-readable\n"
    "  rebrew library match --lib msvcrt.lib --va 0x10009310 --json\n\n"
    "A masked-byte match identifies an archive candidate. Confirm its linked provider separately."
)

app = typer.Typer(
    help=(
        "Byte-compare reversed functions against linked static libraries "
        "(.lib/.a). Flags code the linker supplies, so it is not worth reversing."
    ),
    rich_markup_mode="rich",
    no_args_is_help=True,
    epilog=_EPILOG,
)


_OMF_SLOT_WIDTHS: dict[str, int] = {
    "far16": 4,
    "far32": 6,
    "disp16": 2,
    "disp32": 4,
    "rel16": 2,
    "rel32": 4,
}


def _resolve_aliases(index: Index, aliases: list[tuple[str, str, str]]) -> None:
    """Resolve reachable aliases in the original pass and archive order."""
    from heapq import heappop, heappush

    waiting: dict[str, list[int]] = {}
    ready: list[tuple[int, int]] = []

    def bind(alias: str, target: str, owner: str) -> None:
        index.setdefault(alias, []).extend(
            (f"{owner} -> {body_owner}", code, relocs)
            for body_owner, code, relocs in list(index[target])
        )

    for position, (alias, target, owner) in enumerate(aliases):
        if target not in index:
            waiting.setdefault(target, []).append(position)
            continue
        bind(alias, target, owner)
        for dependent in waiting.pop(alias, ()):
            heappush(ready, (1, dependent))

    while ready:
        pass_number, position = heappop(ready)
        alias, target, owner = aliases[position]
        bind(alias, target, owner)
        # Earlier members already missed this target on the current pass.
        # Later members can resolve immediately.
        for dependent in waiting.pop(alias, ()):
            heappush(ready, (pass_number + (dependent < position), dependent))


def index_library(path: Path) -> Index:
    """Index every code symbol in *path* by name -> [(object, body, relocs)]."""
    index: Index = {}
    aliases: list[tuple[str, str, str]] = []
    members = None
    try:
        members = parse_archive(str(path), allow_omf=True)
        # The generator holds fd+mmap; close it on the error path below
        # instead of leaving both pinned until collection.
        for member_name, obj in members:
            owner = f"{path.name}:{member_name}"
            if obj[:1] in {b"\x80", b"\x82"}:
                if not is_omf16(obj):
                    continue
                try:
                    symbols = omf_symbols(owner, data=obj)
                except Omf16Error:
                    continue
                for symbol in symbols:
                    code, slots = parse_obj_omf16(owner, symbol, data=obj)
                    if code:
                        masked = {
                            byte
                            for offset, kind in slots.items()
                            for byte in range(offset, offset + _OMF_SLOT_WIDTHS[kind])
                        }
                        index.setdefault(symbol, []).append((owner, code, masked))
                continue
            loaded = load_coff(obj)
            if loaded is None:
                continue
            for function in parse_coff_obj(obj, loaded=loaded):
                index.setdefault(function.name, []).append(
                    (owner, function.code, function.relocations)
                )
            aliases.extend(
                (alias, target, owner) for alias, target in parse_coff_aliases(obj, loaded=loaded)
            )
        if aliases:
            _resolve_aliases(index, aliases)
    except Exception as exc:  # bad archive / unparsable member
        _close = getattr(members, "close", None) if members is not None else None
        if _close is not None:
            _close()
        error_exit(f"cannot index {path}: {exc}", code=EXIT_ERROR)
    return index


def _masked_runs(masked: set[int] | frozenset[int], n: int) -> list[int]:
    """In-window mask offsets, ascending, for a comparison of width *n*."""
    return sorted(off for off in masked if 0 <= off < n)


def _equal_under_mask(data: bytes, body: bytes, masked: set[int] | frozenset[int]) -> bool:
    """True when *data* and *body* differ only at *masked* offsets.

    Compares the shorter of the two. The unmasked runs between masked
    offsets compare as whole slices (C ``memcmp`` via ``bytes.__eq__``)
    instead of a per-byte Python walk, which measured ~170x slower on a
    matching 16 KiB body; a mismatch still stops at its run.
    """
    if not masked:
        n = min(len(data), len(body))
        return data[:n] == body[:n]
    n = min(len(data), len(body))
    prev = 0
    for off in _masked_runs(masked, n):
        if off > prev and data[prev:off] != body[prev:off]:
            return False
        prev = off + 1
    return data[prev:n] == body[prev:n]


def _build_unmasked_intervals(
    body_len: int, relocs: set[int]
) -> tuple[tuple[tuple[int, int], ...], int, int]:
    """Return ``(intervals, max_reloc, in_body_masked)`` for *relocs* over ``[0, body_len)``.

    Coalesces contiguous masked byte offsets (such as 4-byte REL32 slots) into
    unmasked ``(start, end)`` slices so matching does one C comparison per
    unmasked span instead of walking every masked byte.
    """
    if not relocs:
        return (), -1, 0
    max_reloc = max(relocs)
    in_body = sorted(i for i in relocs if 0 <= i < body_len)
    if not in_body:
        return ((0, body_len),), max_reloc, 0
    intervals: list[tuple[int, int]] = []
    prev = 0
    for off in in_body:
        if off > prev:
            intervals.append((prev, off))
        prev = off + 1
    if prev < body_len:
        intervals.append((prev, body_len))
    return tuple(intervals), max_reloc, len(in_body)


def _pad_start(body: bytes) -> int:
    """Earliest offset after which *body* consists solely of 0x90/0xCC padding."""
    end = len(body)
    while end and body[end - 1] in (0x90, 0xCC):
        # Scan the tail in C without making a copy of the whole function.
        start = max(0, end - 64)
        content = body[start:end].rstrip(b"\x90\xcc")
        if content:
            return start + len(content)
        end = start
    return end


def _equal_under_tail_intervals(
    data: bytes, body: bytes, intervals: tuple[tuple[int, int], ...], n: int
) -> bool:
    """True when *data* and *body* match on ``intervals[1:]`` clipped to ``[0, n)``."""
    for i in range(1, len(intervals)):
        start, end = intervals[i]
        if start >= n:
            break
        end = min(end, n)
        if data[start:end] != body[start:end]:
            return False
    return True


def _record_match(
    matches: list[tuple[str, str]], seen: set[tuple[str, str]], candidate: tuple[str, str]
) -> None:
    if candidate not in seen:
        seen.add(candidate)
        matches.append(candidate)


#: Bucketed view of an Index: entries grouped by first-byte signature, with
#: precomputed unmasked intervals, reloc upper bound, padding start, and
#: in-body masked count so probes avoid per-candidate sorting and slicing.
#: A masked head byte uses -1 in the corresponding bucket key.
_Entry = tuple[int, str, str, bytes, set[int], int, int, tuple[tuple[int, int], ...], int]
_Buckets = tuple[dict[tuple[int, int], list[_Entry]], bool]


#: Memoized buckets for the last index object: doctor probes the same
#: index once per span, so rebuilding buckets per probe cost more than
#: the scan saved (measured on a 5000-entry index). The cache holds the
#: index itself so its ``id`` cannot be recycled for a different index,
#: and a mutated index (entries appended between probes) is detected by
#: entry count. One slot: interleaved indexes rebuild, never wrong.
#: Locked: the ops server runs ``identify_library`` / doctor probes on
#: request threads, so two workers can publish over each other between
#: the check and the store; under free-threading the unlocked load can
#: also observe the tuple before its buckets body is visible. Build
#: runs outside the lock; only the check and the publish take it.
_LAST_BUCKETS: tuple[Index, int, _Buckets] | None = None
_LAST_BUCKETS_LOCK = Lock()


def _bucket_index(index: Index) -> _Buckets:
    """Group entries by the fixed bytes at the start of each body."""
    global _LAST_BUCKETS
    total = sum(map(len, index.values()))
    with _LAST_BUCKETS_LOCK:
        cached = _LAST_BUCKETS
        if cached is not None and cached[0] is index and cached[1] == total:
            return cached[2]
    buckets: dict[tuple[int, int], list[_Entry]] = {}
    has_partial = False
    seq = 0
    for sym, entries in index.items():
        for obj, body, relocs in entries:
            if len(body) >= 2:
                key = (-1 if 0 in relocs else body[0], -1 if 1 in relocs else body[1])
            else:
                key = (-1, -1)
            has_partial = has_partial or (key[0] < 0) != (key[1] < 0)
            intervals, max_reloc, in_body_masked = _build_unmasked_intervals(len(body), relocs)
            buckets.setdefault(key, []).append(
                (
                    seq,
                    sym,
                    obj,
                    body,
                    relocs,
                    max_reloc,
                    _pad_start(body),
                    intervals,
                    in_body_masked,
                )
            )
            seq += 1
    result = (buckets, has_partial)
    with _LAST_BUCKETS_LOCK:
        # A peer may have published buckets for this same index and total
        # while this build ran; keep one generation so interleaved probes
        # over two indexes do not ping-pong the slot on every call.
        raced = _LAST_BUCKETS
        if raced is not None and raced[0] is index and raced[1] == total:
            return raced[2]
        _LAST_BUCKETS = (index, total, result)
    return result


def _bucket_candidates(indexed: _Buckets, d0: int, d1: int) -> list[_Entry] | tuple[_Entry, ...]:
    """Return compatible buckets in original index order."""
    buckets, has_partial = indexed
    out: list[_Entry]
    if d0 >= 0 and d1 >= 0:
        exact = buckets.get((d0, d1))
        first_masked = buckets.get((-1, d1)) if has_partial else None
        second_masked = buckets.get((d0, -1)) if has_partial else None
        both_masked = buckets.get((-1, -1))
        if not (first_masked or second_masked or both_masked):
            return exact if exact is not None else ()
        out = []
        for entries in (exact, first_masked, second_masked, both_masked):
            if entries:
                out.extend(entries)
    else:
        out = []
        for (b0, b1), entries in buckets.items():
            if (d0 < 0 or b0 < 0 or b0 == d0) and (d1 < 0 or b1 < 0 or b1 == d1):
                out.extend(entries)
    out.sort(key=itemgetter(0))
    return out


def _matches_fixed(
    body: bytes,
    relocs: set[int],
    data: bytes,
    d0: int,
    d1: int,
    fraction: float,
    cut: tuple[int, int] | None = None,
) -> bool:
    """True when *data* equals *body* under *relocs* with enough fixed bytes.

    Only reloc offsets inside the compared window mask a byte here; relocs
    past ``len(data)`` (a longer library body) must not make the
    mostly-relocation guard stricter than the comparison itself.
    *cut* is the caller's precomputed ``_ratio_cut(fraction)``; when
    absent it is computed here (same verdict).
    """
    if (d0 >= 0 and body[0] != d0 and 0 not in relocs) or (
        d1 >= 0 and body[1] != d1 and 1 not in relocs
    ):
        return False
    # Exact-zero skip: the fixed count below depends only on *relocs* and
    # ``len(data)``, never on the compared bytes, so a body whose masked
    # share already fails the fraction cannot match however the walk
    # ends. Gate on it before the per-byte walk instead of after.
    n_data = len(data)
    fixed_count = n_data - sum(1 for i in relocs if 0 <= i < n_data)
    # A mostly-relocation table trivially matches anything.
    if cut is None:
        if not _enough_fixed_bytes(fixed_count, n_data, fraction):
            return False
    elif not _meets_cut(fixed_count, n_data, cut):
        return False
    return _equal_under_mask(data, body, relocs)


def match_bytes(
    index: Index,
    data: bytes,
    *,
    min_bytes: int = MIN_BYTES,
    min_fixed_fraction: float = MIN_FIXED_FRACTION,
) -> list[tuple[str, str]]:
    """Return candidate ``(symbol, object)`` pairs matching fixed bytes.

    Relocation masking can make different functions identical, such as
    fread/fwrite wrappers. A match alone does not settle their origin or name.
    """
    matches: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    n_data = len(data)
    if n_data < min_bytes:
        return matches
    d0 = data[0] if n_data >= 1 else -1
    d1 = data[1] if n_data >= 2 else -1
    minimum_fixed = _minimum_fixed_count(n_data, min_fixed_fraction)
    for (
        _seq,
        sym,
        obj_name,
        body,
        relocs,
        max_reloc,
        _pad,
        intervals,
        in_body_masked,
    ) in _bucket_candidates(_bucket_index(index), d0, d1):
        if len(body) < n_data:
            continue
        if not relocs:
            # ``startswith`` compares in place; the slice copied the
            # whole prefix per candidate before memcmp could reject it.
            if body.startswith(data):
                _record_match(matches, seen, (sym, obj_name))
            continue
        # Reject on the first unmasked span before counting relocs or checking
        # the fixed-share ratio: most candidates in a shared prologue bucket
        # diverge within the first few bytes.
        if intervals:
            s0, e0 = intervals[0]
            if s0 < n_data:
                e0_c = min(e0, n_data)
                if data[s0:e0_c] != body[s0:e0_c]:
                    continue
        masked = in_body_masked if max_reloc < n_data else sum(1 for i in relocs if 0 <= i < n_data)
        if n_data - masked < minimum_fixed:
            continue
        if _equal_under_tail_intervals(data, body, intervals, n_data):
            _record_match(matches, seen, (sym, obj_name))
    return matches


def match_complete_body(
    index: Index,
    data: bytes,
    *,
    min_bytes: int = MIN_BYTES,
    min_fixed_fraction: float = MIN_FIXED_FRACTION,
) -> list[tuple[str, str]]:
    """Match a native extent against a complete object span, allowing alignment padding."""
    n_data = len(data)
    if n_data < min_bytes:
        return []
    matches: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    d0 = data[0] if n_data >= 1 else -1
    d1 = data[1] if n_data >= 2 else -1
    minimum_fixed = max(1, _minimum_fixed_count(n_data, min_fixed_fraction))
    for (
        _seq,
        sym,
        obj,
        body,
        relocs,
        max_reloc,
        pad_start,
        intervals,
        in_body_masked,
    ) in _bucket_candidates(_bucket_index(index), d0, d1):
        if not (n_data <= len(body) <= n_data + 15):
            continue
        if pad_start > n_data:
            continue
        if max_reloc >= n_data:
            continue
        if not relocs:
            if body.startswith(data):
                _record_match(matches, seen, (sym, obj))
            continue
        if intervals:
            s0, e0 = intervals[0]
            if s0 < n_data:
                e0_c = min(e0, n_data)
                if data[s0:e0_c] != body[s0:e0_c]:
                    continue
        # At least one fixed byte even at min_fixed_fraction=0.0: a fully
        # masked body would match any extent.
        fixed = n_data - in_body_masked
        if fixed < minimum_fixed:
            continue
        if _equal_under_tail_intervals(data, body, intervals, n_data):
            _record_match(matches, seen, (sym, obj))
    return matches


def native_sizes(cfg: Any) -> dict[int, int]:
    """Return positive extents from the configured discovery inventory."""
    from rebrew.catalog.loaders import cached_function_by_va

    # try_parse_int, not int(): int(12.9) truncates the extent onto a
    # shorter body, int(True) invents size 1, int(inf) raises.
    from rebrew.utils import try_parse_int

    sizes: dict[int, int] = {}
    for va, entry in cached_function_by_va(cfg).items():
        size = try_parse_int(entry["size"])
        if size is not None and size > 0:
            sizes[va] = size
    return sizes


#: Bytes the linker writes between aligned code sections.
_SECTION_FILL = frozenset(b"\x00\x90\xcc")


def index_sections(archives: list[Path]) -> list[tuple[str, CodeSection]]:
    """Every non-empty COFF code section of *archives* as ``(lib:member, section)``.

    OMF members are skipped; their records carry no section table.
    """
    entries: list[tuple[str, CodeSection]] = []
    for path in archives:
        for member_name, obj in parse_archive(str(path), allow_omf=True):
            if obj[:1] in {b"\x80", b"\x82"}:
                continue
            loaded = load_coff(obj)
            if loaded is None:
                continue
            owner = f"{path.name}:{member_name}"
            entries.extend(
                (owner, section)
                for section in coff_code_sections(obj, loaded=loaded)
                if section.code
            )
    return entries


_SectionBucket = list[tuple[str, CodeSection]]
_SecondByteBuckets = dict[int, list[tuple[int, str, CodeSection]]]


def _tile_head_bucket(
    entries: _SectionBucket,
    first: int,
    second: int,
    split_buckets: dict[int, _SecondByteBuckets],
) -> _SectionBucket:
    """Narrow a crowded first-byte bucket, preserving archive order."""
    buckets = split_buckets.get(first)
    if buckets is None:
        buckets = {}
        for index, (owner, section) in enumerate(entries):
            code = section.code
            key = code[1] if len(code) >= 2 and 1 not in section.relocations else -1
            buckets.setdefault(key, []).append((index, owner, section))
        split_buckets[first] = buckets
    wildcard = buckets.get(-1, [])
    exact = buckets.get(second, []) if second >= 0 else []
    if len(exact) + len(wildcard) == len(entries):
        return entries
    if exact and wildcard:
        narrowed = sorted(exact + wildcard, key=itemgetter(0))
    else:
        narrowed = exact or wildcard
    return [(owner, section) for _, owner, section in narrowed]


def tile_sections(
    window: bytes,
    size: int,
    base_va: int,
    entries: list[tuple[str, CodeSection]],
    *,
    ordered: bool,
) -> list[tuple[int, str, CodeSection]] | None:
    """Cover ``window[:size]`` with whole archive code sections, or ``None``.

    Each section must equal the bytes at its offset outside its relocated
    bytes. Gaps are linker fill (00/90/CC) that pads exactly to the next
    section's alignment; trailing fill shorter than 16 bytes may end the
    extent. The last section may run past *size* when *window* holds its
    remaining bytes, which covers a section prefix that ends where a symbol
    with its own row starts. *ordered* uses *entries* once each, in order.
    Otherwise every position takes the longest matching section, preferring
    one that ends inside the extent, then one not used yet, then the lowest
    ``(member, number)``.
    """
    if not ordered:
        by_byte: dict[int, _SectionBucket] = {}
        split_buckets: dict[int, _SecondByteBuckets] = {}
        for owner, section in entries:
            by_byte.setdefault(-1 if 0 in section.relocations else section.code[0], []).append(
                (owner, section)
            )
    pieces: list[tuple[int, str, CodeSection]] = []
    used: set[tuple[str, int]] = set()
    pos = 0
    while pos < size:
        found: tuple[int, str, CodeSection] | None = None
        start = pos
        while start < size and start - pos < 16:
            if ordered:
                cursor = len(pieces)
                candidates = entries[cursor : cursor + 1]
            else:
                first = window[start]
                fixed = by_byte.get(first, [])
                wildcard = by_byte.get(-1, [])
                if len(fixed) >= 16 or len(wildcard) >= 16:
                    second = window[start + 1] if start + 1 < len(window) else -1
                    if len(fixed) >= 16:
                        fixed = _tile_head_bucket(fixed, first, second, split_buckets)
                    if len(wildcard) >= 16:
                        wildcard = _tile_head_bucket(wildcard, -1, second, split_buckets)
                candidates = fixed + wildcard
            matches = [
                (owner, section)
                for owner, section in candidates
                if start + len(section.code) <= len(window)
                and -(-(base_va + pos) // section.alignment) * section.alignment == base_va + start
                and (
                    window.startswith(section.code, start)
                    if not section.relocations
                    else _equal_under_mask(
                        window[start : start + len(section.code)],
                        section.code,
                        section.relocations,
                    )
                )
            ]
            if ordered and matches:
                owner, section = matches[0]
                found = (start, owner, section)
                break
            if matches:
                owner, section = min(
                    matches,
                    key=lambda m: (
                        start + len(m[1].code) > size,
                        -len(m[1].code),
                        (m[0], m[1].number) in used,
                        m[0],
                        m[1].number,
                    ),
                )
                found = (start, owner, section)
                break
            if window[start] not in _SECTION_FILL:
                break
            start += 1
        if found is None:
            if ordered and len(pieces) < len(entries):
                return None
            tail = window[pos:size]
            return pieces if len(tail) < 16 and set(tail) <= _SECTION_FILL else None
        pieces.append(found)
        used.add((found[1], found[2].number))
        pos = found[0] + len(found[2].code)
    if ordered and len(pieces) < len(entries):
        return None
    return pieces


def match_leading_body(index: Index, data: bytes) -> list[tuple[str, str]]:
    """Return candidates whose whole library bodies start *data*.

    For ``--va`` without a known size: the read window can run past a short
    function into the next one, so the library body must match a prefix of
    *data* instead of covering all of it. Keep all longest matching bodies.
    """
    best_size = 0
    matches: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    n_data = len(data)
    d0 = data[0] if n_data >= 1 else -1
    d1 = data[1] if n_data >= 2 else -1
    cut = _ratio_cut(MIN_FIXED_FRACTION)
    for (
        _seq,
        sym,
        obj_name,
        body,
        relocs,
        _max_reloc,
        _pad_start,
        intervals,
        in_body_masked,
    ) in _bucket_candidates(_bucket_index(index), d0, d1):
        n = len(body)
        if n < MIN_BYTES or n > n_data or n < best_size:
            continue
        if relocs:
            if intervals:
                s0, e0 = intervals[0]
                if data[s0:e0] != body[s0:e0]:
                    continue
            if not _meets_cut(n - in_body_masked, n, cut):
                continue
            matched = _equal_under_tail_intervals(data, body, intervals, n)
        else:
            matched = data.startswith(body)
        if matched:
            if n > best_size:
                best_size = n
                matches.clear()
                seen.clear()
            candidate = (sym, obj_name)
            if candidate not in seen:
                seen.add(candidate)
                matches.append(candidate)
    return matches


def resolve_native_callees(
    index: Index,
    matches: list[tuple[str, str]],
    *,
    binary: Path,
    va: int,
    compared_size: int,
    archives: list[Path],
    objects: list[Path],
) -> tuple[list[tuple[str, str]], list[dict[str, Any]]]:
    """Reject masked x86 COFF candidates contradicted by complete native callees.

    This checks direct REL32 calls/tail jumps, not an entire call graph or linked
    provider. Missing callees, aliases, self-calls and unavailable native bytes
    remain unresolved. No identity or verdict is written.
    """
    needed_owners = {owner for _, owner in matches}
    needed_archives = {owner.split(":", 1)[0] for owner in needed_owners if ":" in owner}
    contents: dict[str, list[bytes]] = {}
    for archive in archives:
        if archive.name not in needed_archives:
            continue
        prefix = f"{archive.name}:"
        members = parse_archive(str(archive), allow_omf=True)
        try:
            for member, data in members:
                key = f"{prefix}{member}"
                if key in needed_owners:
                    contents.setdefault(key, []).append(data)
        finally:
            _close = getattr(members, "close", None)
            if _close is not None:
                _close()
    for path in objects:
        if path.name in needed_owners:
            contents.setdefault(path.name, []).append(path.read_bytes())
    # One LIEF COFF parse per owner: several matches often share a member, and
    # re-parsing the same bytes for each symbol was pure N+1 work.
    loaded_by_owner: dict[str, Any] = {}
    for owner, blobs in contents.items():
        loaded_by_owner[owner] = (
            load_coff(blobs[0])
            if len(blobs) == 1 and blobs[0][:1] not in {b"\x80", b"\x82"}
            else None
        )
    # Defined i386 symbols by owner once: each match used to walk that owner's
    # full symbol table again for the same name.
    defined_by_owner: dict[str, dict[str, Any]] = {}
    for owner, loaded in loaded_by_owner.items():
        if loaded is None:
            continue
        coff, symbols, names = loaded
        if int(coff.header.machine) != 0x14C:
            continue
        by_name: dict[str, Any] = {}
        for s, name in zip(symbols, names, strict=True):
            if s.section is not None and name not in by_name:
                by_name[name] = s
        defined_by_owner[owner] = by_name
    # One target load for every REL32 site and callee body: extract_raw_bytes
    # re-enters the binary cache per call, and a wrapper can have dozens of
    # call sites each with multiple eligible callees.
    binary_info = load_binary(binary)
    cut = _ratio_cut(MIN_FIXED_FRACTION)
    eligible_by_callee: dict[str, list[tuple[str, bytes, set[int]]]] = {}
    kept: list[tuple[str, str]] = []
    evidence: list[dict[str, Any]] = []
    for symbol, owner in matches:
        calls: list[dict[str, Any]] = []
        record: dict[str, Any] = {"symbol": symbol, "object": owner, "calls": calls}
        owner_syms = defined_by_owner.get(owner)
        parent = owner_syms.get(symbol) if owner_syms is not None else None
        if parent is None:
            record["status"] = "unresolved"
        else:
            section = parent.section
            assert section is not None
            body = bytes(section.content)
            size = min(
                compared_size, next(len(code) for obj, code, _ in index[symbol] if obj == owner)
            )
            for reloc in section.relocations:
                offset = reloc.address - parent.value
                if not (offset > 0 and offset + 4 <= size):
                    continue
                if int(reloc.type) & 0xFFFF != 20 or body[reloc.address - 1] not in (
                    0xE8,
                    0xE9,
                ):
                    continue
                reference = (
                    extract_bytes_at_va(binary_info, va + offset, 4, trim_padding=False) or b""
                )
                addend = int.from_bytes(
                    body[reloc.address : reloc.address + 4], "little", signed=True
                )
                destination = (
                    va + offset + 4 + int.from_bytes(reference, "little", signed=True) - addend
                ) & 0xFFFFFFFF
                name = reloc.symbol.name if reloc.symbol is not None else ""
                callee = decode_binary_name(name)
                call: dict[str, Any] = {
                    "offset": offset,
                    "symbol": callee,
                    "va": hex(destination),
                    "status": "unresolved",
                }
                eligible = eligible_by_callee.get(callee)
                if eligible is None:
                    eligible = [
                        (obj, code, masks)
                        for obj, code, masks in index.get(callee, [])
                        if len(code) >= MIN_BYTES
                        and " -> " not in obj
                        and _meets_cut(
                            len(code) - sum(1 for i in masks if 0 <= i < len(code)),
                            len(code),
                            cut,
                        )
                    ]
                    eligible_by_callee[callee] = eligible
                if eligible and destination != va and callee != symbol:
                    outcomes: list[bool | None] = []
                    # One native window covers every eligible length at
                    # this destination; extract_bytes_at_va clamps to the
                    # file-backed span so a longer request still yields
                    # the shorter bytes a per-size read would have.
                    need = max(len(code) for _, code, _ in eligible)
                    try:
                        native_window = (
                            extract_bytes_at_va(binary_info, destination, need, trim_padding=False)
                            or b""
                        )
                    except OSError, ValueError:
                        native_window = None
                    for _obj, code, masks in eligible:
                        if native_window is None or len(native_window) < len(code):
                            outcomes.append(None)
                            continue
                        # Same verdict as match_bytes on this one entry
                        # (which would rebuild the single-entry index and
                        # re-check MIN_BYTES the eligible filter already
                        # proved), without the throwaway dict per candidate.
                        native = native_window[: len(code)]
                        if not masks:
                            outcomes.append(code.startswith(native))
                        else:
                            outcomes.append(
                                _matches_fixed(
                                    code,
                                    masks,
                                    native,
                                    native[0],
                                    native[1],
                                    MIN_FIXED_FRACTION,
                                    cut,
                                )
                            )
                    if any(outcome is True for outcome in outcomes):
                        call["status"] = "supported"
                    elif all(outcome is False for outcome in outcomes):
                        call["status"] = "contradicted"
                calls.append(call)
            record["status"] = (
                "contradicted"
                if any(c["status"] == "contradicted" for c in calls)
                else "supported"
                if calls and all(c["status"] == "supported" for c in calls)
                else "unresolved"
            )
        if record["status"] != "contradicted":
            kept.append((symbol, owner))
        evidence.append(record)
    return kept, evidence


def _match_details(matches: list[tuple[str, str]]) -> dict[str, Any]:
    """Report identities only when the byte comparison resolves them."""
    symbols = {sym for sym, _ in matches}
    objects = {obj for _, obj in matches}
    return {
        "symbol": next(iter(symbols)) if len(symbols) == 1 else None,
        "object": next(iter(objects)) if len(objects) == 1 else None,
        "candidates": [{"symbol": sym, "object": obj} for sym, obj in matches],
    }


def _merge_libraries(libs: list[Path]) -> Index:
    """Index each library, merging duplicate symbol names across archives."""
    merged: Index = {}
    for p in libs:
        for sym, entries in index_library(p).items():
            merged.setdefault(sym, []).extend(entries)
    return merged


def load_allowlist(path: Path | None, *, json_mode: bool = False) -> set[int]:
    """Parse a ``#``-comment allow-list of hex VAs (one per line).

    BOM-safe: a file saved with a UTF-8 BOM would otherwise make the first
    entry ``"\\ufeff0x..."`` and crash ``int``.  A malformed entry is a user
    error, reported via ``error_exit`` rather than an uncaught ``ValueError``.
    """
    if path is None:
        return set()
    out: set[int] = set()
    for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            out.add(int(line, 16))
        except ValueError:
            error_exit(f"invalid allow-list entry {line!r} in {path}", json_mode=json_mode)
    return out


def _findings(
    cfg: Any, index: Index, allow: set[int]
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    from rebrew.catalog.loaders import scan_reversed_dir
    from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary

    found: list[dict[str, Any]] = []
    unchecked: list[dict[str, str]] = []
    sizes = native_sizes(cfg)
    by_len: dict[
        int,
        list[
            tuple[str, str, bytes, set[int], int, int, int, int, tuple[tuple[int, int], ...], int]
        ],
    ] = {}
    for sym, entries in index.items():
        for obj, body, relocs in entries:
            blen = len(body)
            if blen < MIN_BYTES:
                continue
            b0 = -1 if 0 in relocs else body[0]
            b1 = -1 if 1 in relocs else body[1]
            intervals, max_reloc, in_body_masked = _build_unmasked_intervals(blen, relocs)
            by_len.setdefault(blen, []).append(
                (
                    sym,
                    obj,
                    body,
                    relocs,
                    b0,
                    b1,
                    max_reloc,
                    _pad_start(body),
                    intervals,
                    in_body_masked,
                )
            )
    binary_info = None
    binary_error: Exception | None = None
    cut = _ratio_cut(MIN_FIXED_FRACTION)
    try:
        binary_info = load_binary(cfg.target_binary)
    except Exception as exc:
        binary_error = exc
    for entry in scan_reversed_dir(cfg.reversed_dir, cfg=cfg, similarity=False):
        module = getattr(entry, "module", "") or ""
        address = getattr(entry, "va", None)
        if not module or address is None:
            continue
        va = int(address)
        if va in allow:
            continue
        # A GLOBAL/DATA row is not a reversed function body.
        if getattr(entry, "kind", "FUNCTION") not in ("FUNCTION", "STUB"):
            continue
        try:
            size = sizes.get(va, 0)
            if not size:
                unchecked.append(
                    {"module": module, "va": f"0x{va:08x}", "reason": "no native inventory extent"}
                )
                continue
            if binary_info is None:
                raise binary_error or RuntimeError("target binary unavailable")
            data = extract_bytes_at_va(binary_info, va, size, trim_padding=False)
            if data is None:
                raise ValueError(f"VA 0x{va:08x} ({size:,} bytes) not found in binary")
        except Exception as exc:
            unchecked.append(
                {
                    "module": module,
                    "va": f"0x{va:08x}",
                    "reason": f"could not extract native bytes: {exc}",
                }
            )
            continue
        n_data = len(data)
        hit: list[tuple[str, str]] = []
        if n_data >= MIN_BYTES:
            seen_hits: set[tuple[str, str]] = set()
            d0 = data[0]
            d1 = data[1]
            for blen in range(n_data, n_data + 16):
                bucket = by_len.get(blen)
                if not bucket:
                    continue
                for (
                    sym,
                    obj,
                    body,
                    relocs,
                    b0,
                    b1,
                    max_reloc,
                    pad_start,
                    intervals,
                    in_body_masked,
                ) in bucket:
                    if (b0 >= 0 and b0 != d0) or (b1 >= 0 and b1 != d1):
                        continue
                    if pad_start > n_data or max_reloc >= n_data:
                        continue
                    if not relocs:
                        if body.startswith(data):
                            _record_match(hit, seen_hits, (sym, obj))
                        continue
                    if intervals:
                        s0, e0 = intervals[0]
                        if s0 < n_data:
                            e0_c = min(e0, n_data)
                            if data[s0:e0_c] != body[s0:e0_c]:
                                continue
                    if not _meets_cut(n_data - in_body_masked, n_data, cut):
                        continue
                    if _equal_under_tail_intervals(data, body, intervals, n_data):
                        _record_match(hit, seen_hits, (sym, obj))
        if hit:
            found.append(
                {
                    "va": f"0x{va:08x}",
                    "module": module,
                    "file": entry.filepath,
                    **_match_details(hit),
                }
            )
    return found, unchecked


#: Path substring that marks a source-vendored library tree in a build database.
REFERENCES_MARKER = "/references/"

#: Default build database, relative to the project root (CMake's export).
COMPILE_COMMANDS_DEFAULT = Path("build") / "compile_commands.json"


def index_objects(objects: list[Path]) -> Index:
    """Index loose COFF ``.obj`` files the way ``index_library`` indexes an archive.

    A library vendored as source (built from a ``references/`` tree) never
    ships as a ``.LIB``, so a function reversed out of one is invisible to the
    archive scan.  Each entry's object name is the file name, so a finding
    still says which object the bytes came from.  An unreadable or unparsable
    object is skipped with a note rather than failing the whole scan.
    """
    index: Index = {}
    for path in objects:
        try:
            symbols = parse_coff_obj(path.read_bytes())
        except (OSError, ValueError) as exc:
            console.print(
                f"[yellow]warning:[/yellow] skipping unreadable object {untrusted_ident(path)}: {error_text(untrusted_ident(exc))}"
            )
            continue
        for function in symbols:
            index.setdefault(function.name, []).append(
                (path.name, function.code, function.relocations)
            )
    return index


def vendored_objects(
    compile_commands: Path, root: Path, *, marker: str = REFERENCES_MARKER
) -> list[Path]:
    """Objects the build produces from a source-vendored library subtree.

    The list comes from the build database rather than a glob over the build
    directory: a stale object whose source was dropped would otherwise report
    as a duplicate of the project's own source.  A missing or malformed
    database yields no objects (a malformed one logs a warning), and so does
    an entry with no ``/Fo`` output.
    """
    try:
        entries = msgspec.json.decode(read_json_text(compile_commands))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logging.getLogger(__name__).warning(
            "ignoring unreadable build database %s: %s", compile_commands, exc
        )
        return []
    if not isinstance(entries, list):
        return []
    found: list[Path] = []
    for entry in entries:
        if not isinstance(entry, dict) or marker not in str(entry.get("file", "")):
            continue
        match = _FO_OUTPUT_RE.search(str(entry.get("command", "")))
        if match is None:
            continue
        produced = config_path(match.group(1) or match.group(2))
        if not produced.is_absolute():
            produced = config_path(str(entry.get("directory") or root)) / produced
        if produced.is_file():
            found.append(produced)
    return found


#: Shell run inside the image with ``$1`` = Lib dir, ``$2`` = archive name:
#: sets ``found`` to the one file in ``$1`` named ``$2`` in any letter case.
#: The image's tree is DOS-era (``LIBCMT.LIB``) while a project spells the
#: name as it likes (``LIBCMT.lib``), and Linux paths are case-sensitive.
_FIND_STOCK_LIB = (
    'lib_dir="$1"\n'
    'if [ ! -d "$lib_dir" ]; then\n'
    '  lib_dir=$(find "$(dirname "$1")" -mindepth 1 -maxdepth 1 -type d -iname "$(basename "$1")")\n'
    '  case "$lib_dir" in\n'
    '    "") echo "no directory named $(basename "$1") (any case) in $(dirname "$1")" >&2; exit 1 ;;\n'
    '    *"\n"*) echo "several library directories match $1: $lib_dir" >&2; exit 1 ;;\n'
    "  esac\n"
    "fi\n"
    'found=$(find "$lib_dir" -maxdepth 1 -type f -iname "$2")\n'
    'case "$found" in\n'
    '  "") echo "no file named $2 (any case) in $lib_dir" >&2; exit 1 ;;\n'
    '  *"\n"*) echo "several files named $2 (any case) in $lib_dir: $found" >&2; exit 1 ;;\n'
    "esac\n"
)
#: Characters ``find -iname`` would read as a pattern rather than a name.
_ARCHIVE_NAME_FORBIDDEN = frozenset("/\\*?[]\"'")


def stock_lib_dir(profile: str, name: str) -> tuple[str, str]:
    """``(image, in-image Lib directory)`` holding stock archive *name*.

    Both halves come from the registry: the image tag, and the container tool
    directory whose sibling ``Lib`` holds the archives (the derivation
    ``image_msvc_env`` already uses).  Nothing here hardcodes an image or a
    path, so a service pack that moves its tree cannot leave a check pointing
    at a directory that does not exist.  The archive is looked up in that
    directory ignoring letter case (``_FIND_STOCK_LIB``). If the derived
    directory is absent, its sibling spelling is resolved the same way, so
    Borland's uppercase ``LIB`` works on a case-sensitive image. Ambiguous
    directory spellings are refused. *name* must be a
    plain file name.
    """
    from rebrew.compiler.toolchain import ToolchainError, get_toolchain

    if not name or _ARCHIVE_NAME_FORBIDDEN & set(name):
        raise ToolchainError(
            f"stock archive name {name!r} must be a plain file name", kind="validation"
        )
    spec = get_toolchain(profile)
    if spec.image is None:
        raise ToolchainError(
            f"profile {profile!r} is host-only: no image to extract from", kind="missing"
        )
    if not spec.tool_root:
        raise ToolchainError(
            f"profile {profile!r} declares no container tool_root, so its Lib dir cannot be derived",
            kind="validation",
        )
    return spec.image, (PurePosixPath(spec.tool_root).parent / "Lib").as_posix()


def _stock_dest_current(dest: Path, *, profile: str, name: str) -> bool | None:
    """Whether *dest* is proven to be *name* from the profile's current image.

    True when the digest sidecar records *dest*'s SHA-256 under the current
    image id (the same key :func:`assert_library_is_stock` uses); False when
    the image id is readable but the sidecar has no such entry or the bytes
    differ — the tag was rebuilt/retagged since extraction, or the copy was
    hand-edited — so the cached archive predates the current image.  None
    when identity cannot be read (no runtime, host-only profile, inspect
    failure): the caller then falls back to structural validity alone,
    preserving the offline reuse contract.
    """
    from rebrew.compiler.toolchain import ToolchainError, runtime_on_path

    if not runtime_on_path():
        return None
    try:
        image, lib_dir = stock_lib_dir(profile, name)
    except ToolchainError:
        return None
    image_id = _stock_image_id(container_runtime(), image)
    if not image_id:
        return None
    recorded = _stock_digests(dest.parent / STOCK_DIGEST_CACHE).get(f"{image_id}|{lib_dir}|{name}")
    if recorded is None:
        return False
    try:
        local = sha256_file(dest)
    except OSError:
        return False
    return local == recorded


def stock_lib_current(dest: Path, *, profile: str, name: str) -> bool:
    """Whether the cached archive at *dest* may be served as current stock.

    Structural validity (:func:`stock_lib_valid`) plus, when the profile
    image's identity is readable, the digest proof of
    :func:`_stock_dest_current`: an archive extracted from a previous image
    under the same tag is stale stock, not current stock.  When identity is
    unreadable the structural answer stands, matching the offline skip.
    """
    return (
        stock_lib_valid(dest) and _stock_dest_current(dest, profile=profile, name=name) is not False
    )


def ensure_stock_lib(dest: Path, *, profile: str, name: str) -> bool:
    """Extract *name* from the profile's image into *dest* when it is absent.

    An existing file is reused only when :func:`stock_lib_valid` accepts it
    and it is not proven stale against the current image
    (:func:`stock_lib_current`); a proven-stale copy is re-extracted and its
    digest recorded so later runs can prove currency without a container.
    A fresh extraction is staged beside *dest* and renamed over it, so a
    killed copy never becomes the cached archive in the first place.

    Concurrent misses serialize on a thread lock plus a per-destination
    ``file_lock``: without that, every waiter runs its own container extract
    into the same cache dir and the digest sidecar RMW races the peer publish.
    The fast path (already current) stays unlocked; the lock section rechecks
    so a waiter that lost the race reuses the peer's archive.

    Returns False when the container runtime is unavailable, which is how a
    machine without it skips the check instead of failing the gate.  A copy
    that fails with the runtime present is an error rather than a skip: it
    means the image does not carry the archive where its spec says it does.
    """
    from rebrew.compiler.toolchain import ToolchainError, runtime_on_path

    if stock_lib_current(dest, profile=profile, name=name):
        return True
    runtime = container_runtime()
    if not runtime_on_path():
        return False
    image, lib_dir = stock_lib_dir(profile, name)
    dest.parent.mkdir(parents=True, exist_ok=True)

    with _STOCK_EXTRACT_LOCK, file_lock(Path(str(dest) + ".lock")):
        if stock_lib_current(dest, profile=profile, name=name):
            return True
        staging = dest.parent / f".{dest.name}.{uuid.uuid4().hex}.part"
        try:
            result = _run_stock_lib_container(
                runtime,
                prefix="rebrew-libext",
                mount_dir=dest.parent,
                readonly=False,
                image=image,
                shell_tail='cp "$found" "/out/$3"',
                lib_dir=lib_dir,
                name=name,
                out_name=staging.name,
            )
        except subprocess.TimeoutExpired as exc:
            staging.unlink(missing_ok=True)
            raise ToolchainError(
                f"extracting {name} from {image} timed out", kind="invocation", retryable=True
            ) from exc
        except BaseException:
            staging.unlink(missing_ok=True)
            raise
        if result.returncode != 0 or not stock_lib_valid(staging):
            staging.unlink(missing_ok=True)
            raise ToolchainError(
                f"cannot extract {name} from {image}: "
                f"{result.stderr.strip() or 'no complete archive was written'}",
                kind="invocation",
            )
        try:
            staging.replace(dest)
        except OSError as exc:
            staging.unlink(missing_ok=True)
            raise ToolchainError(
                f"cannot publish {name} to {dest}: {exc}", kind="invocation"
            ) from exc
        # Record the extracted bytes under the current image id, so the next run
        # can prove this copy is the current image's stock (and a retag, which
        # changes the id, reads as a sidecar miss and re-extracts).  Unreadable
        # identity simply leaves the structural-only path in place.
        # Digest store takes ``_STOCK_DIGEST_LOCK`` (never held here), so the
        # acquisition order stays extract-then-digest with no inversion.
        image_id = _stock_image_id(runtime, image)
        if image_id:
            try:
                digest = sha256_file(dest)
            except OSError:
                digest = ""
            if digest:
                _store_stock_digest(
                    dest.parent / STOCK_DIGEST_CACHE, f"{image_id}|{lib_dir}|{name}", digest
                )
        return True


def _run_stock_lib_container(
    runtime: str,
    *,
    prefix: str,
    mount_dir: Path,
    readonly: bool,
    image: str,
    shell_tail: str,
    lib_dir: str,
    name: str,
    out_name: str,
) -> subprocess.CompletedProcess[str]:
    """Run one hardened container command against *image*'s stock library."""
    from rebrew.compiler.toolchain import bind_mount, docker_hardening_args, kill_container

    container = f"{prefix}-{uuid.uuid4().hex[:12]}"
    try:
        return run_process_group(
            [
                runtime,
                "run",
                "--rm",
                *docker_hardening_args(),
                "--name",
                container,
                "--entrypoint",
                "sh",
                "-v",
                bind_mount(mount_dir, "/out", readonly=readonly),
                "--",
                image,
                "-c",
                _FIND_STOCK_LIB + shell_tail,
                "sh",
                lib_dir,
                name,
                out_name,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
    except BaseException:
        kill_container(container, runtime=runtime)
        raise


def assert_library_is_stock(
    path: Path, *, profile: str, name: str, json_mode: bool = False
) -> None:
    """Refuse *path* when it differs from the image's copy of *name*.

    One container run hashes both files, so the image's archive and the local
    copy are compared by the same tool.  An archive that was hand-edited (say,
    objects stripped to make a link succeed) fails here instead of quietly
    redefining what "library code" means, and a run that does not hash both
    files is an error rather than a silent pass.  An unavailable runtime
    skips, matching ``ensure_stock_lib``.
    """
    from rebrew.compiler.toolchain import runtime_on_path

    runtime = container_runtime()
    if not runtime_on_path():
        return
    image, lib_dir = stock_lib_dir(profile, name)

    # The image's digest of its own archive is fixed for one image id, so it is
    # cached beside the copy; the local copy is still hashed on every run.
    image_id = _stock_image_id(runtime, image)
    cache_path = path.parent / STOCK_DIGEST_CACHE
    cache_key = f"{image_id}|{lib_dir}|{name}"
    dest_lock = Path(str(path) + ".lock")
    # Cache read + local hash share ensure_stock_lib's extract lock and
    # per-dest file_lock: an unlocked fast path hashed a peer's freshly
    # replaced archive against the pre-replace sidecar entry and false-failed.
    with _STOCK_EXTRACT_LOCK, file_lock(dest_lock):
        cached = _stock_digests(cache_path).get(cache_key) if image_id else None
        if cached is not None:
            if sha256_file(path) != cached:
                _stock_mismatch(path, name, image, json_mode)
            return

    try:
        result = _run_stock_lib_container(
            runtime,
            prefix="rebrew-libhash",
            mount_dir=path.parent,
            readonly=True,
            image=image,
            shell_tail='sha256sum "$found" "/out/$3"',
            lib_dir=lib_dir,
            name=name,
            out_name=path.name,
        )
    except subprocess.TimeoutExpired:
        error_exit(
            f"verifying {path.name} against {image} timed out", json_mode=json_mode, code=EXIT_ERROR
        )
    digests = [line.split()[0] for line in result.stdout.splitlines() if line.strip()]
    if len(digests) != 2:
        error_exit(
            f"cannot verify {path.name} against {image} ({lib_dir}/{name}): "
            f"{result.stderr.strip() or 'the image did not hash both files'}",
            json_mode=json_mode,
            code=EXIT_ERROR,
        )
    # digests[0] is the image, digests[1] the local copy at container time.
    # Re-check under the extract lock: a peer ensure_stock_lib may have
    # replaced *path* during the run, so digests[1] can be stale.
    if digests[0] != digests[1]:
        with _STOCK_EXTRACT_LOCK, file_lock(dest_lock):
            local = sha256_file(path)
            # Unchanged divergent copy, or a peer replace that still does not
            # match the image digest the container reported.
            if local == digests[1] or local != digests[0]:
                _stock_mismatch(path, name, image, json_mode)
    if image_id:
        _store_stock_digest(cache_path, cache_key, digests[0])


#: Image digests of stock archives, beside the cached copies; see
#: :func:`assert_library_is_stock`.
STOCK_DIGEST_CACHE = ".stock-digests.json"
#: Thread lock for :func:`_store_stock_digest` (Windows ``msvcrt.locking``
#: fails after a short retry window; the process lock waits instead).
_STOCK_DIGEST_LOCK = Lock()
#: Serializes :func:`ensure_stock_lib` extract-and-publish for one process;
#: paired with a per-destination ``file_lock`` so concurrent misses (ops
#: workers, parallel match) wait on one container extract instead of
#: stampeding the same archive and racing the digest sidecar write.
_STOCK_EXTRACT_LOCK = Lock()


def _stock_image_id(runtime: str, image: str) -> str | None:
    """Image id of *image*, or None when it cannot be read (no digest cache then)."""
    try:
        result = run_process_group(
            [runtime, "image", "inspect", "--format", "{{.Id}}", image],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        # Identity unreadable: callers treat None as "no digest proof"
        # (structural check stands). Log once per call site so a broken
        # runtime/timeout is distinguishable from "image absent".
        logging.getLogger(__name__).warning(
            "cannot read image id for %s via %s (digest proof skipped): %s: %s",
            image,
            runtime,
            type(exc).__name__,
            exc,
        )
        return None
    value = result.stdout.strip()
    if result.returncode == 0 and value.startswith("sha256:"):
        return value
    # A refused/absent image id decides nothing: callers fall back to
    # structural validity alone, so say the digest proof was skipped
    # instead of returning the same None as "identity unknown".
    detail = tail_text((result.stderr or "").strip(), 120)
    logging.getLogger(__name__).warning(
        "cannot read image id for %s via %s (digest proof skipped, deciding on structure alone): %s %s",
        image,
        runtime,
        result.returncode,
        detail,
    )
    return None


def _stock_digests(cache_path: Path) -> dict[str, str]:
    try:
        data = msgspec.json.decode(read_json_text(cache_path))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        # Present-but-corrupt cache: {} forces re-extraction/verification
        # downstream (safe), but log it: silent {} reads as "no cache".
        logging.getLogger(__name__).warning(
            "cannot read stock digest cache at %s (treating as empty): %s", cache_path, exc
        )
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}


def _store_stock_digest(cache_path: Path, key: str, digest: str) -> None:
    """Merge one digest into the sidecar under a thread + cross-process lock.

    Concurrent ``ensure_stock_lib`` / ``assert_library_is_stock`` writers
    otherwise interleave unlocked read-modify-writes and drop peer keys
    (same shape as ``rebrew.verify.cache._verify_cache_write_lock``).
    """
    try:
        with _STOCK_DIGEST_LOCK, file_lock(Path(str(cache_path) + ".lock")):
            digests = {**_stock_digests(cache_path), key: digest}
            atomic_write_text(cache_path, json.dumps(digests, sort_keys=True), encoding="utf-8")
    except OSError as exc:
        logging.getLogger(__name__).debug(
            "cannot cache stock archive digest in %s: %s", cache_path, exc
        )


def _stock_mismatch(path: Path, name: str, image: str, json_mode: bool) -> None:
    error_exit(
        f"{path} differs from the toolchain's stock {name} in {image}. The check exists "
        "because a hand-edited archive makes library code look like target code; delete the "
        "cached copy to re-extract it, or drop --stock-lib for this run.",
        json_mode=json_mode,
        code=EXIT_ERROR,
    )


def external_archive_args(cfg: Any) -> tuple[list[Path], list[str]]:
    """``(lib paths, stock_lib names)`` from ``targets.<name>.external_libs``.

    The map IS the list of ``.lib`` code the target links (``cmake-sources``
    emits the same specs as ``REBREW_EXTERNAL_LIBS``).  Path specs (either
    separator, relative to the project root) are checked as ``--lib``; bare
    archive names (``LIBCMT.LIB``) go through
    ``--stock-lib`` extraction from the toolchain image.  Empty specs flag
    identified-only modules (accounting) and contribute no archive.
    """
    libs: list[Path] = []
    stock: list[str] = []
    for spec in (getattr(cfg, "external_libs", None) or {}).values():
        s = (spec or "").strip()
        if not s:
            continue
        if "/" in s or "\\" in s:
            path = Path(s.replace("\\", "/"))
            libs.append(path if path.is_absolute() else Path(cfg.root) / path)
        else:
            stock.append(s)
    return libs, stock


def project_match_index(
    cfg: Any,
    *,
    lib: list[Path] | None = None,
    stock_lib: list[str] | None = None,
    compile_commands: Path | None = None,
    json_mode: bool = False,
    configured_only: bool = False,
) -> tuple[Index, list[Path], list[Path]]:
    """Index the archives and vendored objects a project match compares against.

    The selection matches the CLI: explicit ``--lib``/``--stock-lib`` replace
    the configured external archives, and vendored objects join unless the
    caller named archives explicitly without a build database. *configured_only* is
    a command without those options: its error names the configuration instead.
    """
    from rebrew.compiler.toolchain import ToolchainError

    explicit_archives = bool(lib or stock_lib)
    if not lib and not stock_lib:
        # Ingest the configured external archives by default (explicit
        # --lib/--stock-lib still override).
        lib, stock_lib = external_archive_args(cfg)

    archives = list(lib or [])
    for name in stock_lib or []:
        cached = stock_lib_cache(cfg.root, name, cfg.compiler_profile)
        try:
            if not ensure_stock_lib(cached, profile=cfg.compiler_profile, name=name):
                console.print(
                    f"[yellow]warning:[/yellow] skipping {name}: {container_runtime()} is not available"
                )
                continue
            assert_library_is_stock(
                cached, profile=cfg.compiler_profile, name=name, json_mode=json_mode
            )
        except ToolchainError as exc:
            error_exit(str(exc), json_mode=json_mode, code=EXIT_ERROR)
        archives.append(cached)

    objects: list[Path] = []
    if compile_commands is not None or not explicit_archives:
        objects = vendored_objects(
            compile_commands or (cfg.root / COMPILE_COMMANDS_DEFAULT), cfg.root
        )
    if not archives and not objects and configured_only:
        error_exit(
            "nothing to check against: rebrew-project.toml names no library archive in "
            f'[targets.{cfg.target_name}.external_libs], for example LIBCMT = "LIBCMT.lib"',
            json_mode=json_mode,
            code=EXIT_ERROR,
        )
    if not archives and not objects:
        error_exit(
            "nothing to check against: pass --lib (an archive the target links), --stock-lib "
            "(a stock archive from the toolchain's image, e.g. LIBCMT.LIB), or build the "
            "project with --compile-commands so a source-vendored library can be indexed.",
            json_mode=json_mode,
            code=EXIT_ERROR,
        )
    index = _merge_libraries(archives)
    for sym, entries in index_objects(objects).items():
        index.setdefault(sym, []).extend(entries)
    return index, archives, objects


@app.callback(invoke_without_command=True)
def main(
    lib: list[Path] | None = typer.Option(
        None, "--lib", help="Static library to check against (repeatable)"
    ),
    stock_lib: list[str] | None = typer.Option(
        None,
        "--stock-lib",
        help=(
            "Stock archive from the project toolchain's image (repeatable), e.g. LIBCMT.LIB. Cached under .scratch/, extracted when missing, refused when it differs from the image's copy"
        ),
    ),
    compile_commands: Path | None = typer.Option(
        None,
        "--compile-commands",
        help=(
            "Build database used to index objects built from a source-vendored tree (default: build/compile_commands.json; skipped when absent)"
        ),
    ),
    va: str | None = typer.Option(
        None, "--va", help="Check a single VA (hex) instead of every reversed function."
    ),
    allow: Path | None = typer.Option(
        None, "--allow", help="File of VAs known library code, one hex VA per line (# comments)"
    ),
    resolve_callees: bool = typer.Option(
        False,
        "--resolve-callees",
        help="With --va, check candidates against complete native direct callees; report unresolved edges",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Find archive function bodies whose fixed bytes match reversed functions."""
    cfg = require_config(target=target, json_mode=json_output)
    va_int = parse_va(va, json_mode=json_output) if va is not None else None
    if resolve_callees and va_int is None:
        error_exit("--resolve-callees requires --va", json_mode=json_output)
    index, archives, objects = project_match_index(
        cfg, lib=lib, stock_lib=stock_lib, compile_commands=compile_commands, json_mode=json_output
    )

    if va_int is not None:
        from rebrew.metadata.functions import get_entry

        size = native_sizes(cfg).get(va_int, 0)
        if not size:
            from rebrew.utils import try_parse_int

            size = (
                try_parse_int(
                    (get_entry(cfg.metadata_dir, va_int, target_module(cfg)) or {}).get("size") or 0
                )
                or 0
            )
        if not size:
            error_exit(
                f"no native extent for 0x{va_int:x}; inventory or metadata size required",
                json_mode=json_output,
            )
        data = extract_raw_bytes(cfg.target_binary, va_int, size) if size else b""
        hit = match_complete_body(index, data)
        resolution: dict[str, Any] = {}
        if resolve_callees:
            hit, call_evidence = resolve_native_callees(
                index,
                hit,
                binary=cfg.target_binary,
                va=va_int,
                compared_size=len(data),
                archives=archives,
                objects=objects,
            )
            resolution = {"callee_resolution": call_evidence}
        if hit:
            if json_output:
                json_print(
                    {"va": f"0x{va_int:08x}", "library": True, **_match_details(hit), **resolution}
                )
            else:
                console.print(
                    f"[yellow]0x{va_int:08x} is library code:[/yellow] "
                    + "; ".join(f"{sym} in {obj}" for sym, obj in hit)
                )
                if len({sym for sym, _ in hit}) > 1:
                    console.print(
                        "Masked bytes do not resolve a unique symbol; these are candidates."
                    )
                console.print("Do not reverse it; the linker supplies these bytes.")
            raise typer.Exit(code=EXIT_MISMATCH)
        if json_output:
            json_print({"va": f"0x{va_int:08x}", "library": False, **resolution})
        else:
            console.print(f"No match for 0x{va_int:08x} in the supplied libraries.")
        raise typer.Exit(code=EXIT_OK)

    found, unchecked = _findings(cfg, index, load_allowlist(allow, json_mode=json_output))
    if json_output:
        json_print(
            {
                "findings": found,
                "count": len(found),
                **({"unchecked": unchecked} if unchecked else {}),
            }
        )
    elif not found and not unchecked:
        console.print("No reversed function matches a linked library.")
    elif found:
        console.print("Reversed functions whose bytes come from a linked library:\n")
        for f in found:
            console.print(f"  {f['va']}  {f['file']}")
            console.print(
                "              "
                + "; ".join(f"{c['symbol']} in {c['object']}" for c in f["candidates"])
            )
            if f["symbol"] is None:
                console.print("              Masked bytes do not resolve a unique symbol.")
        console.print(
            f"\n{counted(len(found), 'function')} {agree(len(found), 'needs', 'need')} no reversing: "
            f"the linker supplies {agree(len(found), 'it', 'them')}. Delete the source, or add the VA to the --allow file with a reason "
            "if the file must stay for link reasons."
        )
    if unchecked and not json_output:
        for item in unchecked:
            console.print(f"[red]Unchecked {item['module']} {item['va']}: {item['reason']}[/red]")
    raise typer.Exit(code=EXIT_ERROR if unchecked else EXIT_MISMATCH if found else EXIT_OK)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
